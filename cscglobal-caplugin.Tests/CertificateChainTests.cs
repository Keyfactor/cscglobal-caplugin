// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Pki;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     Certificates made once for the tests: a root, an intermediate under it, two end-entity certificates under the
///     intermediate, and self-signed certificates that are related to nothing. The toolkit's own test certificates
///     are in a package this stage does not reference.
/// </summary>
internal static class TestCertificates
{
    public static readonly X509Certificate2 Root = Make("Test Root", true);
    public static readonly X509Certificate2 Intermediate = Make("Test Intermediate", true, Root);
    public static readonly X509Certificate2 Leaf = Make("leaf.example.com", false, Intermediate);
    public static readonly X509Certificate2 Leaf2 = Make("leaf2.example.com", false, Intermediate);
    public static readonly X509Certificate2 SelfSignedA = Make("a.example.com", false);
    public static readonly X509Certificate2 SelfSignedB = Make("b.example.com", false);
    public static readonly X509Certificate2 NoBasicConstraints = Make("nobc.example.com", null);

    private static X509Certificate2 Make(string commonName, bool? isCa, X509Certificate2? issuer = null)
    {
        var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (isCa != null)
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa.Value, false, 0, true));
        if (issuer == null)
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

        using var issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), issuer.NotAfter.AddDays(-1),
            Guid.NewGuid().ToByteArray());
        return issued.CopyWithPrivateKey(key);
    }

    public static string Base64(X509Certificate2 certificate) => Convert.ToBase64String(certificate.RawData);

    /// <summary>The subject of one of the certificates above, from its base64 DER.</summary>
    public static string SubjectOf(string base64) =>
        new[] { Root, Intermediate, Leaf, Leaf2, SelfSignedA, SelfSignedB, NoBasicConstraints }
            .Single(certificate => Base64(certificate) == base64).Subject;


    public static string Pem(X509Certificate2 certificate, string lineEnd = "\n") =>
        "-----BEGIN CERTIFICATE-----" + lineEnd +
        Convert.ToBase64String(certificate.RawData, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", lineEnd) +
        lineEnd + "-----END CERTIFICATE-----" + lineEnd;

    /// <summary>The CA's <c>certificate</c> field: base64 of the PEM text.</summary>
    public static string ToApiBase64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));
}

/// <summary>
///     Certificate and chain parsing since stage M4: the plugin's own parser was replaced by the toolkit's
///     <see cref="CertificateChain.Parse(string)" />. Each test names what the old parser answered; the plugin still
///     answers that. Where <see cref="CertificateChain.Parse(string)" /> alone answers differently, the test shows
///     both.
/// </summary>
public class CertificateChainTests
{
    private const string MalformedBlock = "-----BEGIN CERTIFICATE-----\nNOT-VALID-BASE64!!!\n-----END CERTIFICATE-----\n";
    private const string EmptyBlock = "-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n";

    private static readonly string NotACertificateBlock = "-----BEGIN CERTIFICATE-----\n" +
        Convert.ToBase64String(Encoding.UTF8.GetBytes("this is not a certificate, just text")) +
        "\n-----END CERTIFICATE-----\n";

    private static string Pem(X509Certificate2 certificate, string lineEnd = "\n") => TestCertificates.Pem(certificate, lineEnd);

    private static readonly X509Certificate2 Root = TestCertificates.Root;
    private static readonly X509Certificate2 Intermediate = TestCertificates.Intermediate;
    private static readonly X509Certificate2 Leaf = TestCertificates.Leaf;
    private static readonly X509Certificate2 Leaf2 = TestCertificates.Leaf2;
    private static readonly X509Certificate2 A = TestCertificates.SelfSignedA;
    private static readonly X509Certificate2 B = TestCertificates.SelfSignedB;

    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new()
        {
            [Constants.CscGlobalUrl] = "https://api.csc.test",
            [Constants.CscGlobalApiKey] = "test-api-key",
            [Constants.BearerToken] = "test-bearer-token"
        };
    }

    private static CSCGlobalCAPlugin MakePlugin(Mock<ICscGlobalClient>? client = null)
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider(), Mock.Of<ICertificateDataReader>());
        if (client != null) plugin.ClientFactory = _ => client.Object;
        return plugin;
    }

    /// <summary>What the plugin answers: the subject of the certificate it picked, or "" for its empty answer.</summary>
    private static string Plugin(string? text)
    {
        var base64 = MakePlugin().GetEndEntityCertificate(text!);
        return base64.Length == 0 ? "" : Subject(base64);
    }

    /// <summary>What the toolkit's parser answers on its own: the subject it picked, or the exception it threw.</summary>
    private static string Toolkit(string? text)
    {
        try
        {
            using var chain = CertificateChain.Parse(text!);
            return Subject(chain.EndEntityBase64);
        }
        catch (Exception e)
        {
            return "throws " + e.GetType().Name;
        }
    }

    private static string Subject(string base64) => TestCertificates.SubjectOf(base64);

    // ---------------------------------------------------------------------
    // The inputs of the old GetEndEntityCertificate tests (CSCGlobalCAPluginTests), given to CertificateChain.Parse
    // and to the plugin. Those tests are still there and still pass.
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void OldInput_Empty_ToolkitThrows_PluginStillAnswersEmpty(string? text)
    {
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse(text!));
        Assert.Equal("", Plugin(text));
    }

    [Fact]
    public void OldInput_NoValidPemBlocks_ToolkitThrows_PluginStillAnswersEmpty()
    {
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse("this is not a certificate"));
        Assert.Equal("", Plugin("this is not a certificate"));
    }

    [Fact]
    public void OldInput_SingleLeaf_SameAnswer()
    {
        using var chain = CertificateChain.Parse(Pem(A));

        Assert.Equal(TestCertificates.Base64(A), chain.EndEntityBase64);
        Assert.Empty(chain.Issuers);
        Assert.Equal(TestCertificates.Base64(A), MakePlugin().GetEndEntityCertificate(Pem(A)));
    }

    [Fact]
    public void OldInput_MalformedBase64Block_ToolkitThrows_PluginStillAnswersEmpty()
    {
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse(MalformedBlock));
        Assert.Equal("", Plugin(MalformedBlock));
    }

    [Fact]
    public void OldInput_EmptyBlock_ToolkitThrows_PluginStillAnswersEmpty()
    {
        // Since toolkit 0.1.0-preview.9 the documented exception; before it, CryptographicException.
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse(EmptyBlock));
        Assert.Equal("", Plugin(EmptyBlock));
    }

    [Fact]
    public void OldInput_ValidBase64ButNotACertificate_ToolkitThrows_PluginStillAnswersEmpty()
    {
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse(NotACertificateBlock));
        Assert.Equal("", Plugin(NotACertificateBlock));
    }

    [Fact]
    public void OldInput_TwoIndependentLeafCerts_ToolkitThrows_PluginStillAnswersTheFirst()
    {
        // Defect D28, kept: the old parser returned the first candidate. The old test accepted either.
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse(Pem(A) + Pem(B)));
        Assert.Equal(TestCertificates.Base64(A), MakePlugin().GetEndEntityCertificate(Pem(A) + Pem(B)));
        Assert.Equal(TestCertificates.Base64(B), MakePlugin().GetEndEntityCertificate(Pem(B) + Pem(A)));
    }

    [Fact]
    public void OldInput_LeafAndCaChain_SameAnswer()
    {
        // The old test's order: the CA first, then the certificate it issued.
        var text = Pem(Intermediate) + Pem(Leaf);
        using var chain = CertificateChain.Parse(text);

        Assert.Equal(TestCertificates.Base64(Leaf), chain.EndEntityBase64);
        Assert.Equal(TestCertificates.Base64(Leaf), MakePlugin().GetEndEntityCertificate(text));
    }

    // ---------------------------------------------------------------------
    // More inputs. "old" is what the plugin's own parser answered for the same text, taken from a run of both
    // parsers side by side before the old one was deleted.
    // ---------------------------------------------------------------------

    public static IEnumerable<object[]> SameAnswerFromBoth() => new[]
    {
        new object[] { "leaf, intermediate, root", Pem(Leaf) + Pem(Intermediate) + Pem(Root), Leaf.Subject },
        new object[] { "root, intermediate, leaf", Pem(Root) + Pem(Intermediate) + Pem(Leaf), Leaf.Subject },
        new object[] { "CRLF line ends", Pem(Leaf, "\r\n") + Pem(Intermediate, "\r\n"), Leaf.Subject },
        // Get single record removes every CRLF before parsing, which leaves PEM text on one line.
        new object[] { "no line breaks, chain", (Pem(Leaf, "\r\n") + Pem(Intermediate, "\r\n")).Replace("\r\n", ""), Leaf.Subject },
        new object[] { "no line breaks, one certificate", Pem(A, "\r\n").Replace("\r\n", ""), A.Subject },
        new object[] { "text around the block", "junk before\n" + Pem(Leaf) + "trailing junk", Leaf.Subject },
        new object[] { "the same self-signed certificate twice", Pem(A) + Pem(A), A.Subject },
        new object[] { "the same leaf twice", Pem(Leaf) + Pem(Leaf), Leaf.Subject },
        new object[] { "a root alone", Pem(Root), Root.Subject },
        new object[] { "intermediate, root", Pem(Intermediate) + Pem(Root), Intermediate.Subject },
        new object[] { "root, intermediate", Pem(Root) + Pem(Intermediate), Intermediate.Subject },
        new object[] { "leaf, then a root that is not its issuer", Pem(Leaf) + Pem(Root), Leaf.Subject },
        new object[] { "a root that is not its issuer, then the leaf", Pem(Root) + Pem(Leaf), Leaf.Subject },
        new object[] { "no basic constraints", Pem(TestCertificates.NoBasicConstraints), TestCertificates.NoBasicConstraints.Subject },
        new object[] { "byte order mark first", "﻿" + Pem(Leaf), Leaf.Subject },
        new object[] { "a second block that is cut off", Pem(Leaf) + "-----BEGIN CERTIFICATE-----\nMIIB", Leaf.Subject },
        new object[] { "a private key block after it", Pem(Leaf) + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", Leaf.Subject }
    };

    [Theory]
    [MemberData(nameof(SameAnswerFromBoth))]
    public void ToolkitAndOldParserAgree(string what, string text, string oldAnswer)
    {
        Assert.True(oldAnswer == Toolkit(text), what);
        Assert.True(oldAnswer == Plugin(text), what);
    }

    public static IEnumerable<object[]> ToolkitThrowsOldParserAnswered() => new[]
    {
        // Several certificates that could each be the end-entity: the old parser took the first (D28).
        new object[] { "two leaves and their CA", Pem(Leaf) + Pem(Leaf2) + Pem(Intermediate), "throws CaPluginException", Leaf.Subject },
        new object[] { "two leaves of one CA, without it", Pem(Leaf2) + Pem(Leaf), "throws CaPluginException", Leaf2.Subject },
        new object[] { "a leaf and an unrelated self-signed certificate", Pem(Leaf) + Pem(A), "throws CaPluginException", Leaf.Subject },
        new object[] { "an unrelated self-signed certificate, a leaf and its CA", Pem(A) + Pem(Leaf) + Pem(Intermediate), "throws CaPluginException", A.Subject },
        // A block that holds no certificate next to one that does: the old parser skipped the bad block.
        new object[] { "a leaf, then a block that is not a certificate", Pem(Leaf) + NotACertificateBlock, "throws CaPluginException", Leaf.Subject },
        new object[] { "a leaf, then an empty block", Pem(Leaf) + EmptyBlock, "throws CaPluginException", Leaf.Subject },
        // No certificate at all: the old parser answered "".
        new object[] { "a block without its END line", Pem(Leaf).Replace("-----END CERTIFICATE-----", ""), "throws CaPluginException", "" },
        new object[] { "a TRUSTED CERTIFICATE block", Pem(Leaf).Replace("CERTIFICATE", "TRUSTED CERTIFICATE"), "throws CaPluginException", "" },
        new object[] { "line breaks written as backslash n", Pem(Leaf).Replace("\n", "\\n"), "throws CaPluginException", "" },
        new object[] { "text that is neither PEM nor base64", "not a valid pem block at all", "throws CaPluginException", "" }
    };

    [Theory]
    [MemberData(nameof(ToolkitThrowsOldParserAnswered))]
    public void ToolkitThrows_PluginStillAnswersAsTheOldParserDid(string what, string text, string toolkit, string oldAnswer)
    {
        Assert.True(toolkit == Toolkit(text), $"{what}: toolkit gave {Toolkit(text)}");
        Assert.True(oldAnswer == Plugin(text), $"{what}: plugin gave {Plugin(text)}");
    }

    // ---------------------------------------------------------------------
    // The one place the plugin's answer changed in stage M4, recorded as Proposed in the baseline, and after it the
    // one that changed in stage M4 and was restored with toolkit 0.1.0-preview.8. No test from before the stage
    // covered these inputs.
    // ---------------------------------------------------------------------

    public static IEnumerable<object[]> ToolkitReadsWhatTheOldParserDidNot() => new[]
    {
        new object[] { "base64 DER without PEM lines", TestCertificates.Base64(A), A.Subject },
        new object[] { "base64 DER with line breaks, without PEM lines", Convert.ToBase64String(A.RawData, Base64FormattingOptions.InsertLineBreaks), A.Subject },
        new object[] { "a PKCS#7 bundle in base64", Convert.ToBase64String(new X509Certificate2Collection { Leaf, Intermediate, Root }.Export(X509ContentType.Pkcs7)!), Leaf.Subject },
        new object[] { "PEM with indented lines", Pem(Leaf).Replace("\n", "\n  "), Leaf.Subject },
        new object[] { "PEM with blanks where the line breaks were", Pem(Leaf).Replace("\n", " "), Leaf.Subject }
    };

    /// <summary>
    ///     For these the old parser found no PEM block and answered "" (the record was skipped by synchronize, and
    ///     get single record returned no certificate). The toolkit reads them, and the plugin now returns the
    ///     certificate.
    /// </summary>
    [Theory]
    [MemberData(nameof(ToolkitReadsWhatTheOldParserDidNot))]
    public void Difference_ToolkitReadsFormsTheOldParserAnsweredEmptyFor(string what, string text, string newAnswer)
    {
        Assert.True(newAnswer == Toolkit(text), what);
        Assert.True(newAnswer == Plugin(text), what);
    }

    public static IEnumerable<object[]> BadBase64BesideACertificate() => new[]
    {
        new object[] { "a leaf, then a block of bad base64", Pem(Leaf) + MalformedBlock },
        new object[] { "a block of bad base64, then a leaf", MalformedBlock + Pem(Leaf) }
    };

    /// <summary>
    ///     The old parser skipped a block whose text is not base64 and answered with the certificate beside it. The
    ///     toolkit refuses the whole text from <see cref="CertificateChain.Parse(string)" /> and from
    ///     <see cref="PemHelpers.SplitCertificates(string)" /> unless it is told to skip a block it cannot read; the
    ///     plugin tells it to, and answers the certificate as the old parser did.
    /// </summary>
    [Theory]
    [MemberData(nameof(BadBase64BesideACertificate))]
    public void BadBase64BesideACertificate_ToolkitThrowsUnlessToldToSkip_PluginAnswersTheCertificateAsTheOldParserDid(string what, string text)
    {
        Assert.Throws<CaPluginException>(() => CertificateChain.Parse(text));
        Assert.Throws<CaPluginException>(() => PemHelpers.SplitCertificates(text));
        Assert.True(Leaf.Subject == Plugin(text), $"{what}: plugin gave {Plugin(text)}");
    }

    // ---------------------------------------------------------------------
    // Through the operations
    // ---------------------------------------------------------------------

    [Fact]
    public async Task GetSingleRecord_ChainWithCrlfLineEnds_ReturnsTheLeaf()
    {
        var uuid = Guid.NewGuid().ToString();
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            Certificate = TestCertificates.ToApiBase64(Pem(Root, "\r\n") + Pem(Intermediate, "\r\n") + Pem(Leaf, "\r\n")),
            Status = "ACTIVE"
        });

        var record = await MakePlugin(client).GetSingleRecord(uuid);

        Assert.Equal(TestCertificates.Base64(Leaf), record.Certificate);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not base64 at all !!!")]
    public async Task GetSingleRecord_NoCertificateYet_ReturnsNoCertificate(string certificateField)
    {
        // "" is what an order without a certificate has; the record's certificate is null since stage M5 (it was "").
        // Text that is not base64 fails the whole lookup, as before, now with the framework's FormatException.
        var uuid = Guid.NewGuid().ToString();
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            Certificate = certificateField,
            Status = "Pending"
        });
        var plugin = MakePlugin(client);

        if (certificateField.Length == 0)
        {
            var record = await plugin.GetSingleRecord(uuid);
            Assert.Null(record.Certificate);
            Assert.Equal(30, record.Status);
        }
        else
        {
            var error = await Assert.ThrowsAsync<FormatException>(() => plugin.GetSingleRecord(uuid));
            Assert.Contains("Base-64", error.Message);
        }
    }

    [Fact]
    public async Task GetSingleRecord_TextWithoutACertificate_ReturnsNoCertificate()
    {
        var uuid = Guid.NewGuid().ToString();
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            Certificate = TestCertificates.ToApiBase64("not a valid pem block at all"),
            Status = "ACTIVE"
        });

        var record = await MakePlugin(client).GetSingleRecord(uuid);

        Assert.Null(record.Certificate);
        Assert.Equal(40, record.Status);
    }

    [Fact]
    public async Task Synchronize_QueuesTheLeafOfEachChain_AndSkipsWhatHoldsNoCertificate()
    {
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateListResponse
        {
            Results = new List<CertificateResponse>
            {
                new() { Uuid = "chain", Status = "ACTIVE", Certificate = TestCertificates.ToApiBase64(Pem(Root) + Pem(Intermediate) + Pem(Leaf)) },
                new() { Uuid = "crlf-with-bom", Status = "REVOKED", Certificate = TestCertificates.ToApiBase64("﻿" + Pem(Leaf2, "\r\n")) },
                new() { Uuid = "two-unrelated", Status = "ACTIVE", Certificate = TestCertificates.ToApiBase64(Pem(A) + Pem(B)) },
                new() { Uuid = "not-a-certificate-then-leaf", Status = "ACTIVE", Certificate = TestCertificates.ToApiBase64(NotACertificateBlock + Pem(Leaf)) },
                new() { Uuid = "bad-block-only", Status = "ACTIVE", Certificate = TestCertificates.ToApiBase64(MalformedBlock) },
                new() { Uuid = "empty", Status = "ACTIVE", Certificate = "" },
                new() { Uuid = "missing", Status = "ACTIVE", Certificate = null! },
                new() { Uuid = "not-base64", Status = "ACTIVE", Certificate = "not base64 at all !!!" }
            }
        });
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await MakePlugin(client).Synchronize(buffer, null, true, CancellationToken.None);

        Assert.Equal(new[]
        {
            ("chain", TestCertificates.Base64(Leaf)),
            ("crlf-with-bom", TestCertificates.Base64(Leaf2)),
            ("two-unrelated", TestCertificates.Base64(A)),
            ("not-a-certificate-then-leaf", TestCertificates.Base64(Leaf))

        }, buffer.Select(record => (record.CARequestID, record.Certificate)).ToArray());
    }
}
