// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Security.Cryptography;
using System.Text;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     <see cref="RequestManager.Pemify" />, the text of the "csr" field before it is base64 encoded, since defect
///     D25 was fixed (docs/migration-baseline.md, section 14, Decided 2026-12-03). One line of base64 without a
///     header gives what it always gave; a request written as PEM comes out as well-formed PEM.
/// </summary>
public class PemifyTests
{
    private const string Header = "-----BEGIN CERTIFICATE REQUEST-----";
    private const string Footer = "-----END CERTIFICATE REQUEST-----";

    // A copy of the expression Pemify was until 2026-12-03, kept here to compare with. Do not "fix" it.
    private static string AsItWas(string ss) =>
        ss.Length <= 64 ? ss : ss.Substring(0, 64) + "\n" + AsItWas(ss.Substring(64));

    private const string Base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    // Text of the length given made of base64 characters, different at each position of a line.
    private static string Base64Characters(int length)
    {
        var text = new StringBuilder(length);
        for (var i = 0; i < length; i++) text.Append(Base64Alphabet[(i * 7 + i / 64) % 64]);
        return text.ToString();
    }

    private static string Lines(string text, int width, string lineEnd)
    {
        var lines = new List<string>();
        for (var start = 0; start < text.Length; start += width)
            lines.Add(text.Substring(start, Math.Min(width, text.Length - start)));
        return string.Join(lineEnd, lines);
    }

    // Well-formed: the header line, lines of exactly 64 base64 characters and a last one of 1 to 64, the footer
    // line, "\n" between them and nothing after the footer. Returns the base64 between the two lines.
    private static string AssertWellFormedPem(string pem, string label, string what)
    {
        Assert.False(pem.Contains('\r'), $"{what}: a carriage return");
        var lines = pem.Split('\n');
        Assert.True(lines.Length >= 3, $"{what}: {lines.Length} lines");
        Assert.True(lines[0] == $"-----BEGIN {label}-----", $"{what}: header '{lines[0]}'");
        Assert.True(lines[^1] == $"-----END {label}-----", $"{what}: footer '{lines[^1]}'");
        for (var i = 1; i < lines.Length - 1; i++)
        {
            var last = i == lines.Length - 2;
            Assert.True(last ? lines[i].Length is >= 1 and <= 64 : lines[i].Length == 64,
                $"{what}: line {i} has {lines[i].Length} characters");
            Assert.True(lines[i].All(c => Base64Alphabet.Contains(c) || c == '='), $"{what}: line {i} is not base64");
        }

        return string.Concat(lines[1..^1]);
    }

    // ---------------------------------------------------------------------
    // One line of base64 without a header: exactly as before.
    // ---------------------------------------------------------------------

    [Fact]
    public void OneLineOfBase64_WithoutHeader_IsExactlyWhatItAlwaysWas_ForEveryLengthFrom1To400()
    {
        for (var length = 1; length <= 400; length++)
        {
            var csr = Base64Characters(length);
            var result = RequestManager.Pemify(csr);

            Assert.True(AsItWas(csr) == result, $"length {length}");
            Assert.False(result.EndsWith('\n'), $"length {length}: a line break at the end");
        }
    }

    [Theory]
    [InlineData(1, "")]
    [InlineData(63, "")]
    [InlineData(64, "")]
    [InlineData(65, "64|1")]
    [InlineData(128, "64|64")]
    [InlineData(129, "64|64|1")]
    [InlineData(192, "64|64|64")]
    public void OneLineOfBase64_WithoutHeader_AtTheEdges(int length, string expectedLineLengths)
    {
        var csr = Base64Characters(length);

        var result = RequestManager.Pemify(csr);

        if (expectedLineLengths.Length == 0)
            Assert.Equal(csr, result);
        else
            Assert.Equal(expectedLineLengths, string.Join("|", result.Split('\n').Select(line => line.Length)));
        Assert.Equal(csr, result.Replace("\n", string.Empty));
    }

    [Theory]
    [InlineData(1024)]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void ARealRequest_AsOneLineOfBase64_IsExactlyWhatItAlwaysWas(int keySize)
    {
        var csr = Convert.ToBase64String(TestCsr.Der("CN=one-line.example.com, O=Example", keySize));

        var result = RequestManager.Pemify(csr);

        Assert.Equal(AsItWas(csr), result);
        Assert.Equal(AsItWas(TestCsr.Base64), RequestManager.Pemify(TestCsr.Base64));
    }

    // ---------------------------------------------------------------------
    // Null and empty: as before.
    // ---------------------------------------------------------------------

    [Fact]
    public void EmptyText_IsReturnedAsItIs_AsItAlwaysWas()
    {
        Assert.Equal(string.Empty, AsItWas(string.Empty));
        Assert.Equal(string.Empty, RequestManager.Pemify(string.Empty));
    }

    [Fact]
    public void Null_ThrowsNullReferenceException_AsItAlwaysDid()
    {
        Assert.Throws<NullReferenceException>(() => AsItWas(null!));
        Assert.Throws<NullReferenceException>(() => RequestManager.Pemify(null!));
    }

    // ---------------------------------------------------------------------
    // PEM with header and footer: well-formed PEM of the same request.
    // ---------------------------------------------------------------------

    // Real requests, made once: subjects of 1 to 70 characters with one key, and four key sizes. Their base64
    // has many lengths, some a multiple of 64 and most not.
    private static readonly Lazy<List<byte[]>> RealRequests = new(() =>
    {
        using var key = RSA.Create(2048);
        return Enumerable.Range(1, 70)
            .Select(n => TestCsr.Der($"CN={new string('a', n)}.example.com", key))
            .Concat(new[] { 1024, 2048, 3072, 4096 }.Select(size => TestCsr.Der(TestCsr.Subject, size)))
            .ToList();
    });

    public static IEnumerable<object[]> PemShapes()
    {
        foreach (var label in new[] { "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST" })
        foreach (var lineEnd in new[] { "\n", "\r\n" })
        foreach (var width in new[] { 64, 76, 48, 1, 100000 })
            yield return new object[] { label, lineEnd, width };
    }

    [Theory]
    [MemberData(nameof(PemShapes))]
    public void ARealRequest_AsPem_ComesOutAsWellFormedPemOfTheSameRequest(string label, string lineEnd, int width)
    {
        var bodyLengths = new HashSet<int>();

        foreach (var der in RealRequests.Value)
        {
            var given = TestCsr.Pem(der, label, lineEnd, width);
            var base64 = Convert.ToBase64String(der);
            bodyLengths.Add(base64.Length);

            foreach (var (form, text) in new[]
                     {
                         ("as written", given),
                         ("no line end after the footer", given.TrimEnd('\r', '\n')),
                         ("blanks around it", "  \t" + lineEnd + given + "  " + lineEnd + lineEnd)
                     })
            {
                var what = $"{label}, width {width}, {(lineEnd == "\n" ? "LF" : "CRLF")}, {base64.Length} characters, {form}";

                var result = RequestManager.Pemify(text);

                Assert.True(base64 == AssertWellFormedPem(result, label, what), $"{what}: the base64 differs");
                Assert.True($"-----BEGIN {label}-----\n{AsItWas(base64)}\n-----END {label}-----" == result, what);

                // Read as PEM by the framework: one block, this label, the bytes that went in.
                var fields = PemEncoding.Find(result);
                Assert.True(label == result[fields.Label], what);
                Assert.True(fields.Location.Start.Value == 0 && fields.Location.End.Value == result.Length, what);
                Assert.True(der.AsSpan().SequenceEqual(Convert.FromBase64String(result[fields.Base64Data])),
                    $"{what}: the DER differs");
            }
        }

        Assert.True(bodyLengths.Count >= 20, $"Only {bodyLengths.Count} different lengths were tried.");
    }

    [Fact]
    public void Pem_WithABodyOfEveryLengthFrom1To400_KeepsHeaderAndFooterWhole_WhereHalfOfThemWereBroken()
    {
        var brokenBefore = 0;
        for (var length = 1; length <= 400; length++)
        {
            var body = Base64Characters(length);
            foreach (var lineEnd in new[] { "\n", "\r\n" })
            {
                var given = $"{Header}{lineEnd}{Lines(body, 64, lineEnd)}{lineEnd}{Footer}{lineEnd}";
                if (lineEnd == "\n" && !AsItWas(given).Contains(Footer)) brokenBefore++;

                var result = RequestManager.Pemify(given);

                Assert.True($"{Header}\n{AsItWas(body)}\n{Footer}" == result, $"length {length}");
                Assert.Equal(body, AssertWellFormedPem(result, "CERTIFICATE REQUEST", $"length {length}"));
            }
        }

        // What D25 was: the old expression put a line break inside the footer for about half of these.
        Assert.InRange(brokenBefore, 150, 250);
    }

    [Fact]
    public void Pem_OnOneLineWithoutLineBreaks_ComesOutAsWellFormedPem()
    {
        var der = TestCsr.Der(TestCsr.Subject);
        var base64 = Convert.ToBase64String(der);

        var result = RequestManager.Pemify($"{Header}{base64}{Footer}");

        Assert.Equal($"{Header}\n{AsItWas(base64)}\n{Footer}", result);
    }

    [Fact]
    public void Pem_WithNothingBetweenHeaderAndFooter_IsTheTwoLines()
    {
        Assert.Equal($"{Header}\n{Footer}", RequestManager.Pemify($"{Header}\r\n{Footer}\r\n"));
    }

    // ---------------------------------------------------------------------
    // Base64 with line breaks and no header: as one line of the same base64.
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("\n", 64)]
    [InlineData("\r\n", 64)]
    [InlineData("\n", 76)]
    [InlineData("\r\n", 76)]
    [InlineData("\n", 20)]
    [InlineData("\r\n", 1)]
    public void Base64WithLineBreaks_WithoutHeader_IsWhatOneLineOfTheSameBase64Gives_AndNoHeaderIsAdded(string lineEnd,
        int width)
    {
        foreach (var keySize in new[] { 1024, 2048, 3072 })
        {
            var oneLine = Convert.ToBase64String(TestCsr.Der(TestCsr.Subject, keySize));
            var broken = Lines(oneLine, width, lineEnd);

            foreach (var text in new[] { broken, broken + lineEnd, " " + lineEnd + broken + lineEnd + "\t " })
            {
                var result = RequestManager.Pemify(text);

                Assert.Equal(RequestManager.Pemify(oneLine), result);
                Assert.Equal(AsItWas(oneLine), result);
                Assert.DoesNotContain("-----", result);
            }
        }
    }

    [Fact]
    public void Base64WithLineBreaks_WithoutHeader_ForEveryLengthFrom1To400()
    {
        for (var length = 1; length <= 400; length++)
        {
            var oneLine = Base64Characters(length);

            Assert.True(AsItWas(oneLine) == RequestManager.Pemify(Lines(oneLine, 76, "\r\n") + "\r\n"), $"length {length}");
        }
    }

    // ---------------------------------------------------------------------
    // Text with a PEM boundary that is not one request with matching header and footer: nothing was decided for
    // it, so it is cut every 64 characters as it came, as every text was before.
    // ---------------------------------------------------------------------

    public static IEnumerable<object[]> OtherTexts()
    {
        var body = Lines(Base64Characters(300), 64, "\n");
        return new[]
        {
            new object[] { "another label", $"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n" },
            new object[] { "labels that differ", $"-----BEGIN NEW CERTIFICATE REQUEST-----\n{body}\n{Footer}\n" },
            new object[] { "no footer", $"{Header}\n{body}\n" },
            new object[] { "no header", $"{body}\n{Footer}\n" },
            new object[] { "text before the header", $"subject=CN=a\n{Header}\n{body}\n{Footer}\n" },
            new object[] { "two requests", $"{Header}\n{body}\n{Footer}\n{Header}\n{body}\n{Footer}\n" }
        };
    }

    [Theory]
    [MemberData(nameof(OtherTexts))]
    public void OtherTextWithAPemBoundary_IsCutEvery64CharactersAsItCame_AsItAlwaysWas(string what, string text)
    {
        Assert.True(AsItWas(text) == RequestManager.Pemify(text), what);
    }
}
