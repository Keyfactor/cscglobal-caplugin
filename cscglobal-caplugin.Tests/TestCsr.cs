// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CscGlobalCAPluginTests;

/// <summary>
///     A real certificate request for the enrollment tests. Since stage M5, run 5 the base class reads the CSR and
///     checks its signature before any call to the CA, so a placeholder text is refused. The request is made once
///     per test run, for a fixed subject, with a key that exists only in memory and is thrown away.
/// </summary>
internal static class TestCsr
{
    /// <summary>The subject of the request.</summary>
    public const string Subject = "CN=new.example.com, O=Example";

    /// <summary>
    ///     The PKCS#10 request (RSA 2048, SHA-256) as one line of base64 without header or footer: the form the
    ///     plugin has always been written for (baseline D25, Q8).
    /// </summary>
    public static readonly string Base64 = Convert.ToBase64String(Der());

    /// <summary>The same kind of request with the last byte of its signature changed, so that it does not verify.</summary>
    public static string WithABrokenSignature()
    {
        var der = Der();
        der[^1] ^= 0xFF;
        return Convert.ToBase64String(der);
    }

    /// <summary>
    ///     A PKCS#10 request (SHA-256) for the subject given, in DER, with a new RSA key of the size given that is
    ///     thrown away. Another subject or key size gives a request of another length.
    /// </summary>
    public static byte[] Der(string subject, int rsaKeySize = 2048)
    {
        using var key = RSA.Create(rsaKeySize);
        return Der(subject, key);
    }

    /// <summary>The same for a key the caller keeps, so that many requests need one key only.</summary>
    public static byte[] Der(string subject, RSA key) =>
        new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSigningRequest();

    /// <summary>
    ///     A request in DER written as PEM: the header line for the label, the base64 in lines of the width
    ///     given, the footer line, each line ended as given, the last one too.
    /// </summary>
    public static string Pem(byte[] der, string label = "CERTIFICATE REQUEST", string lineEnd = "\n", int width = 64)
    {
        var base64 = Convert.ToBase64String(der);
        var text = new System.Text.StringBuilder($"-----BEGIN {label}-----{lineEnd}");
        for (var start = 0; start < base64.Length; start += width)
            text.Append(base64, start, Math.Min(width, base64.Length - start)).Append(lineEnd);
        return text.Append($"-----END {label}-----{lineEnd}").ToString();
    }

    private static byte[] Der() => Der(Subject);
}
