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

    private static byte[] Der()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSigningRequest();
    }
}
