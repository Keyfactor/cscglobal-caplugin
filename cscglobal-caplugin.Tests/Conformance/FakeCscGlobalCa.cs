// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Keyfactor.CAPlugin.Toolkit.Testing;
using Newtonsoft.Json.Linq;

namespace CscGlobalCAPluginTests.Conformance;

/// <summary>
///     A CSC Global API that exists only in memory, for tests. It answers the seven calls the plugin's client
///     makes, on the same paths and with the same JSON shapes, and signs real certificates from the CSR it is
///     sent with the toolkit's <see cref="FakeCa" />. Put <see cref="Handler" /> behind the plugin's real client.
/// </summary>
/// <remarks>
///     <para>
///         Taken from the client and its models (docs/migration-baseline.md, section 9): the paths and methods;
///         the two credentials, <c>Authorization: Bearer {token}</c> and <c>apikey: {key}</c>, on every request;
///         the fields of each request and response; the <c>csr</c> field as base64 of text; the
///         <c>certificate</c> field as base64 of PEM text; a refusal of a POST or the PUT as status 400 with
///         <c>{ code, description, value }</c>; the status words <c>ACTIVE</c>, <c>Pending</c> and
///         <c>REVOKED</c>; the list filter <c>status=in=(...)[;effectiveDate=ge=yyyy/MM/dd]</c>.
///     </para>
///     <para>
///         Made up, because neither the code nor its tests show what the real CA does. None of it is evidence
///         about CSC Global:
///     </para>
///     <list type="bullet">
///         <item>Wrong or missing credentials are answered 401, an unknown path 404, a wrong method 405.</item>
///         <item>A record that does not exist is answered 404 on the GET and refused with 400 on the PUT.</item>
///         <item>
///             An order is ACTIVE with its certificate as soon as it is placed
///             (<see cref="IssueAtOnce" />). The real CA waits for domain control validation first; with
///             <see cref="IssueAtOnce" /> false the order stays <c>Pending</c> until <see cref="Issue" /> is called.
///         </item>
///         <item>A renewal and a reissue each get a new UUID and leave the earlier order as it was.</item>
///         <item>Revoking an order that is already revoked, or not issued, is refused with 400.</item>
///         <item>A certificate type outside 0 to 9 is refused with 400 (the plugin sends -1 for a product it does not know).</item>
///         <item>
///             The <c>csr</c> text is read as the plugin sends it. A request supplied as base64: base64 lines without the PEM header and
///             footer, which are put around it here. A request supplied as PEM: PEM with its header and footer. Text that arrives with a header is handed to the signer as it
///             arrived; nothing is repaired unless <see cref="RepairsBrokenCsrText" /> is set. A request the signer
///             cannot read is refused with 400.
///         </item>
///         <item>The certificate is returned as the end-entity certificate followed by the issuing root, LF line ends.</item>
///         <item>The date texts, the error codes and every description text.</item>
///         <item>No term, applicant, validation method or custom field is required. The list is never paged.</item>
///     </list>
///     <para>The signing key and the credentials are generated when the object is made and never leave memory.</para>
/// </remarks>
internal sealed class FakeCscGlobalCa : IDisposable
{
    private const string Api = "/dbs/api/v2";

    private readonly object _lock = new();
    // The text is the common name of the root, not a distinguished name.
    private readonly FakeCa _ca = new("Fake CSC Global Issuing CA");
    private readonly List<Order> _orders = new();

    public FakeCscGlobalCa(string apiKey, string bearerToken)
    {
        ApiKey = apiKey;
        BearerToken = bearerToken;
        Handler = new ScriptedHandler(Answer);
    }

    /// <summary>One order at the fake CA.</summary>
    internal sealed class Order
    {
        public string Uuid { get; init; } = string.Empty;
        public string CommonName { get; init; } = string.Empty;
        public string CertificateType { get; init; } = string.Empty;
        public string Status { get; set; } = string.Empty;

        /// <summary>When the order was placed. A test may move it back to make the order old.</summary>
        public DateTime OrderedUtc { get; set; }

        public IssuedCertificate? Issued { get; set; }

        /// <summary>The UUID of the order a renewal or reissue named; null for a new order.</summary>
        public string? Replaces { get; init; }
    }

    public string ApiKey { get; }
    public string BearerToken { get; }

    /// <summary>The network of the fake CA.</summary>
    public ScriptedHandler Handler { get; }

    /// <summary>
    ///     False leaves a new order <c>Pending</c> without a certificate, as the real CA does until validation;
    ///     <see cref="Issue" /> then issues it.
    /// </summary>
    public bool IssueAtOnce { get; set; } = true;

    /// <summary>
    ///     Issues an order that was left <c>Pending</c>: it becomes <c>ACTIVE</c> and its certificate is shown from
    ///     then on. This stands for the validation the real CA waits for; no call of the API does it. An order that
    ///     is already issued or revoked is left as it is.
    /// </summary>
    /// <exception cref="InvalidOperationException">The fake CA has no order with this UUID.</exception>
    public void Issue(string uuid)
    {
        lock (_lock)
        {
            var order = Find(uuid) ?? throw new InvalidOperationException($"The fake CA has no order '{uuid}'.");
            if (order.Status == "Pending") order.Status = "ACTIVE";
        }
    }

    /// <summary>
    ///     True makes the fake CA read a <c>csr</c> text whose PEM header or footer has a line break inside it, by
    ///     dropping every blank before it reads the text. False (the default) hands such text to the signer as it
    ///     arrived, and the signer refuses it. Until defect D25 was fixed (docs/migration-baseline.md, section 14,
    ///     Decided 2026-12-03) the plugin sent such text for a request the Gateway supplied as PEM with header and
    ///     footer, for some lengths of the request; it now sends well-formed PEM, which needs no repair. What the
    ///     real CA did with the broken text was never established, so the default repairs nothing.
    /// </summary>
    public bool RepairsBrokenCsrText { get; set; }

    /// <summary>The custom fields the account defines: label and whether it is mandatory.</summary>
    public List<(string Label, bool Mandatory)> CustomFields { get; } = new();

    public IReadOnlyList<Order> Orders
    {
        get
        {
            lock (_lock)
            {
                return _orders.ToArray();
            }
        }
    }

    /// <summary>Every request that reached the fake CA, as "METHOD path-and-query".</summary>
    public IReadOnlyList<string> Calls =>
        Handler.Requests.Select(r => $"{r.Method.Method} {r.Uri.PathAndQuery}").ToArray();

    public void Dispose()
    {
        Handler.Dispose();
        _ca.Dispose();
    }

    private HttpResponseMessage Answer(RecordedRequest request)
    {
        lock (_lock)
        {
            if (!HasCredentials(request))
                return Error(HttpStatusCode.Unauthorized, "UNAUTHORIZED", "The credentials were not accepted.");

            var path = request.Uri.AbsolutePath;
            var method = request.Method;

            if (path == $"{Api}/tls/registration")
                return method == HttpMethod.Post ? PlaceOrder(request, replaces: false) : WrongMethod();
            if (path == $"{Api}/tls/renewal")
                return method == HttpMethod.Post ? PlaceOrder(request, replaces: true) : WrongMethod();
            if (path == $"{Api}/tls/reissue")
                return method == HttpMethod.Post ? PlaceOrder(request, replaces: true) : WrongMethod();
            if (path == $"{Api}/admin/customfields")
                return method == HttpMethod.Get ? ListCustomFields() : WrongMethod();
            if (path == $"{Api}/tls/certificate")
                return method == HttpMethod.Get ? ListOrders(request.Uri) : WrongMethod();
            if (path.StartsWith($"{Api}/tls/certificate/", StringComparison.Ordinal))
                return method == HttpMethod.Get
                    ? ReadOrder(Uri.UnescapeDataString(path[$"{Api}/tls/certificate/".Length..]))
                    : WrongMethod();
            if (path.StartsWith($"{Api}/tls/revoke/", StringComparison.Ordinal))
                return method == HttpMethod.Put
                    ? Revoke(Uri.UnescapeDataString(path[$"{Api}/tls/revoke/".Length..]))
                    : WrongMethod();

            return Error(HttpStatusCode.NotFound, "NOT_FOUND", "No such resource.");
        }
    }

    private bool HasCredentials(RecordedRequest request)
    {
        return Header(request, "Authorization") == $"Bearer {BearerToken}" && Header(request, "apikey") == ApiKey;
    }

    private static string? Header(RecordedRequest request, string name)
    {
        foreach (var header in request.Headers)
            if (string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase))
                return header.Value;
        return null;
    }

    // POST /tls/registration, /tls/renewal, /tls/reissue. The three requests have the same fields; the last two
    // also carry the uuid of the order they follow.
    private HttpResponseMessage PlaceOrder(RecordedRequest request, bool replaces)
    {
        JObject body;
        try
        {
            body = JObject.Parse(request.Body ?? string.Empty);
        }
        catch (Newtonsoft.Json.JsonException)
        {
            return Refusal("INVALID_REQUEST", "The request body is not a JSON object.", null);
        }

        string? previous = null;
        if (replaces)
        {
            previous = (string?)body["uuid"];
            if (string.IsNullOrEmpty(previous) || Find(previous) == null)
                return Refusal("ORDER_NOT_FOUND", "No order exists with the uuid given.", previous);
        }

        var certificateType = (string?)body["certificateType"];
        if (!int.TryParse(certificateType, out var type) || type < 0 || type > 9)
            return Refusal("INVALID_CERTIFICATE_TYPE", "The certificate type is not one this account can order.",
                certificateType);

        var pem = PemRequestFrom((string?)body["csr"]);
        if (pem == null)
            return Refusal("INVALID_CSR", "The csr field is not base64 text.", null);

        IssuedCertificate issued;
        try
        {
            issued = _ca.Sign(pem);
        }
        catch (Exception)
        {
            // What the signer throws for text it cannot read is not documented.
            return Refusal("INVALID_CSR", "The certificate request could not be read.", null);
        }

        var order = new Order
        {
            Uuid = Guid.NewGuid().ToString(),
            CertificateType = certificateType!,
            OrderedUtc = DateTime.UtcNow,
            Replaces = previous,
            CommonName = CommonNameOf(issued.Subject),
            Status = IssueAtOnce ? "ACTIVE" : "Pending",
            // The certificate exists from the start and is shown once the order is ACTIVE.
            Issued = issued
        };
        _orders.Add(order);

        return Json(HttpStatusCode.OK, new JObject
        {
            ["result"] = new JObject
            {
                ["commonName"] = order.CommonName,
                ["status"] = new JObject
                {
                    ["code"] = "SUBMITTED",
                    ["message"] = "The order was received.",
                    ["additionalInformation"] = null,
                    ["uuid"] = order.Uuid
                },
                ["certificateType"] = order.CertificateType,
                ["price"] = new JObject { ["currency"] = "USD", ["total"] = 0 },
                ["dcvDetails"] = new JArray
                {
                    new JObject { ["domainName"] = order.CommonName, ["actionNeeded"] = IssueAtOnce ? "N" : "Y" }
                }
            }
        });
    }

    // The csr field is base64 of the text the plugin built. For a request the Gateway supplies as base64 the
    // plugin sends the base64 lines without the PEM header and footer; they are added here. Text that already
    // has a header (a request supplied as PEM) is used as it arrived.
    private string? PemRequestFrom(string? csrField)
    {
        if (string.IsNullOrWhiteSpace(csrField)) return null;

        string text;
        try
        {
            text = Encoding.UTF8.GetString(Convert.FromBase64String(csrField));
        }
        catch (FormatException)
        {
            return null;
        }

        if (RepairsBrokenCsrText)
        {
            // Every blank and line break is dropped, in the header and footer too, and they are written anew.
            var packed = new string(text.Where(c => !char.IsWhiteSpace(c)).ToArray())
                .Replace("-----BEGINCERTIFICATEREQUEST-----", string.Empty)
                .Replace("-----ENDCERTIFICATEREQUEST-----", string.Empty);
            return $"-----BEGIN CERTIFICATE REQUEST-----\n{packed}\n-----END CERTIFICATE REQUEST-----\n";
        }

        if (text.Contains("-----BEGIN", StringComparison.Ordinal)) return text;
        return $"-----BEGIN CERTIFICATE REQUEST-----\n{text.Trim()}\n-----END CERTIFICATE REQUEST-----\n";
    }

    private static string CommonNameOf(string subject)
    {
        try
        {
            foreach (var part in new X500DistinguishedName(subject).EnumerateRelativeDistinguishedNames())
                if (part.GetSingleElementType().Value == "2.5.4.3")
                    return part.GetSingleElementValue() ?? subject;
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or InvalidOperationException)
        {
            // Not a name that can be taken apart: the whole subject stands for the common name.
        }

        return subject;
    }

    // GET /admin/customfields
    private HttpResponseMessage ListCustomFields()
    {
        var fields = new JArray();
        foreach (var (label, mandatory) in CustomFields)
            fields.Add(new JObject { ["label"] = label, ["mandatory"] = mandatory });
        return Json(HttpStatusCode.OK, new JObject { ["customFields"] = fields });
    }

    // GET /tls/certificate/{uuid}
    private HttpResponseMessage ReadOrder(string uuid)
    {
        var order = Find(uuid);
        return order == null
            ? Error(HttpStatusCode.NotFound, "CERTIFICATE_NOT_FOUND", "No certificate exists with the uuid given.")
            : Json(HttpStatusCode.OK, Describe(order));
    }

    // GET /tls/certificate?filter=status=in=(ACTIVE,REVOKED)[;effectiveDate=ge=yyyy/MM/dd]
    private HttpResponseMessage ListOrders(Uri uri)
    {
        var query = Uri.UnescapeDataString(uri.Query.TrimStart('?'));
        HashSet<string>? statuses = null;
        DateTime? effectiveFrom = null;

        if (query.StartsWith("filter=", StringComparison.Ordinal))
            foreach (var term in query["filter=".Length..].Split(';', StringSplitOptions.RemoveEmptyEntries))
                if (term.StartsWith("status=in=(", StringComparison.Ordinal) && term.EndsWith(')'))
                {
                    statuses = term["status=in=(".Length..^1].Split(',').ToHashSet(StringComparer.Ordinal);
                }
                else if (term.StartsWith("effectiveDate=ge=", StringComparison.Ordinal) &&
                         DateTime.TryParseExact(term["effectiveDate=ge=".Length..], "yyyy/MM/dd",
                             System.Globalization.CultureInfo.InvariantCulture,
                             System.Globalization.DateTimeStyles.None, out var from))
                {
                    effectiveFrom = from;
                }
                else
                {
                    return Refusal("INVALID_FILTER", "The filter could not be read.", term);
                }
        else if (query.Length > 0)
            return Refusal("INVALID_FILTER", "The filter could not be read.", query);

        var results = new JArray();
        foreach (var order in _orders)
        {
            if (statuses != null && !statuses.Contains(order.Status)) continue;
            if (effectiveFrom != null && EffectiveDate(order) < effectiveFrom) continue;
            results.Add(Describe(order));
        }

        return Json(HttpStatusCode.OK, new JObject
        {
            ["meta"] = new JObject { ["numResults"] = results.Count },
            ["results"] = results
        });
    }

    // PUT /tls/revoke/{uuid}
    private HttpResponseMessage Revoke(string uuid)
    {
        var order = Find(uuid);
        if (order == null)
            return Refusal("CERTIFICATE_NOT_FOUND", "No certificate exists with the uuid given.", uuid);
        if (order.Status == "REVOKED")
            return Refusal("ALREADY_REVOKED", "The certificate is already revoked.", uuid);
        if (order.Status != "ACTIVE" || order.Issued == null)
            return Refusal("NOT_ISSUED", "The certificate is not issued and cannot be revoked.", uuid);

        // The plugin sends no reason, so none is recorded.
        _ca.Revoke(order.Issued.SerialHex, null);
        order.Status = "REVOKED";

        return Json(HttpStatusCode.OK, new JObject
        {
            ["revokeSuccess"] = new JObject
            {
                ["commonName"] = order.CommonName,
                ["certificateType"] = order.CertificateType,
                ["status"] = order.Status
            }
        });
    }

    private Order? Find(string uuid) => _orders.Find(o => string.Equals(o.Uuid, uuid, StringComparison.Ordinal));

    private static DateTime EffectiveDate(Order order) =>
        (order.Issued?.NotBefore.UtcDateTime ?? order.OrderedUtc).Date;

    private JObject Describe(Order order)
    {
        var shown = order.Status is "ACTIVE" or "REVOKED" ? order.Issued : null;
        return new JObject
        {
            ["uuid"] = order.Uuid,
            ["commonName"] = order.CommonName,
            ["additionalNames"] = new JArray(),
            ["certificateType"] = order.CertificateType,
            ["status"] = order.Status,
            ["effectiveDate"] = shown == null ? null : EffectiveDate(order).ToString("yyyy/MM/dd"),
            ["expirationDate"] = shown?.NotAfter.UtcDateTime.ToString("yyyy/MM/dd"),
            ["businessUnit"] = null,
            ["orderedBy"] = "fake",
            ["orderDate"] = order.OrderedUtc.ToString("o"),
            ["serverSoftware"] = "-1",
            ["certificate"] = shown == null ? null : Convert.ToBase64String(Encoding.UTF8.GetBytes(Bundle(shown)))
        };
    }

    // The end-entity certificate, then the root that signed it.
    private string Bundle(IssuedCertificate issued)
    {
        static string Lf(string pem) => pem.Replace("\r\n", "\n").Trim() + "\n";
        return Lf(issued.Pem) + Lf(_ca.RootPem);
    }

    private static HttpResponseMessage WrongMethod() =>
        Error(HttpStatusCode.MethodNotAllowed, "METHOD_NOT_ALLOWED", "The method is not allowed on this resource.");

    // How the CA refuses a POST or the PUT: status 400 and an error object.
    private static HttpResponseMessage Refusal(string code, string description, string? value) =>
        Json(HttpStatusCode.BadRequest, new JObject { ["code"] = code, ["description"] = description, ["value"] = value });

    private static HttpResponseMessage Error(HttpStatusCode status, string code, string description) =>
        Json(status, new JObject { ["code"] = code, ["description"] = description });

    private static HttpResponseMessage Json(HttpStatusCode status, JObject body) =>
        ScriptedHandler.Json(status, body.ToString(Newtonsoft.Json.Formatting.None));
}
