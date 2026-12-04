# Migration baseline: what the CSC Global plugin does today

Written in stage M0 from the code and tests on branch `feature/toolkit-migration` (head `8b80e65`), 2026-12-03. No code
was changed. Nothing here was checked against the real CSC Global API; the code and its tests are the only evidence.

File abbreviations used for references (`P:114` means line 114 of the plugin class):

| Abbrev. | File |
|---|---|
| P | `cscglobal-caplugin/CSCGlobalCAPlugin.cs` |
| RM | `cscglobal-caplugin/RequestManager.cs` |
| C | `cscglobal-caplugin/Client/CscGlobalClient.cs` |
| K | `cscglobal-caplugin/Constants.cs` |
| F | `cscglobal-caplugin/FlowLogger.cs` |
| M/… | `cscglobal-caplugin/Client/Models/….cs` |
| PROJ | `cscglobal-caplugin/CSCGlobalCAPlugin.csproj` |
| TPROJ | `cscglobal-caplugin.Tests/CSCGlobalCAPlugin.Tests.csproj` |
| TP | `cscglobal-caplugin.Tests/CSCGlobalCAPluginTests.cs` |
| TRM | `cscglobal-caplugin.Tests/RequestManagerTests.cs` |
| TC | `cscglobal-caplugin.Tests/CscGlobalClientTests.cs` |
| TF | `cscglobal-caplugin.Tests/FlowLoggerTests.cs` |
| IM | `integration-manifest.json` |

Gateway status numbers (`Keyfactor.PKI.Enums.EJBCA.EndEntityStatus`, read from the referenced Keyfactor.PKI 8.1.1
assembly): NEW 10, FAILED 11, INITIALIZED 20, INPROCESS 30, GENERATED 40, REVOKED 50, EXTERNALVALIDATION 90.

---

## 1. Build

| Item | Value | Where |
|---|---|---|
| Plugin target frameworks | `net6.0;net8.0;net10.0` | PROJ:6 |
| Test target framework | `net8.0` | TPROJ:4 |
| Root namespace | `Keyfactor.Extensions.CAPlugin.CSCGlobal` | PROJ:7 |
| Nullable / implicit usings | enabled in both projects | PROJ:9-10, TPROJ:5-6 |
| Configurations | `Debug;Release;DebugAndPush` | PROJ:11 |
| `CopyLocalLockFileAssemblies` | true | PROJ:8 |
| `manifest.json` | copied to output always | PROJ:33-37 |
| Internals visible to | `CSCGlobalCAPlugin.Tests` | `cscglobal-caplugin/AssemblyInfo.cs`:10 |
| Gateway entry point | `CSCGlobalCAPlugin.dll`, type `Keyfactor.Extensions.CAPlugin.CSCGlobal.CSCGlobalCAPlugin` | `cscglobal-caplugin/manifest.json`:5-6 |

Package references, plugin:

| Package | net8.0 / net10.0 | net6.0 | Where |
|---|---|---|---|
| Keyfactor.AnyGateway.IAnyCAPlugin | 3.1.0 | 3.1.0 | PROJ:21, 27 |
| Keyfactor.PKI | 8.1.1 | 6.3.0 | PROJ:22, 28 |
| Newtonsoft.Json | 13.0.4 | 13.0.4 | PROJ:23, 29 |

`Keyfactor.Logging` (`LogHandler`, used at P:17, RM:13, C:14) is not referenced directly; it arrives transitively.

Package references, tests (TPROJ:13-23): Microsoft.NET.Test.Sdk 17.11.1, Moq 4.20.72, xunit 2.9.2,
xunit.runner.visualstudio 2.8.2, coverlet.collector 6.0.2; project reference to the plugin (TPROJ:27).

There is no `nuget.config`, `Directory.Packages.props`, `Directory.Build.props` or `global.json` in the repository.

Machine-specific or odd:

- PROJ:15-17: a post-build `Exec` that runs `PowerShell -ExecutionPolicy Bypass -File "C:\Users\mkachkaev\source\repos\scripts\SyncScriptCSC.ps1"`
  when the configuration is `DebugAndPush`. The path is one developer's machine. The solution maps the plugin project to
  `DebugAndPush` (`cscglobal-caplugin.sln`:26-27).
- IM:6 and IM:8: the key `"status"` appears twice (`pilot`, then `production`).
- IM:11: `gateway_framework` is `24.2.0`. IM:12-13: release project and directory.
- Two change logs: `CHANGELOG.md` (root, current, v1.2.0 at the top) and `cscglobal-caplugin/CHANGELOG.md` (stale, ends at v1.1.0).
- Directories `cscglobal-caplugin.MockData/` and `cscglobal-caplugin.MockServer/` exist on disk holding only ignored
  `bin`/`obj` output; they are not tracked on this branch and not in the solution.
- The toolkit packages (0.1.0-preview.2) ship `lib/net8.0` only and the Gateway package depends on
  Keyfactor.AnyGateway.IAnyCAPlugin 3.3.0, Keyfactor.Logging 1.3.0 and Keyfactor.PKI 8.3.1 (package `.nuspec` files).
  See open questions Q1 and Q2.

---

## 2. CA connection settings

Names are the string values in K:12-18. Annotations come from `GetCAConnectorAnnotations` (P:686-740). "Secret" means
`Hidden = true` in the annotation.

| Name (exact) | Annotation type | Annotation default | Secret | Read at | Parsing | Missing | Malformed |
|---|---|---|---|---|---|---|---|
| `Enabled` | String (P:695) | `"true"` (P:694) | no | `Initialize` P:67-74; again from the passed dictionary in `ValidateCAConnectionInfo` P:632-636 and `ValidateProductInfo` P:656-660 | `bool.TryParse(value?.ToString())` | true (P:67) | `Initialize`: warning naming the raw value, stays true (P:73). The two validate methods: silently treated as true (P:632-636, 656-660) |
| `CscGlobalUrl` | String (P:702) | `""` | no | client constructor C:40, only when the `ApiKey` key exists (C:38) | `new Uri(value.ToString())`, used as `HttpClient.BaseAddress` (C:290) | `KeyNotFoundException` from C:40 | null value: `NullReferenceException`; empty or not absolute: `UriFormatException`. No https check. All surface inside whatever operation first touches the client (P:41) |
| `ApiKey` | String (P:709) | `""` | **yes** (P:707) | C:38, C:41 | `ToString()`; sent as header `apikey` (C:296) | Client logs an Error and stays unconfigured (C:46-49); the next call throws `NullReferenceException` because `RestClient` is null (tests TC:73-88) | Empty string is accepted and sent |
| `BearerToken` | String (P:716) | `""` | **yes** (P:714) | C:42 | `ToString()`; sent as `Authorization: Bearer <value>` (C:295) | `KeyNotFoundException` from C:42 | null: `NullReferenceException`. Empty accepted |
| `DefaultPageSize` | String (P:723) | `"100"` | no | **never read** (only K:16 and the annotation P:718-724) | none | no effect | no effect |
| `SyncFilterDays` | Number (P:730) | `"5"` | no | `Initialize` P:77-89; used P:175 | `int.TryParse(value?.ToString())` | Property stays 0; synchronize then uses 5 (P:175) | Warning, property unchanged (P:87). Zero or negative: accepted by `Initialize`, replaced by 5 at P:175. The property is not reset at the start of `Initialize`, unlike the other two |
| `RenewalWindowDays` | Number (P:737) | `"30"` | no | `Initialize` P:91-99; used P:443 | `int.TryParse(...) && > 0` (P:94) | 30 (P:91) | Not a number, zero or negative: warning, 30 (P:97; tests TP:157-167) |

Since stage M2 the settings are declared in `cscglobal-caplugin/CscGlobalConfig.cs` and bound by the toolkit's
`ConfigBinder` through `CscGlobalConfig.Bind` (removed in the M8 review fixes: the base class binds them in `Initialize`, with the plugin's `LenientSettings` and `CaseSensitiveSettings`); the table above and its line numbers describe the code before that. The
differences are in section 14. `CscGlobalUrl`, `ApiKey` and `BearerToken` are bound, but the client still reads them from
the Gateway's dictionary (C:38-42) until stage M3.

Since stage M3 the client is built from the bound `CscGlobalConfig` and no longer reads the dictionary. A setting the
Gateway did not supply reaches the client as an empty string. Section 9 describes the client as it is now; the
differences are in section 14.

Other facts:

- `CAConnectionData` null: the client logs an Error and stays unconfigured (C:32-36). `Initialize` itself would throw
  `NullReferenceException` at P:68 first.
- `Initialize` throws `ArgumentNullException` for a null config provider or a null certificate data reader (P:63-64).
- The manifest and README list only `CscGlobalUrl`, `ApiKey`, `BearerToken`, `DefaultPageSize`, `SyncFilterDays`
  (IM:16-37, `README.md`:85-89). `Enabled` and `RenewalWindowDays` are offered by the code but are in neither.
- No connection setting is validated when an operator saves the CA (section 6.2).

---

## 3. Enrollment (template) parameters

Names are the constants at K:54-65; annotations from `GetTemplateParameterAnnotations` (P:743-843). Every annotation
has `Hidden = false` and default `string.Empty`. All are `String` except `Term`, which is `Number` (P:752). All are
read with `GetOptionalParam` (RM:33-39): a missing key or a null `ProductParameters` gives `""`.

| Name (exact) | Sent to the CA as | Where read |
|---|---|---|
| `Term` | `term` | RM:316, 395, 466 |
| `Applicant First Name` | `applicantFirstName` | RM:317, 396, 467 |
| `Applicant Last Name` | `applicantLastName`. Its **presence as a key** also gates renewal and reissue (P:471, P:504) | RM:318, 397, 468 |
| `Applicant Email Address` | `applicantEmailAddress` | RM:319, 398, 469 |
| `Applicant Phone` | `applicantPhoneNumber` | RM:320, 399, 470 |
| `Domain Control Validation Method` | `domainControlValidation.methodType` and each SAN's `domainControlValidation.methodType`; compared upper-cased with `"EMAIL"` (RM:425) | RM:308, 386, 457, 415 |
| `Organization Contact` | `organizationContact` | RM:323, 402, 473 |
| `Business Unit` | `businessUnit` | RM:324, 403, 474 |
| `Notification Email(s) Comma Separated` | `notifications.additionalNotificationEmails`, split on `,` without trimming; empty gives an empty list | RM:365-372 |
| `CN DCV Email` | `domainControlValidation.emailAddress`, and the fallback for each SAN | RM:307, 385, 456, 416 |
| `Organization Country` | `evCertificateDetails.country`, only for certificate types 3 and 7 | RM:485, RM:31, 328 |
| `Addtl Sans Comma Separated DCV Emails` | Per-SAN `domainControlValidation.emailAddress`, only for multi-name types with method `EMAIL`; read with the constant K:65 | RM:427-435 |

Parameters read but not annotated:

- `PriorCertSN` (P:359-363, 375, 476-477, 506-507): the serial number of the certificate being replaced.
- Every CSC "custom field": the labels come from the CA at enrollment (`GET /dbs/api/v2/admin/customfields`) and each
  label is looked up as a product parameter name (RM:50-58). A field the CA marks mandatory and that is absent throws
  (RM:60-65). These names are not known at build time.

Renamed in the past (root `CHANGELOG.md`:19): `CN DCV Email (admin@boingy.com)` became `CN DCV Email`, and
`Aplicant Pgone (+nn.nnnnnnnn)` became `Applicant Phone`. The code accepts neither old name today.
(The first old name is written here, in Q17 and in `CHANGELOG.md` exactly as it shipped, the address inside it
included: it is the name of a parameter of an earlier release, not an example address. For part of 2026-12-03
the three places had a documentation address inside the name, which was not the name that shipped; the owner
had the original put back the same day. `tools/ci-checks.allow` has an entry for each of the two files.)

Since stage M5 (run 7) the twelve parameters are declared in `cscglobal-caplugin/CscGlobalProductConfig.cs` and the
base class builds the annotations from that class (`ProductConfigType`): the same names, order, comments, types,
defaults and hidden flags (section 6.20). The values are still read with `GetOptionalParam` from the parameters as
the Gateway sent them. From run 5 until toolkit 0.1.0-preview.9 the base class handed those over in a dictionary
that matched names without regard to case (section 14, found in run 7). Since toolkit 0.1.0-preview.10
(2026-12-03) the names follow `CaseSensitiveSettings`, which the plugin has on: they are matched in exact case, as
before the migration.

---

## 4. Product ids

Offered (`ProductIDs.productIds`, K:23-35) and the certificate type code sent to the CA (`ProductIdToCodeMap`, RM:334-346):

| Product id | Code | SANs sent (RM:28) | EV details sent (RM:31) |
|---|---|---|---|
| `CSC TrustedSecure OV` | 0 | no | no |
| `CSC TrustedSecure OV Wildcard` | 1 | no | no |
| `CSC TrustedSecure OV, Multiple Names` | 2 | yes | no |
| `CSC TrustedSecure EV` | 3 | no | yes |
| `CSC TrustedSecure DV` | 4 | no | no |
| `CSC TrustedSecure DV Wildcard` | 5 | no | no |
| `CSC TrustedSecure DV, Multiple Names` | 6 | yes | no |
| `CSC TrustedSecure EV, Multiple Names` | 7 | yes | yes |
| `CSC TrustedSecure OV Wildcard, Multiple Names` | 8 | yes | no |
| `CSC TrustedSecure DV Wildcard, Multiple Names` | 9 | yes | no |

Older names accepted (`legacyProductIdAliases`, K:39-49), each resolved to the canonical name first (RM:350-353):

| Older name | Canonical |
|---|---|
| `CSC TrustedSecure Premium Certificate` | `CSC TrustedSecure OV` |
| `CSC TrustedSecure Premium Wildcard Certificate` | `CSC TrustedSecure OV Wildcard` |
| `CSC TrustedSecure UC Certificate` | `CSC TrustedSecure OV, Multiple Names` |
| `CSC TrustedSecure EV Certificate` | `CSC TrustedSecure EV` |
| `CSC TrustedSecure Domain Validated SSL` | `CSC TrustedSecure DV` |
| `CSC Trusted Secure Domain Validated Wildcard SSL` | `CSC TrustedSecure DV Wildcard` |
| `CSC Trusted Secure Domain Validated UC Certificate` | `CSC TrustedSecure DV, Multiple Names` |

- `GetProductIds` returns the 10 canonical names followed by the 7 older names (P:846-858; test TP:641). The manifest
  lists the same 17 (IM:88-106).
- Matching is case-insensitive everywhere: validation P:669-673, alias dictionary K:40, code map RM:334.
- An unknown product id at enrollment is not refused: the code is `"-1"` and the request is sent (RM:360; test TRM:380).
- Tests: TRM:369-389 (every name to its code and optional sections), TP:945 (older name on reissue).
- Since stage M5 (run 7) the 17 names are the base class's `ProductIds`, in the same order, and the base class's
  `GetProductIds` hands them to the Gateway. The base class compares a product id with them character by character
  without regard to case, in product validation and (since run 5) in enrollment; the plugin's validation compared
  by the rules of the invariant culture (section 6.20).

---

## 5. The request id

**Format.** The CA's UUID for the certificate order, as text, expected to be 36 characters. It is the `uuid` field of
`result.status` in the CA's enrollment, renewal and reissue responses (M/Status:21, M/Result:16) and the `uuid` field of
a certificate record (M/CertificateResponse:15). The plugin adds nothing to it.

**Built at enrollment.**

| Path | Value | Where |
|---|---|---|
| New | `registrationResponse.Result.Status?.Uuid` | RM:182 |
| Renewal | `renewResponse.Result.Status?.Uuid` | RM:113 |
| Reissue | `reissueResponse.Result.Status?.Uuid` | RM:244 |
| Any failure | not set (the renewal error path sets `Result?.Status?.Uuid`, which is always null because the client clears `Result`, RM:89, C:116) | RM:76-102, 151-176, 211-236 |

The id can be null on a success result if the CA response has no `status` object (RM:182 uses `?.`).

**Parsed where it is read.**

| Place | Handling | Where |
|---|---|---|
| Get single record | Null, empty or shorter than 36: `ArgumentException` (then wrapped). Otherwise `Substring(0, 36)`; the result is reported under the **36-character prefix**, not the id passed in | P:111-114, P:137 |
| Revoke | Same check, `Substring(0, 36)` | P:293-296 |
| Renew-or-reissue decision | `order_id[..36]` for the CA lookup; a shorter id throws inside the inner `try` and falls into the fallback path | P:437 |
| Renew-or-reissue fallback | The full id is passed to `GetExpirationDateByRequestId` and to `GetSingleRecord` | P:450-451, 461-462 |
| Renewal request | The **full** id from `GetRequestIDBySerialNumber`, not trimmed to 36, becomes `uuid` | P:476-479 |
| Reissue request | Null, empty or shorter than 36: FAILED result. Otherwise `Substring(0, 36)` becomes `uuid` | P:506-520 |

Comments at P:114 and P:296 say `todo fix to use pipe delimiter`. No code writes or reads a pipe. Whether any released
version stored an id longer than 36 characters is not shown by the code (open question Q5).

**What synchronization reports.** `CARequestID = $"{Uuid}"`: the full `uuid` from the list response, or an empty string
when it is null (P:248). No truncation.

### 5.1 Since stage M4

The `Substring` calls are gone. A stored id is read in one place, `cscglobal-caplugin/StoredRequestId.cs`, with the
toolkit's `CaRequestId.TryParse` and a `FixedWidthRequestIdAdapter(36)` for the ids already stored
(Keyfactor.CAPlugin.Toolkit.Pki 0.1.0-preview.10). **No result changed**: for every id the UUID read is its first 36
characters, and an id that is null, empty or shorter than 36 characters is refused, as before.

| Stored format | Read as | Before |
|---|---|---|
| The CA's UUID, 36 characters (the only form the plugin writes) | One part, the UUID | The same 36 characters |
| A UUID followed by more text, no pipe (what the `Substring(0, 36)` calls allowed for; Q5) | Two parts by the adapter, the UUID first | The first 36 characters |
| A UUID, a pipe, more text (the toolkit's own format; what the `todo fix to use pipe delimiter` comments had in mind) | Two parts by `CaRequestId`, the UUID first | The first 36 characters |
| Null, empty, or shorter than 36 characters | Refused by the plugin's length check; `CaRequestId` alone would read a short id as one part | Refused |
| A pipe anywhere but straight after the UUID | The first 36 characters: `CaRequestId` splits at the pipe and does not ask the adapter, so the plugin then reads the id by width alone | The first 36 characters |

Per operation, before and after stage M4 (identical):

| Operation | Sent to the CA | Reported to the Gateway |
|---|---|---|
| Get single record | `GET /tls/certificate/{UUID}` | `CARequestID` = the UUID read, **not** the id passed in (D17) |
| Revoke | `PUT /tls/revoke/{UUID}` | The status number only |
| Renew-or-reissue decision | `GET /tls/certificate/{UUID}`; the fallback asks the Gateway and `GetSingleRecord` with the **whole** stored id | Nothing by itself |
| Renewal | `uuid` = the **whole** stored id, not read down to the UUID and not checked for length (D17) | `CARequestID` = `result.status.uuid` from the CA, unchanged |
| Reissue | `uuid` = the UUID | `CARequestID` = `result.status.uuid` from the CA, unchanged |
| New enrollment | No id is sent | `CARequestID` = `result.status.uuid` from the CA, unchanged; may be null (D18) |
| Synchronize | No id is sent | `CARequestID` = the CA's `uuid`, unchanged; `""` when the CA sends none |

- **D17 did not move.** Keeping it was possible: the renewal passes the stored text on without reading it, so nothing
  had to change there.
- The plugin does not write ids through `CaRequestId`. For a UUID the text would be the same; `CaRequestId.Create`
  refuses an empty part, and today a null or empty id is reported as it is (D18).
- A stored id shorter than 36 characters in the renew-or-reissue decision used to fail inside the lookup step with the
  exception of `Substring`, and its text reaches the requester in the step summary
  (`falling back to cert expiry: Index and length must refer to a location within the string. (Parameter 'length')`).
  `StoredRequestId.ReadUuid` throws the same exception type with the same text, so the summary is unchanged (D46).
- Tests: `cscglobal-caplugin.Tests/RequestIdTests.cs`.

---

## 6. Operations

Common to all: the client is created anew, with a new `HttpClient`, **every time** the `CscGlobalClient` property is
read (P:36-41, C:286-298). Tests replace `ClientFactory` (TP:39-40).

Since stage M3: one client per configuration, made at the first operation that needs the CA and reused; `ClientFactory`
now takes the bound `CscGlobalConfig`. Every call is awaited and takes a `CancellationToken`: the Gateway's own for
synchronize, `CancellationToken.None` for enroll, revoke and get single record, which the Gateway gives no token. The
blocking wait in get single record (6.10, D3) is gone. The line numbers in this section are those of stage M0.

### 6.1 Initialize (P:60-103)

- CA calls: none.
- Stores the config provider and the certificate data reader; parses `Enabled`, `SyncFilterDays`, `RenewalWindowDays`
  (section 2).
- Thrown: `ArgumentNullException` for either null argument (P:63-64). Nothing else is caught.
- Logged: Information `CA is Enabled|Disabled.` (P:75), Information `CSCGlobalCAPlugin initialized successfully` (P:101).
- Tests: TP:69-167.
- Since stage M5 (run 1) the base class binds and logs and the plugin keeps a part of the old method: section 6.14.

### 6.2 Validate connection (`ValidateCAConnectionInfo`, P:624-646)

- CA calls: **none**. No setting is checked for presence or shape.
- Reads `Enabled` from the dictionary passed in; when false logs a Warning and returns (P:638-643).
- Returns normally in every case, including a null dictionary (tests TP:1072-1090).
- Since stage M5 (run 1) this is the base class's method and the `ValidateAsync` hook: section 6.14.

### 6.3 Validate product (`ValidateProductInfo`, P:649-683)

- CA calls: none.
- `Enabled` false in the passed dictionary: Warning, return, **no validation** even for an unknown product (P:662-667; test TP:1122).
- Product id found in the canonical list (case-insensitive) or the alias dictionary: Information, return (P:669-681).
- Otherwise: Error logged and `ArgumentException("Cannot find {ProductID}", "ProductId")` thrown (P:675-679; test TP:1107).
- A null `productInfo` throws `NullReferenceException` at P:669-670. Template parameters are not validated.
- Since stage M5 (run 7) this is the base class's method and the `ValidateProductAsync` hook; a product id the
  plugin does not offer is refused by the base class with another exception, also on a disabled CA: section 6.20.

### 6.4 Ping (P:599-621)

- CA calls: **none**.
- Disabled: Warning, return (P:603-608). Enabled: logs Information `Ping request received` (P:612) and returns.
- The `try/catch` at P:610-618 wraps only a log call; it cannot be reached in practice.
- Since stage M5 (run 1) this is the base class's method and the `PingAsync` hook; the `try/catch` is gone: section 6.14.

### 6.5 Enroll: common entry (P:332-564)

1. `productInfo` null: `ArgumentNullException` **thrown**, before the `try` (P:335; test TP:499).
2. Disabled: FAILED (11) returned, message `{flow summary}\n\nThe CSC Global CA is in the Disabled state. Enable it to perform enrollments.`
   No CA call (P:341-350; test TP:507).
3. `PriorCertSN` is read from the product parameters when present (P:359-364).
4. **CA call 1, always:** `GET /dbs/api/v2/admin/customfields` (P:367, C:202). It is made before any other check.
5. Dispatch on `enrollmentType` (P:369): `New` (6.6), `RenewOrReissue` (6.7 to 6.9).
6. Any other enrollment type (the Gateway's explicit `Renew` or `Reissue`): Warning, **returns null**, after the custom
   fields call (P:546-548; test TP:1024).
7. Any exception inside the `try`: logged at Error with the flattened exception, and **returned as FAILED** with message
   `{flow summary}\n\nEnrollment failed: {e.Message}` (P:550-563; test TP:1037). Nothing is rethrown.

The `subject` and `requestFormat` arguments are not used. The `san` dictionary is read only under the exact key
`dnsname` (RM:419).

Result decoration (`AttachFlowSummary`, P:583-596): on FAILED the flow summary block is put in front of the message; on
success each flow entry (`Flow: Enroll`, `Flow Step 01: …`) is added to `EnrollmentContext` next to any DCV entries.
Flow summary text formats are at F:200-231 and F:239-270; both contain elapsed milliseconds.

Since stage M5 (run 5) the Gateway reaches the base class's `Enroll`, and steps 1, 2, 6 and 7 are no longer as
written here for every enrollment type: see section 6.18. Since run 6 step 4 has an exception too: a
`RenewOrReissue` request without a prior serial number makes the custom fields call after the base class's checks,
not before them (section 6.19).

### 6.6 Enroll new (P:371-400)

Since stage M5 (run 5) new enrollment is the base class hook `EnrollNewAsync`; section 6.18 compares each outcome
below with what the Gateway receives now.

`PriorCertSN` present as a key: Warning, FAILED, message `{flow summary}\n\nYou cannot renew an expired cert please perform an new enrollment.`
No registration call (P:383-393; test TP:559).

**CA call 2:** `POST /dbs/api/v2/tls/registration` (C:61), body from `GetRegistrationRequest` (RM:296-330), serialized
with default Newtonsoft settings, so null properties are sent as `null` except the two marked `NullValueHandling.Ignore`:

| JSON field | Value | Where |
|---|---|---|
| `csr` | The CSR text re-wrapped at 64 characters (`Pemify`, RM:23-24, no header or footer added), UTF-8 bytes, base64 | RM:301-306, 313 |
| `certificateType` | Code from section 4, or `"-1"` | RM:309, 315 |
| `serverSoftware` | `"-1"` always | RM:314 |
| `term`, `applicantFirstName`, `applicantLastName`, `applicantEmailAddress`, `applicantPhoneNumber`, `organizationContact`, `businessUnit` | Section 3, `""` when absent | RM:316-324 |
| `domainControlValidation` | `{ methodType, emailAddress }`, always present, values may be `""` | RM:321, 287-294 |
| `notifications` | `{ enabled: true, additionalNotificationEmails: [...] }` | RM:322, 363-373 |
| `showPrice` | `true` always | RM:325 |
| `customFields` | `[ { name, value } ]` for each CA custom field whose label is a product parameter | RM:326, 41-69 |
| `subjectAlternativeNames` | Types 2, 6, 7, 8, 9 only; omitted otherwise. One `{ domainName, domainControlValidation }` per `dnsname` entry | RM:327, 411-444 |
| `evCertificateDetails` | Types 3 and 7 only; omitted otherwise. `country` set; `city`, `state`, `dateOfIncorporation`, `doingBusinessAs`, `businessCategory` are sent as `null` | RM:328, 482-487, M/EvCertificateDetails:15-20 |

Per-SAN DCV (RM:425-438): method `EMAIL` picks the first address in `Addtl Sans Comma Separated DCV Emails` whose mail
host's first label is contained in the SAN's domain name (RM:274-275), otherwise the `CN DCV Email`; any other method
copies the CN's method and email.

Outcomes (`GetEnrollmentResult`, RM:144-187):

| CA answer | Status | CARequestID | StatusMessage (before flow decoration) | Where |
|---|---|---|---|---|
| 2xx with `result` | EXTERNALVALIDATION (90) | `result.status.uuid` | `Order Successfully Created With Order Number {result.commonName}`; `EnrollmentContext` holds DCV entries (CNAME name to value, email to email, RM:122-141) plus flow entries | RM:178-186 |
| 400 | FAILED (11) | not set | The CA's `description` | C:66-76, RM:158-166 |
| 2xx without `result` | FAILED | not set | `CSC Global reported success but returned no result` | RM:168-176 |
| Null response (mock only) | FAILED | not set | `CSC Global returned no response for the registration request` | RM:148-156 |
| Other status | FAILED, via 6.5 step 7 | not set | `Enrollment failed: Registration request failed with status code {code}: {response body}` | C:78-83 |
| 2xx with body `null` | FAILED, via 6.5 step 7 | not set | `Enrollment failed: Registration request succeeded but the response body could not be parsed` | C:88-89 |
| Mandatory custom field missing | FAILED, via 6.5 step 7 | not set | `Enrollment failed: Custom field {label} is marked as mandatory, but was not supplied in the request.` | RM:60-65 |

A certificate is never returned from enrollment; it arrives later through synchronization (comment RM:104-108).
Tests: TP:523-570, TP:916, TRM:103-205, TRM:369-633, TC:95-139.

### 6.7 The renew-or-reissue decision (P:401-466)

Since stage M5 (run 6) the decision is the base class hook `ResolveRenewOrReissueAsync`, and renewal (6.8) and
reissue (6.9) are the hooks `RenewAsync` and `ReissueAsync`; section 6.19 compares each outcome below with what the
Gateway receives now.

1. `PriorCertSN` empty: Warning, FAILED, `…\n\nCannot renew or reissue: no prior certificate serial number was supplied.` (P:403-413; test TP:574).
2. `_certificateDataReader.GetRequestIDBySerialNumber(priorSn)` (Gateway database, not the CA). Empty: FAILED,
   `…\n\nCannot renew or reissue: no prior request found for serial number {priorSn}.` (P:415-426; test TP:588).
3. **CA call 2:** `GET /dbs/api/v2/tls/certificate/{first 36 characters of the request id}` (P:436-437, C:180).
4. `orderDate` parses (`DateTime.TryParse`, current culture): order expiry = order date + 1 year; **renewal** when
   `(orderExpiry - DateTime.UtcNow).TotalDays <= RenewalWindowDays`, otherwise **reissue** (P:439-446; tests TP:746, 783).
5. `orderDate` missing or unparsable: fallback (P:447-455; test TP:850). Expiry = `GetExpirationDateByRequestId(id)`
   from the Gateway, or, when that is null, `(await GetSingleRecord(id))?.RevocationDate` (a **second**
   `GET /tls/certificate/{id}`; `GetSingleRecord` never sets `RevocationDate`, so this is always null). Renewal when
   `expiry < DateTime.Now`; a null expiry gives reissue (test TP:606).
6. The CA lookup throws: **swallowed** (Warning logged with the exception, P:457-460) and the same fallback runs
   (P:461-465; test TP:820). If the fallback's own `GetSingleRecord` throws, that goes to 6.5 step 7 and the result is FAILED.

The decision and its inputs are recorded as flow step `DetermineRenewOrReissue` (P:444-445, 453-454, 464-465), so the
order date, days remaining and window appear in the requester-facing text (test TP:880).

### 6.8 Renew (P:468-501)

- `Applicant Last Name` not present as a key: Warning, FAILED, `…\n\nOne click Renew Is Not Available for this Certificate Type.  Use the configure button instead.`
  (P:492-500; test TP:685).
- Otherwise `GetRequestIDBySerialNumber` is called again and its **untrimmed** result is the `uuid` (P:476-479).
- **CA call 3:** `POST /dbs/api/v2/tls/renewal` (C:99). Body: the fields of 6.6 plus `uuid` (RM:375-409).

Outcomes (`GetRenewResponse`, RM:71-117): as 6.6 with these texts. Success: EXTERNALVALIDATION (90), id
`result.status.uuid`, `Renewal Successfully Submitted For {commonName}`, DCV context (RM:109-116). 400: FAILED with the
CA's `description` (RM:83-92). No result: `CSC Global reported success but returned no result`. Null:
`CSC Global returned no response for the renewal request`. Other status: `Enrollment failed: Renewal request failed with status code {code}: {body}`
(C:120-125). Tests: TP:657, TRM:30-95, TRM:665-712, TC:146-181.

### 6.9 Reissue (P:503-543)

- `Applicant Last Name` not present: FAILED, `…\n\nOne click Reissue Is Not Available for this Certificate Type.  Use the configure button instead.`
  (P:535-543; test TP:979).
- `GetRequestIDBySerialNumber` again; null, empty or shorter than 36: FAILED,
  `…\n\nCannot reissue: no prior request found for the supplied certificate serial number.` (P:508-518; test TP:1000).
- **CA call 3:** `POST /dbs/api/v2/tls/reissue` (C:142). Body: the fields of 6.6 plus `uuid` = first 36 characters (RM:446-480).

Outcomes (`GetReIssueResult`, RM:206-248): success EXTERNALVALIDATION (90), `Reissue Successfully Submitted For {commonName}`,
DCV context; 400 FAILED with `description`; no result and null as above with "reissue"; other status
`Enrollment failed: Reissue request failed with status code {code}: {body}` (C:160-165).
Tests: TP:706, 945, TRM:237-288, TRM:715-760, TC:188-239.

### 6.10 Get single record (P:106-147)

- Disabled state is **not** checked.
- Id null, empty or shorter than 36: `ArgumentException`, caught and rethrown as below (P:111-112; tests TP:175, 182).
- **CA call:** `GET /dbs/api/v2/tls/certificate/{first 36 characters}` (P:114-118, C:180), run as
  `Task.Run(...).Result` (blocking).
- The `certificate` field is base64 of PEM text. It is decoded as **ASCII** (P:122-124), `\r\n` removed, and the
  end-entity certificate picked by `GetEndEntityCertificate` (P:872-914, leaf selection P:970-1022).
- Returned: `CARequestID` = the 36-character prefix, `Certificate` = base64 DER of the leaf or `""` when there is no
  certificate or none parses, `Status` = section 7 mapping of `status` (P:135-140; test TP:189). `ProductID`,
  `RevocationDate` and `RevocationReason` are not set.
- Any failure (bad id, non-2xx including 404 via `EnsureSuccessStatusCode` C:188, unparsable JSON, bad base64): logged
  at Error with the exception, then **thrown** as `new Exception("Error Occurred getting single cert {e.Message}")`
  with **no inner exception** (P:142-146; test TP:209). Because of `.Result` the message is usually the
  `AggregateException` text.

### 6.11 Revoke (P:279-329)

- Disabled: Warning, `InvalidOperationException("The CSC Global CA is in the Disabled state. Enable it to perform revocations.")`
  **thrown**, outside the `try`, so not rewrapped (P:284-288; test TP:483).
- Id null, empty or shorter than 36: `ArgumentException`, rewrapped as below (P:293-294; test TP:436).
- **CA call:** `PUT /dbs/api/v2/tls/revoke/{first 36 characters}` with an empty body (P:296-299, C:226).
  `hexSerialNumber` and `revocationReason` are **not sent** (section 8). No record is read first.

| CA answer | Result | Where |
|---|---|---|
| 2xx with any JSON object | Returns REVOKED (50); Information logged | C:248-254, RM:203, P:318-322 |
| 400 with a `description` | `HttpRequestException("Revoke Failed with message {description}")`, caught, rethrown as `Exception("Revoke Failed with message Revoke Failed with message {description}")`, no inner | P:305-312, 324-328; test TP:456 |
| 400 with a JSON error that has no `description` | **Returns FAILED (11)** without throwing; Warning logged | RM:197-201, P:314 |
| 400 with an empty or `null` body | `RegistrationError` is null, so **returns REVOKED (50)** | C:231-238, RM:197-203 |
| Null response (mock only) | Returns FAILED (11) | RM:191-195; test TP:470 |
| Other status | `HttpRequestException("Revoke request failed with status code {code}: {body}")`, rethrown as `Exception("Revoke Failed with message …")`, no inner | C:241-246, P:324-328 |
| 2xx with body `null` | `InvalidOperationException`, rewrapped the same way | C:250-251 |

### 6.12 Synchronize (P:150-276)

- Disabled: Warning, `CompleteAdding()`, return; no CA call (P:157-163; test TP:416).
- **Full sync** (`fullSync` true): **CA call** `GET /dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)` (P:167-171, C:261-267).
- **Incremental**: the same with `;effectiveDate=ge={date}` appended (C:262-265). The date is
  `DateTime.Today - N days` formatted `yyyy/MM/dd`, N = `SyncFilterDays` when above 0, otherwise 5 (P:175-180; tests TP:252, 272).
  The `lastSync` argument is **ignored**.
- One request. No paging; `meta.numResults` is read into the model (M/Meta:15) and not used.
- `results` null: Warning, nothing queued (P:213-218; test TP:289).
- For each record (P:222-272): cancellation is checked; the status is mapped (section 7); only GENERATED and REVOKED
  go on. The `certificate` field is base64-decoded, read as strict UTF-8 with a Latin-1 fallback, a BOM removed, line
  ends normalized and control characters dropped (`PreparePemTextFromApi`, P:1055-1094); the leaf is extracted as in
  6.10. Queued record: `CARequestID` = `uuid`, `Certificate` = base64 DER leaf, `Status` = mapped status,
  `ProductID` = the CA's `certificateType` **as returned** (may be null, test TP:352) (P:246-252).
  `RevocationDate` and `RevocationReason` are not set for revoked records.
- Skipped with a Warning: empty or non-base64 certificate (P:261-265; test TP:305), no leaf found (P:255-259; test TP:326).
  Skipped with a Trace: any other status (P:267-271; test TP:224).
- The buffer is completed on success (P:183), on cancellation (P:186-192, rethrown; test TP:375) and on any other
  exception (P:193-200, logged at Error and **rethrown** unchanged; test TP:400).
- Logged: Information for the mode (P:169, 178), the count retrieved (P:211, C:281) and queued/skipped totals (P:275).

### 6.13 The certificate text, since stage M4

Get single record and synchronize still decode the CA's `certificate` field themselves (base64 of text; ASCII in the
one, UTF-8 with cleaning in the other, D27). What they then did with the text, the plugin's own parser (two regular
expressions, `ExtractCertificates`, `FindLeaf`, `GetDecodedLength`), is replaced by the toolkit's
`CertificateChain.Parse(string)` and `EndEntityBase64` (Keyfactor.CAPlugin.Toolkit.Pki 0.1.0-preview.10), inside the
same public method `GetEndEntityCertificate`.

`CertificateChain.Parse` throws where the old parser answered. The old answers are kept by
`GetEndEntityCertificate`, with toolkit calls only. As it is since toolkit 0.1.0-preview.9 (2026-12-03):
`CertificateChain.Parse(text)` first; when it refuses with `CaPluginException`, the only exception caught,
`PemHelpers.SplitCertificates(text, skipUnreadable: true)` gives the blocks that hold a certificate, and
`CertificateChain.TryParse` on the leading blocks finds the first certificate that can be the end-entity (D28). On
preview.7 the plugin tested each block itself with `CertificateChain.Parse` and caught every exception; on preview.8
it still caught `CryptographicException` and tested each block, for an empty block only (see below).

| Text | `CertificateChain.Parse` alone (preview.9) | Old parser, and the plugin now |
|---|---|---|
| Null, empty, blank | `CaPluginException` "The CA returned no certificate data." | `""` |
| Text that is neither PEM nor base64 | `CaPluginException` | `""` |
| PEM text with no complete `CERTIFICATE` block (no END line, another label) | `CaPluginException` | `""` |
| One block whose text is not base64 | `CaPluginException` (preview.7: `FormatException`) | `""` |
| One block of base64 that is not a certificate | `CaPluginException` (preview.7: `CryptographicException`) | `""` |
| One block with nothing in it | `CaPluginException` (preview.8 and before: `CryptographicException`, against the documentation) | `""` |
| Several certificates that could each be the end-entity (two unrelated ones; two under one CA) | `CaPluginException` "…could each be the end-entity certificate…" | The first of them in the text (D28) |
| A certificate beside a block that is not base64 or is not a certificate | `CaPluginException`; with `skipUnreadableBlocks` the certificate | The certificate |
| A certificate beside a block with nothing in it | `CaPluginException`; with `skipUnreadableBlocks` the certificate (preview.8: `CryptographicException`, with and without it) | The certificate |
| One certificate; a chain in any order; CRLF or no line breaks; text around the blocks; the same certificate twice; a byte order mark | The end-entity certificate | The same |

**No workaround is left (2026-12-03, toolkit 0.1.0-preview.9).** The last one was for a `CERTIFICATE` block with
nothing in it. The toolkit documents `CaPluginException` as the only exception of `CertificateChain.Parse` for bad
input, and `TryParse` as answering false for whatever `Parse` refuses. On preview.8 such a block, alone or beside a
certificate, made `Parse`, `Parse(text, true)`, `TryParse` and `TryParse(text, out chain, true)` all throw
`CryptographicException`, and `PemHelpers.SplitCertificates` returned the block as if it held a certificate, so
`GetEndEntityCertificate` caught `CryptographicException` beside `CaPluginException` and tested each block the
toolkit returned (`HoldsACertificate`). Measured on preview.9 with a temporary test (removed):

| Call | The empty block alone | A certificate, then the empty block |
|---|---|---|
| `CertificateChain.Parse(text)` | `CaPluginException` "Certificate block 1 in the PEM text cannot be read as a certificate." | `CaPluginException` "Certificate block 2 …" |
| `CertificateChain.Parse(text, true)` | `CaPluginException` "The CA returned PEM text that holds no readable CERTIFICATE block." | The certificate |
| `CertificateChain.TryParse(text, out chain)` | false | false |
| `CertificateChain.TryParse(text, out chain, true)` | false | true, the certificate |
| `PemHelpers.SplitCertificates(text)` | `CaPluginException` | `CaPluginException` |
| `PemHelpers.SplitCertificates(text, true)` | No block | The one certificate |

The catch of `CryptographicException` and the per-block test `HoldsACertificate` are deleted (Q28, resolved). What
the plugin answers did not change.

One answer changed (Proposed, section 14); no test from before the stage covered it:

| Text | Old parser | The plugin now |
|---|---|---|
| Base64 DER without PEM lines; a PKCS#7 bundle in base64; PEM with indented lines or with blanks in place of line breaks | `""`: no PEM block was found, so synchronize skipped the record and get single record returned no certificate | The certificate, because `CertificateChain.Parse` reads these forms |

One answer changed in stage M4 and is the old one again since 2026-12-03 (toolkit 0.1.0-preview.8):

| Text | Old parser | Stage M4 on preview.7 | The plugin now |
|---|---|---|---|
| A certificate beside a block whose text is not base64 | The certificate; the bad block was skipped | `""`: `CertificateChain.Parse` and `PemHelpers.SplitCertificates` both threw `FormatException` for the whole text | The certificate again: `PemHelpers.SplitCertificates(text, skipUnreadable: true)` leaves the bad block out |

Tests: the eight `GetEndEntityCertificate_*` tests in TP are unchanged and pass;
`cscglobal-caplugin.Tests/CertificateChainTests.cs` gives the same inputs, and more, to `CertificateChain.Parse` and to
the plugin.

### 6.14 Initialize, connection validation and ping since stage M5 (run 1)

The plugin class derives from the toolkit's `CAPluginBase<CscGlobalConfig>` (package Keyfactor.CAPlugin.Toolkit.Gateway,
which brings Core and Sync). Connection validation and ping are the base class's methods and reach the plugin's hooks
`ValidateAsync` and `PingAsync`; both hooks still make no call to the CA (Q15). The base class implements every member
of `IAnyCAPlugin` and none of them can be overridden, so for an operation not yet moved the plugin hides the base
class's method with its own and names `IAnyCAPlugin` again on the class; the Gateway then reaches the plugin's method
(tests in `GatewayInterfaceTests`). `ProductIds` and `GetRecordAsync` exist because the base class requires them; they
hand on what `GetProductIds()` and `GetSingleRecord` answer, and nothing calls `GetRecordAsync` yet.

`Initialize` is the base class's with a part of the old one around it, because the base class's cannot be overridden,
calls no hook, accepts null arguments, matches setting names without regard to case and does not say which values it
refused. The plugin's `Initialize` checks the two arguments, calls the base class (which binds the settings for ping
and validation, keeps the certificate reader and logs), then binds the settings a second time in exact case, without
logging, for `Enabled`, `SyncFilterDays` (D34), `RenewalWindowDays` and the client, which the operations not yet moved
read. Everything below was observed by running the plugin with a capturing logger, not read from the toolkit's
documentation, which does not describe it.

**Since toolkit 0.1.0-preview.9 (2026-12-03) the paragraph above and the table below are changed in three ways.**

1. *Names in exact case.* The plugin overrides `CaseSensitiveSettings` to return true, so the base class binds a
   setting only under its name in exact case, as the plugin always did. `enabled` = `false` is an unknown name for
   every operation again: ping runs, connection validation runs, and get single record, revoke, synchronize and
   enrollment are not refused (test `GatewayInterfaceTests.EnabledFalseUnderANameInAnotherCase_IsIgnoredByEveryOperation`).
   The rows below that say "bound by the base class" describe preview.8 only. The settings a hook is handed are now
   the same as the plugin's own. In the log at `Initialize` such a name gets the base class's line for a name it
   does not know: Information `Configuration: Setting 'enabled' is not recognized by this plugin and was ignored.`
2. *One binding.* The second binding is gone. The base class calls `OnBound` with what the binder returned, before it
   logs anything, and `OnConfigured` with the settings after it has logged `Configuration loaded: …` (order
   observed; `OnBound` is documented as "before anything is logged", the place of `OnConfigured` among the log lines
   is not documented). The plugin keeps `BindResult.Refused` in `OnBound`, and in `OnConfigured` does what the
   rest of its `Initialize` did, in the same order and with the same log lines: it takes the connection settings for
   its one client (the client is dropped when the address or a credential changed, and is still built at first use,
   not here, so that a URL the client cannot use still fails the operation and not `Initialize`), then `Enabled`,
   `SyncFilterDays` (D34) and `RenewalWindowDays`. Connection validation calls neither hook (observed), so it still
   does not change the settings in use.
3. *What is left in the plugin's `Initialize`*, because the base class has no place for it: the two
   `ArgumentNullException` checks (the base class accepts null arguments, Q32); a note of which setting names the
   Gateway supplied, taken before the base class binds, because `BindResult` says which values were refused but not
   which names were present, and D34 needs both (a name that is absent keeps the earlier `SyncFilterDays`, a name
   that is present with a blank value sets 0); and a call to the base class's `RequireConfig()` after it, which throws
   the `CaConfigurationException` the plugin always threw from `Initialize` for a configuration that cannot be bound,
   where the base class alone would keep it and report it from each operation (no input is known to cause one; not
   exercised). The certificate reader is no longer kept by the plugin: renewal and reissue read the base class's
   `CertificateData`, which is the reader `Initialize` was given.

| Outcome (section) | Before | Now | Same for the Gateway? |
|---|---|---|---|
| Initialize, null config provider or null certificate reader (6.1) | `ArgumentNullException` | `ArgumentNullException`, same parameter name; thrown by the plugin before the base class is called (the base class would accept either) | Same |
| Initialize, valid settings (6.1) | Returns; `Enabled`, `SyncFilterDays`, `RenewalWindowDays` and the client settings stored | Returns; the same values stored, from the plugin's exact-case binding | Same |
| Initialize, malformed `Enabled`, `SyncFilterDays` or `RenewalWindowDays` (6.1, section 2) | Returns; default used, Warning per value; `SyncFilterDays` keeps its earlier value | Returns; the same values. The Warning comes from the base class and starts with `Configuration: ` | Same result; log text differs |
| Initialize, `CAConnectionData` null or empty (6.1, section 14) | Returns with every default | Returns with every default | Same |
| Initialize, a configuration the lenient binder still refuses (no input known) | `CaConfigurationException` | `CaConfigurationException`, from the plugin's second binding, after the base class has logged its own findings | Same exception; not exercised |
| Initialize, a setting name in another case, such as `enabled` | Ignored | On preview.8: ignored by the operations not yet moved; **bound by the base class**, so ping saw it. Since preview.9 (`CaseSensitiveSettings`): ignored, with an Information line | Same since preview.9; log differs |
| Initialize, logging (6.1) | Information `CA is Enabled\|Disabled.` and `CSCGlobalCAPlugin initialized successfully`; Debug entry and exit lines | The two Information lines are unchanged. New from the base class: Information `Configuration: Setting '{name}' not supplied; using default '{value}'.` for each setting left out, and Information `Configuration loaded: {…}`. No Debug entry and exit lines | Log only |
| Validate connection, enabled, any dictionary including null, an unknown key or malformed values (6.2) | Returns; no CA call | Returns; no CA call | Same |
| Validate connection, `Enabled` false in the dictionary (6.2) | Warning, returns; no CA call | Returns; no CA call. Information, not Warning, with other words | Same result; log differs |
| Validate connection, on a plugin that was never initialized | Returns | Returns | Same |
| Validate connection, a setting name in another case | `enabled` = `false` was ignored: validation ran (and did nothing) | On preview.8 bound: validation was skipped. Since preview.9 ignored: validation runs (and does nothing) | Same |
| Validate connection, effect on the settings in use | None | None: a later ping still goes by what `Initialize` bound | Same |
| Ping, enabled (6.4) | Information `Ping request received`, returns; no CA call | The same line, from the hook; returns; no CA call | Same |
| Ping, disabled (6.4) | Warning, returns; no CA call | Returns; no CA call. Information, not Warning, with other words | Same result; log differs |
| Ping, the `try/catch` that could not be reached (6.4) | `Exception("Error attempting to ping CSCGlobal: …")`, never produced | Deleted; the hook has nothing that throws | Same |
| Ping before `Initialize` | Returns (the CA counts as enabled) | **`CaConfigurationException` "The plugin has not been configured."**, with an Error line | Differs |

Not observed: what the base class does when its own binding reports an error (no input is known to cause one), and
anything against a real Gateway.

### 6.15 Get single record since stage M5 (run 2)

The plugin's own `GetSingleRecord` is gone. The Gateway reaches the base class's `GetSingleRecord`, which calls the
hook `GetRecordAsync`. The hook keeps the reading of the stored id (`StoredRequestId`, section 5.1), the call to the
CA, the decoding of the `certificate` field (ASCII, section 6.13) and the status mapping (section 7). The plugin's
`try/catch`, its Error line and its Debug entry and exit lines are deleted. `RequestManager.MapReturnStatus` has a
second form that also gives the toolkit's `CertStatus`; the hook sets `Status` from it and sets `GatewayStatusCode`
only for the two kinds of waiting (20 for `Initial`, 30 for `Pending`).

**Which settings the hook uses.** The hook is handed the base class's settings, bound without regard to the case of
a setting's name. It does not use them: it asks the CA through the plugin's one client, built from the exact-case
binding of `Initialize` (section 6.14). That keeps the address and credentials of this operation what they were (a
setting spelled `cscglobalurl` or `apikey` is still ignored), the same as for the operations not yet moved, and keeps
one client per configuration (section 14, Decided). What cannot be kept is the base class's own check of `Enabled`
before the hook, which goes by its binding.

Since toolkit 0.1.0-preview.9 (2026-12-03) the base class binds names in exact case too (`CaseSensitiveSettings`,
section 6.14), so the settings the hook is handed and the settings of the plugin's one client are the same object,
and the base class's check of `Enabled` sees what the plugin always saw. The hook still asks through the one client,
for the one client per configuration. This holds for the hooks of 6.16, 6.17 and 6.18 as well.

**The renew-or-reissue fallback** (6.7, not moved) used to call the plugin's `GetSingleRecord`. It now calls the hook
directly through a private method that keeps the old wrapping (`Error Occurred getting single cert …`, Error line),
so that enrollment answers as it did; it does not go through the base class, which would apply its own `Enabled`
check and its own failure text inside an enrollment. That method goes when the decision is moved. It went in run 6
(section 6.19): the decision hook calls the hook `GetRecordAsync` directly and a failed read is no longer wrapped.

Everything below was observed by running the plugin through `IAnyCAPlugin` with a mocked client and a capturing
logger; the toolkit's documentation describes none of it beyond "return null when the CA has no such record; let
faults propagate".

| Outcome (6.10) | Before | Now | Same for the Gateway? |
|---|---|---|---|
| Found, `ACTIVE`, with a certificate | Status 40, `CARequestID` = the UUID read, `Certificate` = base64 DER of the leaf; `ProductID`, `RevocationDate`, `RevocationReason` not set | The same, field for field (`CSR` and `OldCARequestID` null as before) | Same |
| `REVOKED` | Status 50, certificate as above, no revocation date or reason | The same | Same |
| `Initial` | Status 20 | Status 20, through `GatewayStatusCode` | Same |
| `Pending` | Status 30 | Status 30, through `GatewayStatusCode` | Same |
| Unknown status word, a word in another case, null, or a null response from the client | Status 11, Warning `Unrecognized CSC Global status '…'; mapping to FAILED`; the certificate is still returned when there is one | The same | Same |
| Stored id longer than 36 characters (UUID then text, UUID then pipe; section 5.1) | CA asked for the UUID; record reported under the UUID (D17) | The same | Same |
| No certificate: field `""` or null, or text in which no certificate is found | `Certificate` = `""` | **`Certificate` = null**. The hook still returns `""`; the base class hands the Gateway null | **Differs** |
| Id null, empty or shorter than 36 | `Exception("Error Occurred getting single cert CA request ID '…' is missing or too short to contain a valid UUID (Parameter 'caRequestID')")`, no inner; no CA call | **`ArgumentException`** `CA request ID '…' is missing or too short to contain a valid UUID (Parameter 'caRequestID')`; no CA call | **Differs**: type, and the message has lost its prefix |
| CA error, including 404 (not found) and no answer | `Exception("Error Occurred getting single cert {reason}")`, no inner (D4) | **The client's exception as thrown**: `HttpRequestException` with `{reason}` and the toolkit's `CaApiException` inside | **Differs**: type, prefix gone, inner exception kept |
| `certificate` field that is not base64 | `Exception("Error Occurred getting single cert The input is not a valid Base-64 string…")` | **`FormatException`** with the framework's text | **Differs** |
| `CscGlobalUrl` missing or empty | `Exception("Error Occurred getting single cert Invalid URI: The URI is empty.")` | **`UriFormatException`** `Invalid URI: The URI is empty.` | **Differs** |
| CA disabled (`Enabled` = `false`) | Not checked: the CA was asked and the record returned (D36) | **`CaBusinessException`** `The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.`; no CA call | **Differs** |
| `enabled` = `false` in another case | Ignored; record returned | On preview.8 refused as above, because the base class bound the name. Since preview.9 (`CaseSensitiveSettings`) ignored; record returned | Same since preview.9 |
| Before `Initialize` | With a real client: `Exception("Error Occurred getting single cert Invalid URI: The URI is empty.")` | **`CaConfigurationException`** `The plugin has not been configured.`, logged at Error | **Differs** |
| The hook returns null | Could not happen | Cannot happen either: the hook never returns null, a 404 is thrown by the client. A plugin that did return null would give `CaBusinessException` `The CA has no record '{id}'.` | Same |
| Cancellation | No token; none could arrive | The base class passes a token that cannot be cancelled; the hook passes it to the client | Same |
| Logging | Debug entry and exit lines; Trace `Keyfactor Ca Id`, `Single Cert`, `File Content`, `Cert String Content`; on failure Error `Error occurred getting single cert for CA request ID {id}: {message}` with the exception | The four Trace lines unchanged. New from the base class: Information `[get-record:{id}] begin` and `end ({n} ms)`, Debug `step fetch OK` (written before the hook runs). On failure Error `[get-record:{id}] failed in step 'fetch': {message}` with the exception and Information `end with failure`. A refusal (disabled) is Information `get-record was refused: …`. No entry and exit lines | Log only |

Twelve test cases failed on the differences above and were left as they were until the changes were decided (AGENTS.md
rule 2). On 2026-12-03 the exception types and texts, the null certificate and the refusal when disabled were Decided
(section 14; Q34, Q35, Q36), and the expectations of those twelve cases were changed to them: the short-id, null-id,
client-throws, no-URL and bad-base64 cases now expect the exception as thrown, without the prefix, and the cases
without a certificate expect `Certificate` = null. One test was added for the refusal when the CA is disabled. The
null certificate is still to be checked against a Gateway sandbox before release.

Not observed: anything against a real Gateway, in particular what it does with a null certificate where it had `""`
and with the other exception types.

### 6.16 Revoke since stage M5 (run 3)

The plugin's own `Revoke` is gone. The Gateway reaches the base class's `Revoke`, which calls the hook `RevokeAsync`.
The hook keeps the reading of the stored id (`StoredRequestId`, section 5.1), the one call to the CA
(`PUT /dbs/api/v2/tls/revoke/{UUID}`, empty body, sent once, section 9.1), the reading of the answer
(`RequestManager.GetRevokeResult`, D1 unchanged) and the Trace line `Revoke Response`. Neither the serial number nor
the reason is sent, as before (section 8). Deleted from the plugin: the `try/catch` with its Error line and its plain
`Exception`, the `Enabled` check with its Warning and its `InvalidOperationException`, the plugin's own flow
(`FlowLogger.Begin(Logger, "Revoke")` and the step `SubmitRevokeCertificate`), the Debug entry and exit lines, and the
Information lines `Starting Revoke for CA request ID {id}, reason {n}` and `Revoke succeeded for CA request ID {id}`.

**What the base class does around the hook**, observed by running the plugin through `IAnyCAPlugin` with a mocked
client and a capturing logger; the documentation gives only the summaries of `RevokeAsync`, `GuardRevocations`,
`RevocationReasons` and `OwnsRecordAsync`:

| Step, in order | What it does | Here |
|---|---|---|
| Configuration | Before `Initialize`: `CaConfigurationException` "The plugin has not been configured.", Error line | Cannot be switched off |
| `Enabled`, from the base class's binding (names without regard to case on preview.8; in exact case since preview.9, `CaseSensitiveSettings`) | `false`: `CaBusinessException` "The CA plugin is disabled (Enabled=false). Enable it in the CA configuration."; no CA call | Cannot be switched off |
| Audit line | Information `AUDIT revoke target={id as passed} outcome=Attempted serial={serial} reason={n}`; later `outcome=Succeeded` (Information), `outcome=Refused {text}` (Information) or `outcome=Failed {text}` (Warning) | Cannot be switched off (`CreateAuditSink` can be overridden; it is not documented) |
| `check-reason` | With `RevocationReasons` set, refuses a reason the map does not hold | **Not set**, so every reason passes, also numbers that are no RFC 5280 reason (7, 99) |
| `pre-check` (the guard), only when `GuardRevocations` is true, which is the default | Calls the hook `GetRecordAsync`: **one more `GET /tls/certificate/{UUID}`**. Record revoked: returns 50 without calling `RevokeAsync`. Record not issued (`Initial`, `Pending`, an unknown word): `CaBusinessException` "Record '{id}' is {status}, not issued, so it cannot be revoked." A failed read (404, CA error) fails the revocation. Then `OwnsRecordAsync` | **Switched off**: `GuardRevocations` is overridden to return false. No record is read, nothing is refused, as before (Q15 stays open) |
| `revoke` | Calls the hook. The hook returns: the Gateway gets **50**. The hook throws: the exception goes to the Gateway as thrown, Error `[revoke:{id}] failed in step 'revoke': {message}` with the exception; a `CaBusinessException` is logged at Information as a refusal; `OperationCanceledException` at Warning | The hook has no return value, so it cannot hand back FAILED (11) |

The reason reaches the hook as an `int`; the Gateway's `uint` is converted without a check (4294967295 arrives as -1).
A null id reaches the hook as given. The token the hook is handed cannot be cancelled.

**Which settings the hook uses.** As in 6.15: the plugin's one client, built from the exact-case binding of
`Initialize`, and not the settings the hook is handed.

| Outcome (6.11, 8) | Before | Now | Same for the Gateway? |
|---|---|---|---|
| 2xx with any JSON object | Returns 50; one `PUT /tls/revoke/{UUID}` | Returns 50; the same one call | Same |
| Each reason: 0 to 10, and numbers that are no reason (99, 4294967295) | Not sent, not checked; returns 50 | Not sent, not checked; returns 50; the same one call | Same |
| Serial number null, empty or any text | Not sent, not read | Not sent; written to the audit line | Same |
| Stored id longer than 36 characters (UUID then text, UUID then pipe; section 5.1) | The UUID is sent | The UUID is sent | Same |
| Already revoked at the CA | Not known to the plugin: the PUT is sent and the CA's answer decides (400 with a description in the only test that names it) | The same: the PUT is sent. The guard, which would answer 50 without the PUT, is off | Same |
| Not issued yet at the CA | The PUT is sent; the CA's answer decides | The same; the guard, which would refuse it, is off | Same |
| 400 with a `description` | `Exception("Revoke Failed with message Revoke Failed with message {description}")`, no inner | **`HttpRequestException`** `Revoke Failed with message {description}`, as the plugin throws it; the same one call | **Differs**: type, the repeated prefix is gone (Decided, Q34) |
| 400 with a JSON error that has no `description` | **Returns FAILED (11)**; Warning | **`HttpRequestException`** `Revoke Failed: CSC Global refused the revocation without a description`; the Warning is unchanged; the same one call | **Differs**: an exception where a status number was returned (D2). Returning from the hook would give 50 |
| Null response from the client (mock only) | Returns FAILED (11) | **`HttpRequestException`** `Revoke Failed: CSC Global returned no response` | **Differs**, as the row above |
| 400 with an empty or `null` body | Returns 50 (D1) | Returns 50 (D1 not fixed) | Same |
| Other status from the CA, or no answer | `Exception("Revoke Failed with message Revoke request failed with status code {code}: {body}")`, no inner | **The client's `HttpRequestException`** `Revoke request failed with status code {code}: {body}` with the toolkit's `CaApiException` inside; sent once, not repeated | **Differs**: type, prefix gone, inner kept (Decided) |
| 2xx with body `null` | `Exception("Revoke Failed with message Revoke request succeeded but the response body could not be parsed")` | **`InvalidOperationException`** with that text without the prefix | **Differs** (Decided) |
| 400 whose body is not JSON | `Exception("Revoke Failed with message {the JSON reader's text}")` | **`JsonReaderException`** as the client throws it (the client's own test; not run through the plugin) | **Differs** (Decided) |
| Id null, empty or shorter than 36 | `Exception("Revoke Failed with message CA request ID '…' is missing or too short to contain a valid UUID (Parameter 'caRequestID')")`; no CA call | **`ArgumentException`** `CA request ID '…' is missing or too short to contain a valid UUID (Parameter 'caRequestID')`; no CA call | **Differs**: type, prefix gone (Decided) |
| `CscGlobalUrl` missing or empty | `Exception("Revoke Failed with message Invalid URI: The URI is empty.")` | **`UriFormatException`** `Invalid URI: The URI is empty.` | **Differs** (Decided) |
| CA disabled (`Enabled` = `false`) | `InvalidOperationException` "The CSC Global CA is in the Disabled state. Enable it to perform revocations."; Warning; no CA call | **`CaBusinessException`** "The CA plugin is disabled (Enabled=false). Enable it in the CA configuration."; Information; no CA call | **Differs**: type and text. Still a refusal without a CA call |
| `enabled` = `false` in another case | Ignored: the certificate was revoked | On preview.8 **refused** as above, because the base class bound the name. Since preview.9 (`CaseSensitiveSettings`) ignored: the certificate is revoked | Same since preview.9 |
| Before `Initialize` | With a real client: `Exception("Revoke Failed with message Invalid URI: The URI is empty.")` | **`CaConfigurationException`** "The plugin has not been configured.", Error line | **Differs** |
| Cancellation | No token; none could arrive | The token cannot be cancelled; the hook passes it to the client | Same |
| Logging | Debug entry and exit; Information `[Revoke:{id}] begin` and `end` and Debug `step SubmitRevokeCertificate …` (the plugin's flow, section 14); Information `Starting Revoke for CA request ID {id}, reason {n}` and `Revoke succeeded for CA request ID {id}`; Trace `Revoke Response`; Warning for a failure without a description; on failure Error `Revoke Failed for CA request ID {id} with message {message}` with the exception | Trace `Revoke Response` and the Warning unchanged. From the base class: Information `[revoke:{id}] begin` and `end ({n} ms)`; Information `AUDIT revoke target={id} outcome=Attempted serial={serial} reason={n}` and `outcome=Succeeded …`, or Warning `outcome=Failed {message}`; Debug `step check-reason OK` and `step revoke OK` (both written before the hook runs). On failure Error `[revoke:{id}] failed in step 'revoke': {message}` with the exception and Information `end with failure`. Disabled: Information `revoke was refused: …`. The stored id and the serial number are now in the audit lines | Log only |

Three test cases fail on differences that are not decided and were left as they were (AGENTS.md rule 2):
`CSCGlobalCAPluginTests.Revoke_FailedWithNoErrorDescription_ReturnsFailedStatus` (expects 11, gets the exception) and
`Revoke_Disabled_ThrowsInvalidOperationException` in `CSCGlobalCAPluginTests` and in `GatewayInterfaceTests` (expect
`InvalidOperationException` and its text, get `CaBusinessException`). Five cases that expected the plain `Exception`
or the prefix were changed under the decision of Q34 (section 11).

Not observed: anything against a real Gateway or the real CA; what the Gateway does with each exception type, and
what it did with a returned 11 (Q7).

### 6.17 Synchronize since stage M5 (run 4)

The plugin's own `Synchronize` is gone. The Gateway reaches the base class's `Synchronize`, which calls the hook
`ListCertificatesAsync` and puts each record the hook yields into the Gateway's buffer. The hook keeps the one call to
the CA (`GET /dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)`, with `;effectiveDate=ge={date}` on a run
that is not full; one request, no paging), the date (`DateTime.Today` minus the plugin's own `SyncFilterDays`, 5 when
that is 0 or was never set, D34 kept; `lastSync` not used), the status mapping (section 7), the decoding of the
`certificate` field (`PreparePemTextFromApi`, section 6.13), the skipping of every status but `ACTIVE` and `REVOKED`
and of every order without a certificate, and the Information, Warning and Trace lines about the mode, the count
retrieved, each record and the totals. A full run is `SyncContext.Force`, which is the Gateway's `fullSync`: the
setting `ForceCompleteSync`, which would also set it, is removed from this plugin and does not bind (tried).

Deleted from the plugin: the `try/catch` with its two handlers (Warning `Csc Global Synchronize Task was cancelled`,
Error `Csc Global Synchronize Task failed! …`), the three calls to `CompleteAdding`, the `Enabled` check with its
Warning, the plugin's own flow (`FlowLogger.Begin(Logger, "Synchronize")` and the steps `DetermineSyncMode`,
`SubmitCertificateListRequest`, `QueueCertificates`), the Debug entry and exit lines, the Trace line `Full Sync? …`,
the Information line `Csc Global Synchronize Task completed successfully`, the check of the token between records,
the `blockingBuffer.Add(…, cancelToken)` and the private method `SyncCertificates`. `GatewayStatusCode` is not set:
the hook yields only `Issued` and `Revoked`, which the base class gives the Gateway as 40 and 50, the numbers it
always got here.

**What the base class does around the hook**, observed by running the plugin through `IAnyCAPlugin` with a mocked
client, a capturing logger and, for the rows the plugin's own records cannot show, a temporary subclass whose hook
yielded made-up records. The documentation says only: return the certificates as an async sequence, honour the token
with `[EnumeratorCancellation]`, "a bounded buffer sits between this sequence and the Gateway", and (on
`SyncEngine.RunAsync`) "any exception from the listing is a run-level fault and propagates after the records already
queued have been emitted".

| What | What the base class does | Does it change what the Gateway receives from this plugin? |
|---|---|---|
| Configuration | Before `Initialize`: `CaConfigurationException` "The plugin has not been configured.", Error line; the buffer is completed | Only before `Initialize` (see the table below). No switch |
| `Enabled`, from the base class's binding (names without regard to case on preview.8; in exact case since preview.9, `CaseSensitiveSettings`) | `false`: Information `[synchronize:{id}] The plugin is disabled; synchronization skipped.`, the buffer is completed, returns; the hook is not called. It is a skip, not the `CaBusinessException` the other operations get | No for `Enabled`. For `enabled` in another case: yes on preview.8, no since preview.9 |
| What the hook is handed | `SyncContext.Force` = `fullSync`. `Since` = null on a full run, otherwise `lastSync` (a time of unspecified kind is taken as UTC, a local one converted), or now minus `SyncFilterDays` days when the base class's binding has it above 0. `PageSize` 100, `IgnoreExpired` false, `KnownStatusAsync` set, `ExtraWork` set. The settings object bound without regard to case. The token is the Gateway's own | No: the hook uses `Force` and the token and nothing else |
| The token inside an async iterator | With `[EnumeratorCancellation]`, as documented, the sequence gets a token linked to one the base class makes for the run, so the list request would no longer get the Gateway's token itself (`Synchronize_PassesTheGatewaysCancellationTokenToTheClient` failed on it) | No: the sequence is a local function that uses the hook's token, without the attribute |
| De-duplication | None. The same id twice is put in the buffer twice | No |
| Order | Kept. 3000 records through a Gateway buffer of capacity 1 arrived in the order yielded | No |
| Skipping by status | `CertStatus.Unknown` is skipped with a Warning. `Pending` and `Failed` are **handed on** (90 or the `GatewayStatusCode`; 11), with or without a certificate | No: the hook yields only `Issued` and `Revoked` |
| Skipping what the Gateway already holds (`KnownStatusLookupAsync`) | Not done for a hook that yields records: the Gateway's certificate reader was not called once, on a full or an incremental run, whatever status it would have answered. The lookup is only there for the hook to call (`SyncContext.IsUnchangedAsync`) | No. Nothing to switch off |
| Skipping expired certificates | Not done (`IgnoreExpired` is removed from this plugin and does not bind) | No |
| Record validation | None for the id: null, empty and blank ids are handed on. A record that is null makes the run fail with `NullReferenceException` | No: an order without a `uuid` was always queued under `""`, and still is |
| A record without a certificate | **Not dropped**: null or `""` reaches the Gateway as a record with a null certificate | No: the hook does not yield such a record, as the plugin never queued one |
| The certificate | Base64 DER is handed on character for character; PEM is turned into base64 DER. Text that is neither: the record is left out, Warning `Sync could not queue record {id}: The CA returned certificate data that is neither PEM nor base64.` | No: the hook yields the base64 DER `CertificateChain` gave it |
| Product id, revocation date and reason | Handed on as given (null stays null, `""` stays `""`); date and reason also for a record that is not revoked | No: product id as the CA returned it, no date or reason (D30) |
| Per-record error isolation | A record that cannot be converted **or cannot be put in the buffer** is logged at Warning (`Sync could not queue record {id}: {message}`), counted as failed, and the run goes on and ends normally. There is no limit on this path: 60 of 61 records failed and the run returned normally (`SyncFailureRatio` did not apply) | **Yes**, when the buffer refuses a record: see the table below. No switch |
| An exception from the hook or the sequence | Records yielded before it are in the buffer; the buffer is completed; the exception reaches the Gateway as thrown, with its inner exception. Error `[synchronize:{id}] failed in step 'list-and-fetch': {message}`; a `CaBusinessException` is logged at Information as a refusal | No: the old code rethrew it unchanged too |
| Cancellation | Checked before the sequence is started and between records, whether or not the hook looks at the token: `OperationCanceledException`, Warning `The operation was cancelled.`, the buffer is completed. **Records already yielded but not yet in the buffer are dropped.** On preview.8 **putting a record in the buffer did not observe the token**: with a full buffer that nobody reads, `Synchronize` was still running 5 seconds after the token was cancelled. Since preview.9 the add honours the token: with a buffer of capacity 1 that nobody read and a token cancelled after 500 ms, `Synchronize` ended after 517 ms with `OperationCanceledException`, the buffer completed (temporary probe, removed) | **Yes**, for the dropped records and the exception after the last record: see the table below. No switch |
| `CompleteAdding` | Called by the base class in every case seen: success, disabled, not configured, an exception, cancellation, and since preview.9 also a cancellation while the buffer is full | No |
| Logging | Information `[synchronize:{id}] begin` and `end ({n} ms)` or `end with failure`; Debug `step list-and-fetch OK`, written before the hook runs; Information `Synchronization finished: seen={n} emitted={n} skipped={n} ({reasons}) failed={n}.`, which counts what the hook yielded, not what the CA listed | Log only |

**Which settings the hook uses.** As in 6.15: the plugin's one client, built from the exact-case binding of
`Initialize`, and the plugin's own `SyncFilterDays` from that binding (D34, Q31), not the settings or the `Since` the
hook is handed.

| Outcome (6.12) | Before | Now | Same records in the buffer? | Same CA calls? | Same exception or cancellation? |
|---|---|---|---|---|---|
| Full run | Each `ACTIVE` and `REVOKED` order with a certificate: `CARequestID` = `uuid`, base64 DER leaf, 40 or 50, `ProductID` = `certificateType` as returned (null stays null), no revocation date or reason; in the CA's order; an id listed twice queued twice | The same, field for field (`CSR` and `OldCARequestID` null as before) | Same | Same: one `GET …?filter=status=in=(ACTIVE,REVOKED)` | Same: returns, buffer completed |
| Incremental run | The same with `;effectiveDate=ge={today − N}`; N = `SyncFilterDays` above 0, else 5; `lastSync` ignored; a missing or malformed value keeps the earlier one (D34); `syncfilterdays` in another case ignored | The same | Same | Same | Same |
| `results` null, or a null response from the client | Warning, nothing queued | The same | Same | Same | Same |
| An order with another status (`Initial`, `Pending`, a word in another case, null), or a null entry in the list | Skipped at Trace (and the Warning for an unknown word) | The same | Same | Same | Same |
| An order with an empty or non-base64 `certificate`, or text in which no certificate is found | Skipped with a Warning | The same | Same | Same | Same |
| An order without a `uuid` | Queued under `""` | Queued under `""` | Same | Same | Same |
| The CA call fails (any status, no answer, body `null`) | The buffer completed; the client's exception rethrown unchanged; Error line | The buffer completed; the client's exception as thrown, with its inner exception | Same (none) | Same; the GET is still repeated as section 9.1 says | Same |
| An `OperationCanceledException` from the client while the token is not cancelled (a mocked client only: the real client reports a timeout as `HttpRequestException` since stage M3) | Treated as a cancellation: Warning, buffer completed, rethrown | The same exception; Warning `The operation was cancelled.` | Same | Same | Same |
| CA disabled (`Enabled` = `false`) | Warning, buffer completed, returns; no CA call | Information, buffer completed, returns; no CA call | Same | Same (none) | Same |
| `enabled` = `false` in another case | Ignored: the run was made | On preview.8 **skipped**, because the base class bound the name. Since preview.9 (`CaseSensitiveSettings`) ignored: the run is made | Same since preview.9 | Same since preview.9 | Same (returns) |
| Token cancelled before the run | The list request was started with the cancelled token (the real client refuses it at once, a mocked one answers); then `OperationCanceledException` at the first record, or a **normal return** when the list was empty or had no `results` | `OperationCanceledException` before the sequence is started, in every case | Same (none) | **Differs with a mocked client only**: the client is not called | **Differs** for an empty list: an exception where it returned |
| Token cancelled between records | Records queued so far stay in the buffer; `OperationCanceledException` at the next record; no exception when it was cancelled after the last record | `OperationCanceledException`, also after the last record. **Records yielded but not yet put in the buffer are dropped** (cancelled before the second record: 0 of 1 arrived; after the third: 1 of 3) | **Differs**: fewer records of a cancelled run arrive | Same | **Differs** after the last record |
| Token cancelled while the list request is running | The request is ended, `OperationCanceledException` (section 14, stage M3) | The same: the request has the Gateway's token | Same | Same | Same |
| Token cancelled while the Gateway's buffer is full | `Add(record, token)` ended at once with `OperationCanceledException`; buffer completed | On preview.8 **`Synchronize` did not return** until the Gateway took a record: the base class's `Add` did not observe the token. Since preview.9 it ends at once with `OperationCanceledException`, buffer completed (probed 2026-12-03: 517 ms for a token cancelled after 500 ms; the one record already in the buffer stays there) | Same | Same | Same since preview.9 |
| The buffer refuses a record (seen with a buffer already completed) | `InvalidOperationException` from `Add`, rethrown | **Returns normally**; Warning `Sync could not queue record {id}: …` for each record | Same (none) | Same | **Differs**: no exception |
| Before `Initialize` | With a real client: `UriFormatException` `Invalid URI: The URI is empty.`, buffer completed | **`CaConfigurationException`** "The plugin has not been configured.", Error line, buffer completed | Same (none) | Same (none) | **Differs** |
| Logging | Trace `Full Sync? …`; Debug entry and exit; the plugin's flow `Synchronize` (Information `begin`/`end`, Debug steps `DetermineSyncMode`, `SubmitCertificateListRequest` with the time of the call, `QueueCertificates`); Information for the mode, the count retrieved, the totals and `Csc Global Synchronize Task completed successfully`; Warning `… was cancelled`; Error `… failed! …` | Information for the mode, the count retrieved and the totals, the Warnings and the Trace lines per record: unchanged. From the base class: the lines in the table above. No `Full Sync?`, entry, exit, `completed successfully` or flow steps; the time of the list request is in no step | Log only | | |

No test expectation had to change: the 516 cases from before the run pass as they were, the cancellation, failure
and disabled cases included. Five cases were added in `GatewayInterfaceTests` (section 11).

Not observed: anything against a real Gateway or the real CA; whether the Gateway's buffer is bounded, whether it
cancels a run, and what it does when `Synchronize` throws or does not return.

### 6.18 New enrollment since stage M5 (run 5)

The plugin's own `Enroll` is gone. The Gateway reaches the base class's `Enroll` for every enrollment type. For
`New` the base class calls the hook `EnrollNewAsync`, which is now the real code. Renewal, reissue and the decision
between them are **not** moved: their hooks hand the request to the plugin's old code (see "How renew and reissue
were kept" below).

The hook keeps: the read of `PriorCertSN` with its Debug line; **CA call 1** `GET /dbs/api/v2/admin/customfields`,
always first; the refusal of a request that carries `PriorCertSN` (Warning, FAILED, the same text, no registration
call); **CA call 2** `POST /dbs/api/v2/tls/registration` with the body from `GetRegistrationRequest` unchanged
(section 6.6), one attempt each as section 9.1 says; the Trace line `Enrollment Response: …`; `GetEnrollmentResult`
unchanged (request id = `result.status.uuid`, 90 or 11, the message, the DCV entries); and `AttachFlowSummary`
unchanged, from the plugin's own flow named `Enroll` with the steps `SubmitGetCustomFields` and `SubmitRegistration`
and the branch `New Enrollment`. The plugin's flow is kept because the base class's flow is named `enroll` and lists
its own five steps, while the tests pin `Flow: Enroll`, `Flow Step 01: SubmitGetCustomFields` and
`Flow Step 02: SubmitRegistration` in `StatusMessage` and `EnrollmentContext`. The two calls are also named in the
base class's flow (`ctx.Flow.Step`), so that its failure text names the call that failed. The result is turned into
an `EnrollOutcome`: `Failed(message, id)` for 11, `Pending(id, message)` otherwise (the base class gives the Gateway
11 and 90, so `GatewayStatusCode` is not needed), with the context entries in the same order.

Deleted from the plugin, for new enrollment: the `public new Enroll`; the `productInfo` null check; the `Enabled`
check with its Warning, its flow step and the text "The CSC Global CA is in the Disabled state. Enable it to perform
enrollments."; the `try/catch` with the Error line `Enroll failed for product {id}: {flattened exception}`, the
failed flow step and the result `{flow summary}\n\nEnrollment failed: {message}`; the Debug entry and exit lines; the
Information line `Starting Enroll for product {id}, enrollment type New`; and the lines `New Enrollment succeeded: …`
(Information) and `New Enrollment failed: …` (Error). The hook has no `try/catch`: an exception goes to the base
class.

**What the base class does around the hook**, observed by running the plugin through `IAnyCAPlugin` with a mocked
client and a capturing logger, and a temporary subclass for the rows the plugin cannot show (removed afterwards). The
documentation names the hooks and `EnrollOutcome`; the order of the steps, the texts and what is checked were learned
from the probe. The base class's steps are `start`, `resolve-kind`, `check-product`, `parse-csr`, `key-policy`,
`issue` (the hook).

| What | What the base class does | Does it change what the Gateway receives from this plugin? |
|---|---|---|
| Configuration | Before `Initialize`: FAILED (11) `operation=enroll; step=start; code=CaConfigurationException; detail=The plugin has not been configured.`, Error line | Only before `Initialize`. No switch |
| `Enabled`, from the base class's binding (names without regard to case on preview.8; in exact case since preview.9, `CaseSensitiveSettings`) | `false`: FAILED (11), `The CA plugin is disabled (Enabled=false). Enable it in the CA configuration. [operation=enroll; step=start; outcome=Refused]` (since preview.9, with `AppendEnrollSummary` false, without the text in brackets), a returned result, not an exception; no CA call; Information `enroll was refused: …`. Checked before the product and the CSR | **Yes**: the text (Decided, Q40). On preview.8 `enabled` in another case refused too; since preview.9 it is ignored as before |
| Enrollment type | `New` to `EnrollNewAsync`; `Renew` and `Reissue` to `RenewAsync` and `ReissueAsync`; `RenewOrReissue` first to `ResolveRenewOrReissueAsync`, which must answer `Renew` or `Reissue` (anything else: FAILED `…code=InvalidOperationException; detail=ResolveRenewOrReissueAsync returned New. It must return Renew or Reissue.`), with Information `The Gateway left renew or reissue to the plugin; treating the request as {kind}.` **`AlternateSSL` (4) and any number that is not a defined type are treated as `New`** | **Yes** for the explicit `Renew` and `Reissue` and for other types (table below). No switch |
| Product id | Refused when it is not in `ProductIds`, without regard to case: FAILED `Unknown product '{id}'. Available products: {all 17 ids}. [operation=enroll; step=check-product; outcome=Refused]`, no CA call. **A null `productInfo`, a null and an empty `ProductID` pass**; the hook gets a null `ProductId` for the first two (and an empty parameter set for a null `productInfo`) and `""` for the third. Nothing tells the hook that `productInfo` itself was null | **Yes** (table below). No switch |
| CSR | Parsed and its signature verified before the hook. Text that is not a CSR: FAILED `The certificate request is not readable: The CSR is not valid base64 or PEM. (Parameter 'input') [operation=enroll; step=parse-csr; outcome=Refused]`; null or empty: `…The CSR is empty. (Parameter 'input')…`; a signature that does not verify: `The certificate request is invalid or its signature does not verify. […]`. No CA call. Accepts base64 on one line or with line breaks, and PEM with LF or CRLF; RSA and EC. On preview.8 **the hook was not given the CSR text as the Gateway sent it**, only `Csr.Pem`; since preview.9 it is, as `EnrollContext.CsrText`, character for character (seen for base64 on one line and with line breaks, PEM with CRLF and with LF, and PEM with blanks before and after it) | **Yes** for a CSR that is unreadable (table below). No switch. For a readable CSR with line breaks or headers: yes on preview.8, no since preview.9 |
| Key policy | By default refuses keys outside a list (seen: `This CA does not accept RSA-1024 keys. Accepted: ECDSA-P256, ECDSA-P384, ECDSA-P521, RSA-2048, RSA-3072, RSA-4096.`) | No: **switched off**. On preview.8 by overriding `ConstraintsFor` to return a `ProductConstraints` with an empty `KeyPolicy`; since preview.9, where it is documented that `new KeyPolicy()` applies no rule, by overriding the `KeyPolicy` property with one. RSA-1024 reaches the hook, as it always reached the CA (test `EnrollNew_AKeyTheToolkitWouldRefuse_IsStillSentToTheCa`) |
| Subject | Parsed as a distinguished name at step `issue`, before the hook. `subject`, `a.example.com`, `/CN=a/O=b`: FAILED `The subject '{text}' is not a valid distinguished name: an attribute has no '='.` (or `'{x}' is not an attribute type.`) `[operation=enroll; step=issue; outcome=Refused]`, no CA call. Null, empty and ordinary names pass | **Yes** for such a subject: the plugin never read the subject. No switch |
| SAN | Handed on as given (null becomes empty); nothing refused or removed | No |
| Product parameters | Handed on as given; **null becomes an empty dictionary**. No validation (no parameter type is declared) | Only for null parameters (table below) |
| Token | The hook's token cannot be cancelled by the Gateway (`Enroll` has none) | No. The client calls get it in place of `CancellationToken.None` |
| The result the hook returns | Status 90 for `Pending`, 11 for `Failed`; `CARequestID` (also null), the context entries in order (null stays null; kept on a failed result) and a null certificate as given. The message and the context are not redacted. **Appended to every `StatusMessage`:** ` [operation=enroll; id={8 hex}; steps=resolve-kind>check-product>parse-csr>key-policy>issue>SubmitGetCustomFields>SubmitRegistration; elapsed={n}ms; outcome=Pending]` (or `Failed`; the steps are those reached) | On preview.8 **yes**: the appended text, on success and on failure, with no switch. **Since preview.9 no**: the plugin overrides `AppendEnrollSummary` to return false and the message the hook returned, or the refusal text, is handed on unchanged (decided 2026-12-03) |
| An exception from the hook | **Never reaches the Gateway** (but `OperationCanceledException`, rethrown with a Warning). FAILED (11), `StatusMessage` = `operation=enroll; step={the last step named}; code={exception type name}; detail={message}`, with no appended summary; `CARequestID` and context null. The detail is redacted (a registered secret or the shape of a credential becomes `[REDACTED]`). Error `[enroll:{id}] failed in step '{step}': {message}` with the exception. A `CaBusinessException` gives `{message} [operation=enroll; step={step}; outcome=Refused]` and an Information line. A hook that returns null gives `…code=NullReferenceException…` | **Yes**: the text of a failure that was an exception (table below). The decided rule "the original exception reaches the Gateway" (Q34) cannot be met for enrollment: the base class turns every exception into a result, as the plugin did, and the cause is not handed to the Gateway. No switch |
| Logging | Information `[enroll:{id}] begin` and `end ({n} ms)` or `end with failure`; Debug `step resolve-kind OK` … `step issue OK`, written before the hook runs; Debug `step {name} OK` when the hook names a step | Log only |

**Which settings the hook uses.** As in 6.15: the plugin's one client, built from the exact-case binding of
`Initialize`, not the settings object the hook is handed.

**How renew and reissue were kept.** `ResolveRenewOrReissueAsync`, `RenewAsync` and `ReissueAsync` are overridden and
each carries the comment "moved in a later M5 run". The decision hook decides nothing: it answers `Reissue` as a
label, because the base class requires `Renew` or `Reissue`, and sets a marker (an `AsyncLocal<bool>`). Both hooks
call `RenewOrReissueAsItWasAsync`, which calls `EnrollRenewOrReissue`: the body of the old `Enroll` for everything
but `New`, unchanged (its own flow, entry, exit and `Starting Enroll…` lines, the custom fields call, the decision,
the renewal and the reissue with every refusal, `LogEnrollmentOutcome`, and its `try/catch` that returns
`{flow summary}\n\nEnrollment failed: {message}`). It is told `RenewOrReissue` when the marker is set and the explicit
`Renew` or `Reissue` otherwise, so the explicit types still make the one custom fields call and order nothing. The
marker is needed because a hook cannot tell a request the Gateway sent as `RenewOrReissue` from an explicit one; it
relies on the base class calling the decision hook and the renew or reissue hook in the same asynchronous flow, which
is not documented and is guarded by `ExplicitRenewOrReissue_StillOrdersNothing_AlsoRightAfterARenewOrReissue`.
What the base class does around them that could not be avoided: everything in the table above (disabled, product,
CSR, subject, the appended summary, null parameters made empty); the Information line `…treating the request as
Reissue`, which is wrong for a request that ends as a renewal; the CSR handed on as one line of base64 rebuilt from
`Csr.Pem`; and a FAILED result with `Unhandled enrollment type {type} for product {id}` for an explicit `Renew` or
`Reissue`, because a hook cannot return null.

**Since toolkit 0.1.0-preview.9 (2026-12-03)** three of these are gone. The marker is deleted: the hooks read
`EnrollContext.RequestedKind`, which is `RenewOrReissue` when the Gateway left the choice to the plugin and otherwise
the type it sent (seen: explicit `Renew` gives `Kind` = `RequestedKind` = `Renew`, explicit `Reissue` likewise, and
`RenewOrReissue` gives `Kind` = `Reissue`, the label, with `RequestedKind` = `RenewOrReissue`); the same test guards
it. The decision hook still answers the label `Reissue` and decides nothing. The CSR is handed to the old code as
`EnrollContext.CsrText`, the text the Gateway sent, and no longer rebuilt. The appended summary is switched off.
What is left: the base class's checks (disabled, product, CSR, subject), null parameters made empty, the
Information line `…treating the request as Reissue`, and FAILED in place of null for the explicit types.

**Since stage M5, run 6** this arrangement is gone: `EnrollRenewOrReissue` and `RenewOrReissueAsItWasAsync` are
deleted and the three hooks are the real code (section 6.19). The row "`RenewOrReissue`, every outcome of 6.7 to
6.9 (not moved)" in the table below describes run 5 only.

The outcomes below are for a CSR the base class can read, sent as base64 on one line, unless the row says otherwise.
"+ summary" is the appended text from the table above.

**Since toolkit 0.1.0-preview.9 (2026-12-03) nothing is appended** (`AppendEnrollSummary` is false; owner decision
of 2026-12-03: the old `StatusMessage` text is kept exactly). Read every "+ summary" below as "on preview.8 only",
every "**Differs**: `StatusMessage` only" as "Same since preview.9", and every refusal text of the base class
without its ` [operation=enroll; step=…; outcome=Refused]` ending: a refusal is now the sentence alone, for example
`The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.` (seen for disabled, an unreadable
CSR, an unknown product, a subject that is not a distinguished name and a request without product information). A
failure that was an exception is unchanged: `operation=enroll; step=…; code=…; detail=…`.

| Outcome (6.5, 6.6) | Before | Now | Same result? | Same CA calls? |
|---|---|---|---|---|
| Order accepted (2xx with `result`) | 90, `CARequestID` = `result.status.uuid`, `Order Successfully Created With Order Number {commonName}`, no certificate, context = DCV entries then `Flow: Enroll`, `Flow Step 01: SubmitGetCustomFields`, `Flow Step 02: SubmitRegistration` | The same status, id, certificate and context; `StatusMessage` = the same text **+ summary** | **Differs**: `StatusMessage` only | Same: the two calls, the same body byte for byte |
| 400 | 11, no id, `{flow summary}\n\n{description}` | The same **+ summary** | **Differs**: `StatusMessage` only | Same |
| 2xx without `result` | 11, `{flow summary}\n\nCSC Global reported success but returned no result` | The same **+ summary** | **Differs**: `StatusMessage` only | Same |
| Null response (mock only) | 11, `{flow summary}\n\nCSC Global returned no response for the registration request` | The same **+ summary** | **Differs**: `StatusMessage` only | Same |
| `PriorCertSN` present | 11, `{flow summary}\n\nYou cannot renew an expired cert please perform an new enrollment.` | The same **+ summary** | **Differs**: `StatusMessage` only | Same: the custom fields call only |
| Other status from the registration | 11, `{flow summary}\n\nEnrollment failed: Registration request failed with status code {code}: {body}` | 11, `operation=enroll; step=SubmitRegistration; code={exception type name}; detail={the same message, redacted}`; no flow summary, no `Enrollment failed: ` | **Differs**: `StatusMessage`. Still a returned FAILED result | Same |
| 2xx with body `null` | 11, `…Enrollment failed: Registration request succeeded but the response body could not be parsed` | 11, `operation=enroll; step=SubmitRegistration; code={type}; detail={the same message}` | **Differs**: `StatusMessage` | Same |
| Mandatory custom field missing | 11, `…Enrollment failed: Custom field {label} is marked as mandatory, but was not supplied in the request.` | 11, `operation=enroll; step=SubmitGetCustomFields; code=Exception; detail={the same message}` (the step is the last one named, not where it failed) | **Differs**: `StatusMessage` | Same: the custom fields call only |
| The custom fields call fails, or the client throws | 11, `{flow summary}\n\nEnrollment failed: {message}` | 11, `operation=enroll; step={SubmitGetCustomFields or SubmitRegistration}; code={type}; detail={message}` | **Differs**: `StatusMessage` | Same |
| CA disabled | 11, `{flow summary}\n\nThe CSC Global CA is in the Disabled state. Enable it to perform enrollments.`, no CA call | 11, `The CA plugin is disabled (Enabled=false). Enable it in the CA configuration. [operation=enroll; step=start; outcome=Refused]`, no CA call | **Differs** (Decided, Q40) | Same (none) |
| `enabled` = `false` in another case | Ignored: the order was placed | On preview.8 refused as in the row above. Since preview.9 (`CaseSensitiveSettings`) ignored: the order is placed | Same since preview.9 | Same since preview.9 |
| `productInfo` null | `ArgumentNullException` thrown, no CA call | Refused by the hook before any call (decided 2026-12-03): 11, `The enrollment request carries no product information (no product id and no parameters). Nothing was sent to the CA. [operation=enroll; step=issue; outcome=Refused]`. Before the decision the request went on and both calls were made with `certificateType` `"-1"`. A `productInfo` with a null `ProductID` and no parameters looks the same to the hook and is refused too ("refuse both", decided 2026-12-03). Since preview.9 the message is the sentence alone, without the text in brackets | **Differs**: a FAILED result where there was an exception | Same (none) |
| Product id not in the list (D19) | Sent to the CA as `certificateType` `"-1"`; the result was the CA's answer | 11, `Unknown product '{id}'. Available products: … [operation=enroll; step=check-product; outcome=Refused]` | **Differs** | **Differs**: no call |
| Product id in another case (`csc trustedsecure ev certificate`) | Sent as `"-1"` (the plugin's lookup is exact) | Passes the base class's check (seen); still sent as `"-1"`, since the lookup is unchanged (not run as a case of its own) | Same but for the summary | Same |
| Product id null or empty | Sent as `"-1"` | The same, but a null id with no parameters, which is refused as in the row for a null `productInfo` | Same but for the summary | Same, but in that case |
| Product parameters null (D20) | 11, `…Enrollment failed: Object reference not set to an instance of an object.`, after the custom fields call | The parameters are empty: the order is sent with `""` in every field | **Differs** | **Differs**: the registration is sent |
| CSR text that cannot be read (as the `"csr"` most tests send), null or empty | Wrapped by `Pemify`, base64-encoded and sent | 11, `The certificate request is not readable: … [operation=enroll; step=parse-csr; outcome=Refused]` | **Differs** | **Differs**: no call |
| CSR whose signature does not verify | Sent | 11, `The certificate request is invalid or its signature does not verify. […]` | **Differs** | **Differs**: no call |
| CSR as PEM, or base64 with line breaks (D25, Q8) | The text went to `RequestManager` as the Gateway sent it; `Pemify` re-wrapped it as it came, headers and line breaks included, and that was base64-encoded into the `csr` field | On preview.8 the hook rebuilt one line of base64 from `Csr.Pem`, so the `csr` field was what a one-line CSR always gave. Since preview.9 the hook passes `EnrollContext.CsrText`, the text as the Gateway sent it, to the same unchanged code: the `csr` field is what the old code sent for the same text (test `Enroll_SendsTheCsrTextAsTheGatewayGaveIt_WrappedAsItAlwaysWas`, five forms, new enrollment and reissue). D25 was kept then. **Since 2026-12-03 D25 is fixed (section 14, Decided): the hook passes the same text, and `Pemify` sends PEM as well-formed PEM and base64 with line breaks as the same base64 on one line would be sent; one line of base64 is sent as before. The test is now `Enroll_SendsOneLineOfBase64WrappedAsItAlwaysWas_AndPemAsWellFormedPem`, with the expected text of each of the five forms written out** | Same result | Same since preview.9 |
| Subject that is not a distinguished name | Ignored | 11, `The subject '{text}' is not a valid distinguished name: … [operation=enroll; step=issue; outcome=Refused]` | **Differs** | **Differs**: no call |
| Before `Initialize` | 11, `…Enrollment failed: Invalid URI: The URI is empty.` | 11, `operation=enroll; step=start; code=CaConfigurationException; detail=The plugin has not been configured.` | **Differs**: `StatusMessage` | Same (none) |
| `RenewOrReissue`, every outcome of 6.7 to 6.9 (not moved) | As 6.7 to 6.9 | The same status, id and context, the same CA calls and lookups; `StatusMessage` **+ summary**; an exception still gives `{flow summary}\n\nEnrollment failed: {message}` **+ summary**. The rows above for disabled, product, CSR, subject and null parameters apply | **Differs**: `StatusMessage` only | Same |
| Explicit `Renew` or `Reissue` (D15) | **null** returned, after the custom fields call, with a Warning | 11, `Unhandled enrollment type {type} for product {id}` **+ summary**; the Warning unchanged | **Differs**: a result where there was null | Same: the custom fields call only |
| `AlternateSSL` or an undefined type | **null** returned, after the custom fields call | Treated as `New`: the order is placed | **Differs** | **Differs**: the registration is sent |
| Logging, new enrollment | Debug entry and exit; Information `Starting Enroll for product …`; the plugin's flow (`[Enroll:{id}] begin`, `end`, the two steps with their times, the branch); `New Enrollment succeeded: …` or Error `New Enrollment failed: …`; Error `Enroll failed for product …` for an exception | The plugin's flow lines, the Debug `Prior cert sn` line, the Warning for `PriorCertSN` and the Trace line: unchanged. From the base class: the lines in the table above. No entry, exit, `Starting Enroll`, `New Enrollment succeeded/failed` or `Enroll failed for product` line | Log only | |

Tests: two expectations were changed, both for the disabled text (Q40). 36 cases failed and were left as written;
32 of them only because they sent the text `"csr"`, which the base class refuses before any CA call (section 11).

**Decided 2026-12-03** (section 14, Q48 to Q52). Accepted: the base class's refusal of an unreadable or unsigned
CSR, of a subject that is not a distinguished name and of a product id that is not in the list (to be checked
against a Gateway sandbox before release); its FAILED text when the CA call throws; FAILED in place of null for the
explicit `Renew` and `Reissue`; `AlternateSSL` and undefined types as a new enrollment. Not accepted: the summary
appended to `StatusMessage`, which waits for a switch in toolkit 0.1.0-preview.9. Added to the hook: it refuses a
request without product information (a null `productInfo`) before any CA call, by throwing `CaBusinessException`.
The rows above say "+ summary" until that switch is in use. The tests after the decisions are in section 11.

**In use since 2026-12-03 (toolkit 0.1.0-preview.9).** The switch is `AppendEnrollSummary`; the plugin returns
false from it and the `StatusMessage` of every enrollment result that the plugin writes is again exactly the old
text. Also decided 2026-12-03: a request with no product id and no parameters is refused with FAILED and no CA call
whether `productInfo` itself was null or not ("refuse both").

Not observed: anything against a real Gateway or the real CA; in what form the Gateway sends the CSR (Q8); what the
Gateway shows of the appended summary and of the new failure texts; whether the Gateway ever sends the explicit
`Renew`, `Reissue` or `AlternateSSL` types, a null `productInfo` or null parameters.

### 6.19 Renew, reissue and the decision between them since stage M5 (run 6)

The decision is made in the base class hook `ResolveRenewOrReissueAsync`, and the renewal and the reissue are the
hooks `RenewAsync` and `ReissueAsync`. Product validation and the annotations are not moved (they were in run 7,
section 6.20).

**The decision hook** (`ResolveRenewOrReissueAsync`, which hands on to `DecideRenewOrReissueAsync`) reads
`PriorCertSN` from the product parameters it is handed and, when there is one, makes the lookups of 6.5 and 6.7 in
the order they were always made: **CA call 1** `GET /dbs/api/v2/admin/customfields`; the Gateway's
`GetRequestIDBySerialNumber(priorSn)`; **CA call 2** `GET /dbs/api/v2/tls/certificate/{UUID}`; the rule (order date
plus one year against `RenewalWindowDays`, `DateTime.TryParse` and `DateTime.UtcNow` as before, D12 kept); and, when
there is no usable order date or the lookup throws (still swallowed with its Warning), the Gateway's
`GetExpirationDateByRequestId` with the stored id as it is and, when that is null, the second read of the record
(D10 and D11 kept: one more `GET /tls/certificate/{UUID}`, whose answer is never a date). It answers `Renew` or
`Reissue` and records the steps `SubmitGetCustomFields`, `FetchLiveCertForDecision` and `DetermineRenewOrReissue`
in the plugin's own flow named `Enroll`, with the same notes.

**What the decision hook is not given, and how that was bridged.** The hook is handed the settings, the product id,
the product parameters and a token. That is enough to decide: the prior serial number is in the parameters, the
Gateway's reader is the base class's `CertificateData`, and the CSR, the subject and the SANs were never read for
the decision. Three things are missing, each a gap in the toolkit:

1. *No way to hand anything to the hook that acts on the decision.* The custom fields (read before the decision,
   needed in the order) and the step summary (the requester sees the steps of the decision in `StatusMessage` and
   `EnrollmentContext`, tests TP:1043, `RenewOrReissue_DecidesAndOrdersAsItAlwaysDid`) have to reach `RenewAsync` or
   `ReissueAsync`. The hook has no `EnrollContext`, and the context the later hook gets has no place for them.
   Bridge: the plugin keeps a `RenewOrReissueDecision` (custom fields, flow, refusal text) in an `AsyncLocal`. It
   is set in `ResolveRenewOrReissueAsync`, which for that reason is not an `async` method, and read by the hook the
   base class calls next. This relies on the base class calling both hooks in one asynchronous flow, which is not
   documented; it is what run 5 relied on for its marker on preview.8. It is guarded by
   `RenewOrReissue_TwoRequestsAtOnce_EachActsOnItsOwnDecision` and
   `ExplicitRenewOrReissue_StillOrdersNothing_AlsoRightAfterARenewOrReissue`, and it fails closed: a hook that
   finds no decision, or one already used, throws and no order is sent.
2. *No way to answer "neither".* The hook must answer `Renew` or `Reissue` (anything else is a fault) or throw.
   The two refusals of 6.7 (no prior serial number; no request id for it) are results with the step summary in
   front, as the hooks return them. Bridge: the decision hook answers `Reissue` as a label and `ReissueAsync`
   returns the refusal. For "no request id" the text is written in the decision hook, with the steps so far, and
   handed on.
3. *No flow to name a step in.* `EnrollNewAsync`, `RenewAsync` and `ReissueAsync` name each CA call in the base
   class's flow (`ctx.Flow.Step`), so that its failure text says which call failed. The decision hook has no
   flow: a fault in it is reported as `step=resolve-kind`, whichever lookup failed.

**The order of the base class's steps** (observed with a temporary probe, removed; not documented): `start`
(configuration, `Enabled`), `resolve-kind` (the decision hook), `check-product`, `parse-csr`, `key-policy`,
`issue` (the subject, then the hook). The decision is therefore asked for **before** the product id, the CSR and
the subject are checked. Two consequences:

- A request **without** a prior serial number: the decision hook looks nothing up, not even the custom fields. The
  custom fields call is made by `ReissueAsync`, after the checks, followed by the refusal as before. So a request
  the base class refuses still causes no call (the decided rule holds, tests
  `Enroll_UnreadableCsr_IsRefusedWithoutCallingTheCa` and its neighbours pass as written).
- A request **with** a prior serial number: the lookups of the decision are made before the checks. When the base
  class then refuses the request, the CA has been asked for the custom fields and, when the Gateway holds a
  request id, for the record. Nothing is ordered. This cannot be avoided with the decision in this hook: the hook
  is not given the CSR or the subject, and repeating the base class's checks in the plugin is what the stage
  deletes. Section 14, Proposed.

**The hooks.** `RenewAsync` keeps: the refusal when `Applicant Last Name` is not a key (D38); the second
`GetRequestIDBySerialNumber`, whose answer goes to the CA as it is (D17); **CA call 3** `POST /dbs/api/v2/tls/renewal`
with the body from `GetRenewalRequest` unchanged, the CSR text as the Gateway sent it (`EnrollContext.CsrText`),
sent once; the Trace lines `Renew uUId` and `Renewal Response`; `GetRenewResponse` and `AttachFlowSummary`
unchanged. `ReissueAsync` keeps the same for a reissue: the refusal without `Applicant Last Name`, the second
lookup read down to its UUID and refused when shorter than 36, `POST /dbs/api/v2/tls/reissue`, `GetReIssueResult`.
Both end the plugin's flow the decision hook began. Both are also called for the Gateway's explicit `Renew` and
`Reissue` (`EnrollContext.RequestedKind`), which are answered as since run 5: the custom fields call, a Warning, and
FAILED `Unhandled enrollment type {type} for product {id}` (Q52 is still open on what they should do).

**Deleted from the plugin:** `EnrollRenewOrReissue` (the old body) and `RenewOrReissueAsItWasAsync`; the
`try/catch` with the Error line `Enroll failed for product {id}: {flattened exception}`, the failed flow step
`Enroll` and the result `{flow summary}\n\nEnrollment failed: {message}`; the Debug entry and exit lines; the
Information line `Starting Enroll for product {id}, enrollment type {type}`; `LogEnrollmentOutcome` with its lines
`Renewal|Reissue succeeded: …` (Information) and `Renewal|Reissue failed: …` (Error, the plugin's copy:
`RequestManager` still writes `Renewal successfully submitted for …` and `Renewal failed: …` itself); and the run 2
workaround `FallbackRevocationDateAsync` with its `try/catch`, its Error line `Error occurred getting single cert
for CA request ID …` and its plain `Exception("Error Occurred getting single cert …")` (Q38). The one `try/catch`
that stays is the plugin's rule of 6.7 step 6, a failed lookup at the CA falls back to the Gateway's expiry; a
`catch` that only ends the plugin's flow when the decision hook fails rethrows.

**The base class's log line and capability flags.** After the decision the base class logs Information
`The Gateway left renew or reissue to the plugin; treating the request as {kind}.` It now names what the plugin
decided (`Renew` or `Reissue`); in run 5 it always said `Reissue`. For the two refusals of 6.7 it still says
`Reissue`, the label. It changes nothing the Gateway receives. The capability flags (`Capabilities`, with `Renew`
and `Reissue`) are not overridden; with the defaults both hooks are reached, for the decided kinds and for the
explicit types, and nothing was refused for a missing flag in any case run. Neither changes a result.

Everything below was observed by running the plugin through `IAnyCAPlugin` with a mocked client, a mocked
certificate reader and a capturing logger (a temporary probe, removed), unless the row says it was not run.
"Before" is the plugin up to run 5, where the old code ran behind the hooks: the outcomes of 6.7 to 6.9 with the
base class's changes of 6.18 already in place.

| Outcome (6.5, 6.7 to 6.9) | Before | Now | Same result (status, message, id, certificate, context)? | Same CA calls and lookups, same order? |
|---|---|---|---|---|
| No prior serial number (absent, empty), 6.7 step 1 | 11, `{flow summary}\n\nCannot renew or reissue: no prior certificate serial number was supplied.`, no id, no context; the custom fields call only | The same, from `ReissueAsync` | Same | Same |
| No request id in the Gateway for the serial number, step 2 | 11, `{flow summary}\n\nCannot renew or reissue: no prior request found for serial number {sn}.`; custom fields, then the Gateway lookup | The same; the text is written in the decision hook and returned by `ReissueAsync` | Same | Same |
| Order date parses; order ends within `RenewalWindowDays`, step 4 | Renewal | Renewal (`Renew` from the decision hook) | Same | Same: custom fields, Gateway request id, `GET /tls/certificate/{UUID}`, Gateway request id, `POST /tls/renewal` |
| Order date parses; order ends later | Reissue | Reissue | Same | Same, with `POST /tls/reissue` |
| Order date missing or unparsable, step 5 | Gateway expiry: renewal when it is before now, else reissue; no expiry: the record read a second time, then reissue | The same | Same | Same: …, `GET` certificate, Gateway expiry, (`GET` certificate again), Gateway request id, the order |
| The lookup at the CA throws, or the stored id is too short to read (step 6) | Swallowed with a Warning; step `FetchLiveCertForDecision` failed twice in the summary (`falling back to cert expiry: {message}`); the fallback as above | The same | Same | Same |
| The fallback's own read of the record throws (step 6, D11) | 11, `{flow summary}\n\nEnrollment failed: Error Occurred getting single cert {reason}` | 11, `operation=enroll; step=resolve-kind; code={type of the exception as thrown}; detail={reason}`; no flow summary, no `Error Occurred getting single cert ` | **Differs**: `StatusMessage` (Decided: Q49, and Q34 for the prefix) | Same |
| The custom fields call throws | 11, `{flow summary}\n\nEnrollment failed: {message}` | 11, `operation=enroll; step=resolve-kind; code={type}; detail={message}` with a prior serial number; `step=SubmitGetCustomFields` without one and for the explicit types | **Differs**: `StatusMessage` (Decided, Q49). The step named for a request with a prior serial number is the base class's, not the call | Same |
| The Gateway's `GetRequestIDBySerialNumber` throws in the decision | 11, `…Enrollment failed: {message}` | 11, `operation=enroll; step=resolve-kind; code={type}; detail={message}` | **Differs**: `StatusMessage` (Decided, Q49, taken to cover a lookup that throws during enrollment as it covers a CA call) | Same |
| Renewal, `Applicant Last Name` not a key (6.8) | 11, `{flow summary}\n\nOne click Renew Is Not Available for this Certificate Type.  Use the configure button instead.`; no order | The same | Same | Same: custom fields, Gateway request id, `GET` certificate |
| Renewal accepted | 90, `CARequestID` = `result.status.uuid`, `Renewal Successfully Submitted For {commonName}`, no certificate, context = DCV entries then `Flow: Enroll`, `Flow Step 01: SubmitGetCustomFields`, `Flow Step 02: FetchLiveCertForDecision`, `Flow Step 03: DetermineRenewOrReissue`, `Flow Step 04: SubmitRenewal` | The same | Same | Same; `uuid` is the stored id as it is (D17), `csr` as before for every form of the text |
| Renewal answered 400 with a `description` | 11, `{flow summary}\n\n{description}` | The same | Same | Same |
| Renewal: 2xx without `result`, or a null response | 11, `{flow summary}\n\nCSC Global reported success but returned no result` (or `…returned no response for the renewal request`) | The same code (`GetRenewResponse`, `AttachFlowSummary`), not changed; not run through the plugin in this run | Same (by the code) | Same |
| Renewal: another status, or the client throws | 11, `{flow summary}\n\nEnrollment failed: Renewal request failed with status code {code}: {body}` | 11, `operation=enroll; step=SubmitRenewal; code=HttpRequestException; detail={the same message}` | **Differs**: `StatusMessage` (Decided, Q49) | Same; sent once |
| Reissue, `Applicant Last Name` not a key (6.9) | 11, `…One click Reissue Is Not Available for this Certificate Type.  Use the configure button instead.` | The same | Same | Same |
| Reissue, the second lookup gives an id shorter than 36 | 11, `…Cannot reissue: no prior request found for the supplied certificate serial number.` | The same | Same | Same |
| Reissue accepted | 90, id, `Reissue Successfully Submitted For {commonName}`, context as for a renewal with `Flow Step 04: SubmitReissue` | The same | Same | Same; `uuid` is the first 36 characters |
| Reissue answered 400, 2xx without `result`, null response | As for a renewal, with "reissue" | The same code (`GetReIssueResult`, `AttachFlowSummary`), not changed; not run through the plugin in this run | Same (by the code) | Same |
| Reissue: another status, or the client throws | 11, `…Enrollment failed: Reissue request failed with status code {code}: {body}` | 11, `operation=enroll; step=SubmitReissue; code=HttpRequestException; detail={the same message}` | **Differs**: `StatusMessage` (Decided, Q49) | Same; sent once |
| A mandatory custom field missing from the parameters, or the second Gateway lookup throws, in a renewal or reissue | 11, `…Enrollment failed: {message}` | Not run. By what 6.18 shows, 11 with the base class's text and the last step named, which here is the base class's `issue` | **Differs**: `StatusMessage` (Decided, Q49) | Same |
| Explicit `Renew` or `Reissue` (D15) | 11, `Unhandled enrollment type {type} for product {id}`, a Warning, the custom fields call only (since run 5; null before) | The same | Same | Same |
| CA disabled | 11, the base class's sentence; no call (since run 5) | The same. The base class refuses before it asks for the decision: no call to the CA or to the Gateway's reader (test) | Same | Same (none) |
| CSR unreadable or unsigned, product id not in the list, subject not a distinguished name; request **without** a prior serial number | 11, the base class's refusal; no call (since run 5) | The same | Same | Same (none) |
| The same; request **with** a prior serial number | 11, the base class's refusal; **no call** | 11, the same refusal text. **The decision's lookups were made first**: the custom fields call, the Gateway's request id and, when there is one, `GET /tls/certificate/{UUID}` (and the fallback lookups). No order | Same result | **Differs** (Proposed): up to two reads at the CA and two lookups in the Gateway for a request that is refused |
| The same, and a lookup of the decision throws (not run; follows from the order of the steps) | 11, the base class's refusal | 11, `operation=enroll; step=resolve-kind; code=…; detail=…`: the fault is met before the check | **Differs** (Proposed): `StatusMessage` | **Differs**, as the row above |
| `productInfo` null, or parameters null, with `RenewOrReissue` | The custom fields call, then 11 `…no prior certificate serial number was supplied.` (since run 5) | The same | Same | Same |
| Before `Initialize` | 11, `operation=enroll; step=start; code=CaConfigurationException; …` (6.18) | Not run in this run; the base class's `start` comes before the decision, as for a disabled CA | Same (not run) | Same (none) |
| Logging | The plugin's flow lines `[Enroll:{id}] …`, Debug entry and exit, Information `Starting Enroll for product …`, `Renewal\|Reissue succeeded: …` or Error `… failed: …`, Error `Enroll failed for product …` for an exception, Error `Error occurred getting single cert …` for a failed second read; from the base class `…treating the request as Reissue` always | The plugin's flow lines, the Debug `Prior cert sn` line, every Warning and Trace line: unchanged. The five deleted lines are gone. From the base class: `…treating the request as Renew\|Reissue` after the steps of the decision; Error `[enroll:{id}] failed in step '{step}': …` for an exception. **When the base class refuses a request after the decision, the plugin's flow is never ended**: its `[Enroll:{id}] begin` has no `end` line | Log only | |

Tests: one expectation was changed (Q49) and one test renamed; 13 cases were added (section 11). No test was left
failing.

Not observed: anything against a real Gateway or the real CA; whether the Gateway calls `Enroll` so that the two
hooks of one request run in one asynchronous flow under every host (the bridge above fails closed if not); a
cancelled token (the hooks pass theirs to the client where the old code passed none; the Gateway cannot cancel an
enrollment).

### 6.20 Product validation, the product ids and the annotations since stage M5 (run 7)

The plugin's own `ValidateProductInfo`, `GetTemplateParameterAnnotations` and `GetProductIds` are gone. The Gateway
reaches the base class's methods. `ProductIds` is the list itself (the ten current names, then the seven older
ones); `ProductConfigType` names the new class `CscGlobalProductConfig`, from which the base class builds the
template parameter annotations; `ValidateProductAsync` is overridden. **One method could not go:**
`GetCAConnectorAnnotations` is still hidden by the plugin, now as four lines around the base class's, because the
base class gives the two secrets no default where the Gateway has always been given an empty text (below). The class
therefore still names `IAnyCAPlugin` itself, for that method and for `Initialize`.

**Since toolkit 0.1.0-preview.10 (2026-12-03) two things below are no longer so.** (1) The plugin does not hide
`GetCAConnectorAnnotations` any more: the toolkit shows a secret's annotation default when one is set for display,
and `CscGlobalConfig` sets `""` for `ApiKey` and `BearerToken` with
`[SettingOverride(…, AnnotationDefault = "")]`. The seven annotations are unchanged and the annotation tests pass
as written. The class names `IAnyCAPlugin` for `Initialize` only. (2) Product parameter names are handed to the
hooks, and validated, in exact case (`CaseSensitiveSettings`): a name in another case is ignored again, and two
names that differ only in case no longer fail the request. Five tests assert it (section 11). The text below is
left as written for run 7. The toolkit's XML documentation of `AnnotationDefault` does not say that it now applies
to a secret; the conformance suite still expects null there (section 17.5, Q75).

Everything below was observed by running the plugin through `IAnyCAPlugin` and, side by side, the plugin's old
methods and the base class's on the same object, with a capturing logger (temporary probes, removed). The toolkit's
documentation names the members; what the base class checks, in which order, with which exception and text, and
what it does with the connection information, is not in it.

**Product ids.** The same 17 names in the same order, as a `List<string>`, also before `Initialize` (compared
element by element with what the old method returned; test
`GetProductIds_AreTheTenCurrentNamesThenTheSevenOlderOnes_InTheirOrder`).

**Connection setting annotations** (old method against the base class's, field by field):

| Setting | Name, place in the order, `Type`, `Hidden`, `Comments` | `DefaultValue` before | `DefaultValue` from the base class |
|---|---|---|---|
| `Enabled`, `CscGlobalUrl`, `DefaultPageSize`, `SyncFilterDays`, `RenewalWindowDays` | Same | `"true"`, `""`, `"100"`, `"5"`, `"30"` | Same |
| `ApiKey`, `BearerToken` | Same (`String`, hidden, the description with the toolkit's ` Secret. Accepts the value itself (least preferred).`) | `""` | **null** |

The toolkit shows no default for a secret and has no switch for it: `[Setting(Secret = true, Default = "")]`,
`[SettingOverride(…, Default = "")]` and `[SettingOverride(…, AnnotationDefault = "")]` were each tried on a probe
class and each gave null. The M2 test `Annotations_AreTheSevenSettingsInTheirOldOrder_WithTheOldTypeDefaultAndHiddenFlag`
pins `""`, and the stage says it must pass unchanged. So the plugin keeps a `public new GetCAConnectorAnnotations`
that calls the base class's and puts `""` where a default is null. It is the one thing left of that method;
`CscGlobalConfig.ConnectorAnnotations()`, which the old method read, is deleted. Without those four lines the
Gateway would be handed null for the two secrets and that one test would fail (Q58).

**Template parameter annotations.** Identical: the twelve names in the old order, each with the old `Comments`
text, `Hidden` false, `DefaultValue` `""` (a string), `Type` `String` and `Number` for `Term` (compared field by
field, old method against the base class's; test
`TemplateParameterAnnotations_AreTheTwelveParametersInTheirOldOrder_WithTheOldCommentsTypeDefaultAndHiddenFlag`).
Before `Initialize` too. How the class had to be written to get there:

- Every property is text with `Default = ""`. `Term` is text as well, shown as `Number` through
  `[SettingOverride(nameof(Term), AnnotationType = "Number")]` on the class. That attribute is documented for a
  setting inherited from a base class; it also works on a setting the class declares itself (observed).
- A `Term` declared as a number does not work with an empty default: the binder then reads the default `""` as a
  value, so a request **without** a term gets Warning `Product settings: Setting 'Term' must be a number (got '').
  The value is ignored and the default is used.` every time, and with a strict binder is refused. Without
  `Default = ""` the annotation's default is null, not `""`.

**What `ProductConfigType` brings with it.** The documentation of the property says "Used only to generate
annotations and docs". That is not so (the documentation of `EnrollContext.ProductSettings` and
`BindProductSettings` says the opposite): once it is set the base class binds the product parameters to the class
**when a template is validated and before every enrollment of every type**, and hands the result to the hook as
`EnrollContext.ProductSettings`. Observed with probe classes:

| What | What the base class does | With `CscGlobalProductConfig` |
|---|---|---|
| A parameter the class does not declare (a custom field, `PriorCertSN`) | Ignored by the binding; still in `ProductParameters` | No change |
| A declared parameter that is absent, null parameters, a null value | The default; nothing logged | No change |
| A value that does not fit its property (`Term` = `abc` or `1.5` on a number) | The binding follows the plugin's `LenientSettings` (not documented for product settings). Lenient, as this plugin is: Warning `Product settings: Setting 'Term' must be a number (got 'abc'). The value is ignored and the default is used.`; the request goes on and the hook still finds `abc` in `ProductParameters`. Strict: the template is refused with `CaBusinessException` `The product settings are not valid: Setting 'Term' must be a number (got 'abc').` and the enrollment is FAILED (11) with that text before any CA call (for `RenewOrReissue` also before the custom fields call) | Cannot happen: every property is text |
| A parameter marked `Required` that is missing | Refused as in the strict case, lenient or not | Cannot happen: none is required |
| The settings object | In `EnrollContext.ProductSettings` | Not read: the hooks take every value from `ProductParameters`, as `RequestManager` always did |
| Log lines | None when every value binds | None |

With `CscGlobalProductConfig` the result of product validation, the result of a new enrollment, the body sent to
the CA and every log line were the same with and without `ProductConfigType`, with a lenient and with a strict
binder, for: all twelve parameters and one more; no parameters; null parameters; `Term` = `abc`; `Term` = `""`; a
null value; names in another case; an older product name; an unknown product id. So no enrollment and no template
that passed before is refused for a parameter, and the enrollment behaviour of runs 5 and 6 is unchanged (tests
`ValidateProductInfo_OfferedProduct_ReturnsWhateverTheParameters` and
`EnrollNew_IsNotRefusedForAParameter_AndSendsTheTermAsItWasEntered`, eight cases each). No parameter value was
found in any log line.

**Found while probing, and in place since run 5 (not caused by this run):** the base class copies the product
parameters into a dictionary that matches names without regard to case before it calls a hook or validates a
product. Two consequences, neither recorded before (section 14, Proposed; Q61):

- A parameter name in another case is now read: `applicant first name` = `Bob` fills `applicantFirstName` in the
  order, where the plugin read names exactly and sent `""` (seen). By the same dictionary `applicant last name`
  passes the gate of 6.8 and 6.9, `priorcertsn` is read as the prior serial number, and a custom field label
  matches in any case (not run).
- Two parameters whose names differ only in case fail the request: enrollment is FAILED (11)
  `operation=enroll; step=check-product; code=ArgumentException; detail=An item with the same key has already been
  added. Key: term`, logged at Error, with no CA call; product validation throws that `ArgumentException`. The
  plugin's code read the Gateway's own dictionary and had no such failure.

**Product validation.** The base class's `ValidateProductInfo` checks, in this order: a product id is there; it
is one of `ProductIds`, compared without regard to case; the parameters bind to `ProductConfigType`; then it calls
the hook. It does not look at the connection information it is passed, and it does not look at `Enabled` at all,
neither in that argument nor in the settings of `Initialize`. It makes no call to the CA.

The plugin's own check was the same lookup in the same 17 names, so the hook has nothing left to check
(AGENTS.md: do not repeat what the base class does). It writes the Information line the plugin always wrote for a
product it accepts and returns. Deleted from the plugin: the `public new ValidateProductInfo`; the binding of the
connection information for `Enabled`, with its Warning for a malformed value; the check of `Enabled` with its
Warning `… Skipping ValidateProductInfo.`; the lookup in `ProductIDs.productIds` and `legacyProductIdAliases`; the
Error line `Cannot find product ID {id} in the list of supported CSC Global products`; the
`ArgumentException("Cannot find {id}", "ProductId")`; the Debug entry and exit lines.

| Outcome (6.3) | Before | Now | Same for the Gateway? |
|---|---|---|---|
| A product id the plugin offers: a current name, an older name, either in another case | Returns | Returns | Same |
| The same, with any parameters: none, null, a term that is not a number, a null value, names the plugin does not declare | Returns (parameters were never read) | Returns | Same |
| A product id the plugin does not offer | `ArgumentException` `Cannot find {id} (Parameter 'ProductId')`, `ParamName` `ProductId` | **`CaBusinessException`** `Unknown product '{id}'. Available products: {the 17 names, comma separated}.`, no inner exception | **Differs**: type and text. No switch: the base class refuses before the hook is called |
| A product id with a blank before or after it | `ArgumentException` as above | `CaBusinessException` as above | **Differs**, as the row above |
| A product id that differs from an offered one only by a character the invariant culture ignores (seen: a soft hyphen, a zero-width space) | Returns: the plugin compared with `InvariantCultureIgnoreCase` (an older name likewise) | **`CaBusinessException`** `Unknown product …` | **Differs**: refused where it validated. At enrollment such an id was sent to the CA as type `-1` (D19); since run 5 the base class checks the id there too (this form was not run at enrollment) |
| `productInfo` null | `NullReferenceException` | **`CaBusinessException`** `A product id is required.` | **Differs** |
| Product id null, empty or blank | `ArgumentException` `Cannot find {id} (Parameter 'ProductId')` | **`CaBusinessException`** `A product id is required.` | **Differs**: type and text |
| Parameters null, or empty | Returns (not read) | Returns | Same |
| Two parameters whose names differ only in case | Returns (not read) | **`ArgumentException`** `An item with the same key has already been added. Key: {name}`, logged at Error as a fault | **Differs** (the dictionary described above) |
| CA disabled in the connection information passed (`Enabled` = `false`), a product the plugin offers | Warning, returns; nothing validated | Returns; validated | Same |
| The same, a product the plugin does not offer, or a null `productInfo` | **Returns**: validation was skipped (test TP:1122) | **`CaBusinessException`** `Unknown product …` (or `A product id is required.`) | **Differs**: the base class does not skip product validation for a disabled CA; it validates as for an enabled one |
| CA disabled at `Initialize`, enabled or absent in the connection information | Validated: only the argument counted | Validated | Same, but for the exception of an unknown product |
| Before `Initialize` | Validated | Validated: product validation needs no configuration | Same, but for the exception of an unknown product |
| The connection information argument: null, empty, complete, or with malformed values | **Used** for `Enabled` only (bound in exact case, leniently; null or malformed counted as enabled, a malformed value with a Warning) | **Ignored** altogether | Same result when it does not say `Enabled` = `false`; no Warning for a malformed value |
| `enabled` = `false` under a name in another case, in the connection information | Ignored: validated | Ignored, with everything else in it | Same |
| Cancellation | No token | The hook is handed a token; nothing uses it | Same |
| Logging | Debug entry and exit; the binder's Warning for a malformed connection value; Warning when disabled; Information `Validated product ID '{id}' configured for AnyGateway`; Error `Cannot find product ID {id} in the list of supported CSC Global products` | Information `[validate-product:{id}] begin` and `end ({n} ms)`; Debug `step product-rules OK`; the same Information `Validated product ID '{id}' …` line, from the hook, with the id as the Gateway sent it; for a refusal Information `[validate-product:{id}] validate-product was refused: {text}` in place of the Error line; for the duplicate names Error `failed in step 'product-rules': …` with the exception and `end with failure` | Log only |

**The base class's other checks.** It refuses an empty and an unknown product id (rows above; the plugin refused
both as well, with another exception, except on a disabled CA). `ConstraintsFor` is not overridden and the base
class's answers null (observed; not documented), so no lifetime range is checked in product validation or in
enrollment: a `Term` or any other parameter with a value that is not a number, or a very large one, changed
nothing. The key rule stays the plugin-wide `KeyPolicy` without a rule (6.18). Neither changes anything.

Four test cases failed on the differences above and the run left them as they were. Decided 2026-12-03 (section
14): the base class's exception for an unknown, empty or missing product id, and validation regardless of what the
connection information says about `Enabled`. The four expectations were changed after that (section 11). The other
differences are not decided.

Not observed: anything against a real Gateway, in particular how it shows a `CaBusinessException` from product
validation where it had an `ArgumentException`, whether it validates a template for a disabled CA, whether it
passes a product id or parameter names in another case, and whether its dictionary can hold two names that differ
only in case.

**Stage M5, closing.** Every operation of `IAnyCAPlugin` now runs in the base class. What is still in the plugin
class where the base class was expected to take over, and why:

- `public new Initialize`: the two `ArgumentNullException` checks (the base class accepts null, Q32); a note of
  which setting names the Gateway supplied, which `BindResult` does not give and D34 needs (Q31); and
  `RequireConfig()`, so that a configuration that cannot be bound is thrown from `Initialize` as it always was.
- `public new GetCAConnectorAnnotations`: the empty default of the two secrets (above, Q58). Because of these two
  methods the class still names `IAnyCAPlugin` (Q29).
- `Enabled`, `SyncFilterDays` and `RenewalWindowDays` as the plugin's own properties, set in `OnConfigured` with
  the old log lines: `SyncFilterDays` keeps its earlier value when its name is absent or refused (D34), which the
  bound settings cannot express; the tests read all three.
- The one client, kept by the plugin and built at first use from the settings of `OnConfigured`, not built from
  the settings each hook is handed (one client per configuration, section 14; a URL that cannot be used still
  fails the operation and not `Initialize`).
- The plugin's own flow named `Enroll` next to the base class's, because the step summary in `StatusMessage` and
  `EnrollmentContext` is pinned as `Flow: Enroll` with the plugin's steps (Q14, Q48).
- The reading of the stored id, the status mapping with `GatewayStatusCode`, the certificate decoding and the
  refusals that are the plugin's own rules (`PriorCertSN` on a new enrollment, `Applicant Last Name`, no prior
  serial number, no request id): plugin-specific, and not expected to move.

Workarounds still in place after stage M5, each with the gap it stands in for:

1. The `Initialize` wrapper and the `GetCAConnectorAnnotations` wrapper, and `IAnyCAPlugin` named on the class.
2. The `AsyncLocal` bridge that carries the custom fields, the step summary and a refusal text from
   `ResolveRenewOrReissueAsync` to `RenewAsync` or `ReissueAsync`; the decision hook is not an `async` method for
   that reason; it relies on both hooks running in one asynchronous flow (Q55).
3. The decision hook answering `Reissue` as a label for the two refusals of 6.7, which `ReissueAsync` then returns
   (Q56); every fault in the decision reported as `step=resolve-kind`.
4. `[EnumeratorCancellation]` left off the synchronization hook, which yields from a local function, so that the
   list request gets the Gateway's own token (Q46).
5. `RefuseARequestWithoutProductInformation`: the hook is not told that `productInfo` was null and tests for a
   null product id with no parameters (Q51).
6. The explicit `Renew` and `Reissue` told apart from a decided one by `EnrollContext.RequestedKind` and answered
   FAILED `Unhandled enrollment type …` (Q52, Q57).
7. A failure is thrown where the plugin returned FAILED from a revocation, because the hook returns nothing (Q39);
   a 404 on a record read is thrown, not answered with null (Q37).
8. The switches that keep old behaviour: `LenientSettings` and `CaseSensitiveSettings` true, `AppendEnrollSummary`
   false, `GuardRevocations` false, `KeyPolicy` without a rule, `RevocationReasons` and `ConstraintsFor` not set,
   `SyncContext.Since`, `PageSize`, `IsUnchangedAsync` and `EnrollContext.ProductSettings` not used; in
   `CscGlobalConfig` eight shared settings removed and the overrides of `Enabled` and `SyncFilterDays`; in
   `CscGlobalProductConfig` every parameter as optional text and `Term` shown as a number by an override.
9. The adapters between the hooks and `RequestManager`, which still works with the Gateway's types
   (`ProductInfoFrom`, `SanFrom`, `OutcomeFrom`, `AttachFlowSummary`), and `EnrollContext.CsrText` in place of the
   parsed CSR (D25).
10. `CscGlobalConfig.Bind` and `BoundConnection` are no longer called by the plugin since this run; only the M2
    tests in `CscGlobalConfigTests` use them. They stay because removing them would remove those tests.

---

## 7. Status words

One mapping, `RequestManager.MapReturnStatus` (RM:489-514), an exact, **case-sensitive** `switch`. It is used for get
single record (P:139) and synchronize (P:226).

| CA `status` | Gateway status | Number |
|---|---|---|
| `ACTIVE` | GENERATED | 40 |
| `Initial` | INITIALIZED | 20 |
| `Pending` | INPROCESS | 30 |
| `REVOKED` | REVOKED | 50 |
| anything else, including null, `""`, `active`, `PENDING` | FAILED, with a Warning `Unrecognized CSC Global status '{word}'; mapping to FAILED` | 11 |

Tests: TRM:348-363 (the four words, `SOMETHING_ELSE`, null). Case variants are not tested.

**Since stage M4.** The switch statement is a toolkit `StatusMap` (`RequestManager.Statuses`,
Keyfactor.CAPlugin.Toolkit.Abstractions 0.1.0-preview.10): `ACTIVE` is `CertStatus.Issued`, `Initial` and `Pending` are
`CertStatus.Pending`, `REVOKED` is `CertStatus.Revoked`, and the default is `CertStatus.Failed`. **Every result in the
table above is unchanged**, including the Warning for an unknown word. Two things are done by the plugin around the map:

- `StatusMap` finds a word whatever its case and with blanks around it (`active`, `PENDING`, ` ACTIVE`). The plugin
  accepts the map's answer only when the word is spelled exactly as in the table; otherwise the word counts as unknown
  and the result is FAILED (11), as before (D29). The difference is Proposed in section 14.
- `CertStatus` has one state for an order that is not issued yet, and the Gateway has always been given two. For
  `CertStatus.Pending` the plugin reports INITIALIZED (20) when the word is `Initial` and INPROCESS (30) otherwise. The
  plugin converts `CertStatus` to the Gateway's number itself; the toolkit does that in its Gateway package, which is
  not referenced before stage M5.

Tests: `cscglobal-caplugin.Tests/StatusMapTests.cs` (every word of the table, other cases, blanks, each word through get
single record and synchronize).

Statuses not taken from a CA word:

| Situation | Gateway status | Where |
|---|---|---|
| Enrollment, renewal or reissue accepted | EXTERNALVALIDATION (90) | RM:181, 112, 243 |
| Any enrollment failure | FAILED (11) | RM and P, section 6 |
| Revoke accepted | REVOKED (50) | RM:203 |
| Revoke refused without a description | FAILED (11), returned | RM:194, 200 |

The CA's own `result.status.code` and `result.status.message` (M/Status:15-16) and the revoke response's `status`
(M/RevokeSuccessResponse:16) are deserialized and never read. Synchronize asks the CA only for `ACTIVE` and `REVOKED`
(C:261), so `Initial` and `Pending` reach the mapping only through get single record.

---

## 8. Revocation reasons

None is sent. `Revoke` receives `revocationReason` (P:279), logs it (P:292) and calls
`SubmitRevokeCertificateAsync(uuid)` only (P:298-299); the request is a `PUT` with an empty body (C:226). Every Gateway
reason, including values the Gateway would consider invalid, produces the same request. Nothing is refused on the
ground of the reason. The reason is not kept anywhere.

---

## 9. HTTP

| Topic | Today | Where |
|---|---|---|
| Construction | `new HttpClient(handler ?? new HttpClientHandler(), true)` with `BaseAddress` = `CscGlobalUrl`; one per client object, and one client object per read of the plugin's `CscGlobalClient` property. Never disposed | C:286-298, P:41 |
| Test seam | Internal constructor taking an `HttpMessageHandler` | C:28 |
| Authentication | Two default headers on every request: `Authorization: Bearer {BearerToken}` and `apikey: {ApiKey}`. Static; no refresh, no reaction to 401 | C:295-296 |
| Accept | `application/json` | C:292-294 |
| Request body | `JsonConvert.SerializeObject` (default settings), sent as `StringContent` with **`Encoding.ASCII`** and `application/json` | C:61-62, 99-100, 142-143 |
| Response body | Newtonsoft; error bodies with `NullValueHandling.Ignore` | C:65, 104, 147, 228 |
| Retries | None. `Exceptions/RetryCountExceededException.cs` exists and is unused | — |
| Timeout | Not set; the `HttpClient` default applies. No `CancellationToken` is passed to any call, including synchronize | C:61, 99, 142, 180, 202, 226, 267 |
| Paging | None. `DefaultPageSize` is not read | section 2, 6.12 |
| Proxy, TLS | Defaults of `HttpClientHandler`. No https requirement | C:288 |
| 400 handling | Registration, renewal, reissue and revoke treat 400 as a business answer and parse the body as `{ code, description, value }` | C:66-76, 105-118, 148-158, 229-239 |
| Other non-2xx | Registration, renewal, reissue, revoke, list: `HttpRequestException` whose message **contains the response body**. Get certificate, custom fields: body logged, then `EnsureSuccessStatusCode()` | C:78-83, 120-125, 160-165, 241-246, 269-274, 182-188, 204-210 |
| Body `null` on 2xx | `InvalidOperationException` | C:88, 132, 169, 191, 213, 250, 278 |
| Response disposal | `using` everywhere except the list call | C:267 |

Endpoints:

| Method | Path | Used by |
|---|---|---|
| POST | `/dbs/api/v2/tls/registration` | Enroll new (C:61) |
| POST | `/dbs/api/v2/tls/renewal` | Renew (C:99) |
| POST | `/dbs/api/v2/tls/reissue` | Reissue (C:142) |
| GET | `/dbs/api/v2/tls/certificate/{uuid}` | Get single record, the renew-or-reissue decision (C:180) |
| GET | `/dbs/api/v2/admin/customfields` | Every enrollment (C:202) |
| PUT | `/dbs/api/v2/tls/revoke/{uuid}` | Revoke (C:226) |
| GET | `/dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)[;effectiveDate=ge=yyyy/MM/dd]` | Synchronize (C:261-267) |

What the client logs:

| Level | Content | Where |
|---|---|---|
| Error | Missing connection data or `ApiKey` key; non-2xx status **with the full response body** | C:34, 48, 81, 123, 163, 185, 207, 244, 272 |
| Warning | 400 rejections with the CA's `description`, or the raw body when there is none | C:71, 113, 153, 234 |
| Information | Number of list results | C:281 |
| Debug | Method entry and exit; `CscGlobalClient configured for base URL {url}` | C:44, 60, 91, … |
| Trace | **Full request JSON** for registration, renewal, reissue; **raw response body** for renewal (error and success); certificate id; revoke UUID; list filter; custom field count | C:64, 102, 145, 109, 129, 179, 225, 266, 216 |

### 9.1 Since stage M3

The tables above describe the client before stage M3. It is now built on the toolkit's `HttpClientBuilder` and
`JsonApiClient` (Keyfactor.CAPlugin.Toolkit.Http 0.1.0-preview.10). The endpoints, paths and query strings are unchanged.
This section was corrected at the start of stage M4 from `cscglobal-caplugin/Client/CscGlobalClient.cs` as committed in
`eee902f`: it had described the client of stage M3 on preview.5, which held two `HttpClient`s and a handler that
restored four things. `C:n` in this section is a line of that file as it is now.

| Topic | Now |
|---|---|
| Construction | One `CscGlobalClient` per configuration, kept by the plugin and reused. `Initialize` keeps it when `CscGlobalUrl`, `ApiKey` and `BearerToken` are unchanged and otherwise disposes it and makes a new one at the next use. Inside it is **one** `HttpClient` from `HttpClientBuilder.Build` and one `JsonApiClient` over it, used for every call (C:97-100); disposing the client disposes the `HttpClient` (C:104-107) |
| Settings | `CscGlobalConfig.CscGlobalUrl`, `ApiKey`, `BearerToken`. Only the scheme and host of the URL are used: a path in it was never sent (`HttpClient` dropped it for a path starting with `/`), and `JsonApiClient` would have appended to it |
| Address | `HttpClientBuilder` refuses plain http. `AllowInsecureHttp` is set, which lets it through for `localhost` and loopback addresses only, with a Warning; **there is no switch for another host** (section 14, Q19) |
| Authentication | Two `HeaderAuthenticator`s in one `CompositeAuthenticator(bearer, apiKey)`, set as `JsonApiClient.Authenticator` (C:80-82, C:100): `Authorization: Bearer {token}` (built by `HeaderAuthenticator.Bearer` since 2026-12-03: blanks and line endings around the token are dropped, an empty token is the bare `Authorization: Bearer` of D8, see section 14) and `apikey: {key}`. A control character other than a tab inside either value is refused when the client is built, with a `CaPluginException` that names the header and not the value. The credentials are fixed: a 401 is an error, as before. Both values are also registered with the toolkit's `Redactor` (C:75-76); the client keeps its own registration because the tests, and any caller, can build it from a configuration object the binder never saw |
| How a call is sent | Every call is one `ApiRequest(method, path, operation)` given to `JsonApiClient.SendAsync` (C:311-320), with `Retry`, `Tolerate`, `RawBody` and `RawContentType` set per call |
| Request body | The plugin serializes the model itself with `JsonConvert.SerializeObject` (default settings), as before, so null properties are sent, and hands the text to the toolkit as `ApiRequest.RawBody` with `RawContentType = "application/json"` (C:315-316); it no longer goes through a `JsonNode`. A GET has no body (`RawBody` null). The revoke PUT has `RawBody = ""` with `RawContentType = "text/plain"`: the empty text body it has always carried (C:247, C:315-316) |
| User-Agent | None: `HttpOptions.UserAgent = null` (C:89) |
| Kept by a handler | Nothing. The handler that restored the old header order is removed (Decided 2026-12-03): the headers and their values are the same, and they now go out as `Authorization`, `apikey`, `Accept` where the old client sent `Accept`, `Authorization`, `apikey`. HTTP gives no meaning to the order of headers with different names |
| Response body | `ApiJson.Deserialize<T>`. An empty body or the literal `null` gives null and so `InvalidOperationException`, as before; a body that is not the expected JSON throws Newtonsoft's exception, as before (the toolkit's `CaApiException` is unwrapped) |
| Timeout | `HttpOptions.Timeout` = 100 seconds (`CallTimeout`, C:46, C:87): the value `HttpClient` applied before by default. It covers one call **including** its retries and the waits between them. The toolkit's own default is 60 seconds |
| Retries, GET (get certificate, custom fields, list) | `ApiRequest.Retry = true` (C:207, 225, 282), which leaves the toolkit's defaults: up to 4 attempts in all, after 408, 429, 502, 503, 504, or when the CA cannot be reached. Not after 500, 501 or any other status. Waits of about 0.5, 1 and 2 seconds; a `Retry-After` header is followed up to 30 seconds. Nothing is logged when a request is repeated. The client sets none of these numbers; they are as recorded in stage M3. Tests replace the wait through `HttpOptions.Retry.Delay` (C:94) |
| Retries, POST and PUT (registration, renewal, reissue, revoke) | **None**: `ApiRequest.Retry = false` on each of the four (C:115, 145, 178, 247), on the same `HttpClient` as the GET calls. The toolkit would repeat any of them after a 429, and the PUT also after 408, 502, 503, 504 and a connection failure, and none of those proves the CA did not act on the request (C:28-31) |
| Redirects | Not followed: a 3xx answer is an error. Before, `HttpClientHandler` followed it |
| Cancellation | Every call takes a `CancellationToken`; a cancelled token throws `OperationCanceledException` |
| 400 handling | Unchanged: registration, renewal, reissue and revoke get the 400 back (`ApiRequest.Tolerate`) and parse `{ code, description, value }` |
| Other non-2xx | The same exception type and wording as before (`HttpRequestException`; for get certificate and custom fields the text of `EnsureSuccessStatusCode` with the standard reason phrase), with the toolkit's `CaApiException` as inner exception. The response body in the message is the toolkit's excerpt: at most 512 characters, redacted |
| CA not reached, or no answer in time | `HttpRequestException` with the toolkit's text (`{operation} could not reach the CA: {reason}`, `{operation} timed out.`) and the `CaApiException` inside |

Bytes on the wire, measured in stage M3 for the client of that stage (two `HttpClient`s, on preview.5), compared between
the client at `dd5696f` and the new one against a raw TCP listener on loopback (a scratch program, not in the
repository): the three GET requests and the revoke PUT are **identical byte for byte**; the three POST requests differ
only in `charset=us-ascii` becoming `charset=utf-8` and, where a value has a character outside ASCII, in that character
arriving as UTF-8 where it arrived as `?`. Field order and null fields are identical. **The M8 review measured it again** for the client as it is now (one
`HttpClient`, `RawBody`), against the client at `dd5696f`: the only differences on the wire are `charset=utf-8` in
place of `charset=us-ascii` on the POST requests and the order of the headers (Decided, section 14); bytes, paths,
bodies and the values of the headers are otherwise the same. That measurement was made by the reviewer, not repeated in
this pass; section 11 says what the client tests assert about each request.


What the client logs now:

| Level | Content |
|---|---|
| Error | Non-2xx status with the toolkit's excerpt of the response body, the CSR that was sent replaced by `Redactor.Csr` if the CA quotes it back |
| Warning | 400 rejections with the CA's `description`, or the body when there is none, through the same excerpt. From the toolkit, for a loopback http address: `INSECURE: talking to localhost over plain http. For local development only.` |
| Information | Number of list results |
| Debug | Method entry and exit; `CscGlobalClient configured for base URL {url}`, where the address is passed through the redactor first, so a password in it (`https://user:password@host/`) is shown as masked (2026-12-03; before, the raw configured address was printed) |
| Trace | `Registration request: certificateType=…, term=…, csr(sha256=…, n chars)` and the same for renewal and reissue with `uuid`; excerpt of the renewal response; certificate id; revoke UUID; list filter; custom field count |

---

## 10. Logging that could contain a secret, a CSR or a request body

The API key and bearer token are never written to a logger directly. The following can carry sensitive content:

| What | Level | Where |
|---|---|---|
| Full registration request JSON: base64 CSR, applicant name, email and phone, notification emails, custom field values | Trace | P:378 and again C:64 |
| Full renewal request JSON (same content plus `uuid`) | Trace | P:480 and C:102 |
| Full reissue request JSON | Trace | P:523 and C:145 |
| Full enrollment, renewal, reissue response JSON (DCV emails, CNAME tokens, price) | Trace | P:381, 483, 526; raw body C:109, C:129 |
| Revoke response JSON | Trace | P:301 |
| Single certificate response JSON including the certificate, the decoded PEM and the extracted leaf | Trace | P:120, 126, 131 |
| Decoded PEM of every synchronized certificate | Trace | P:240 |
| Subject and issuer of each parsed certificate | Trace | P:947 |
| Prior certificate serial number | Debug, Warning | P:363, 418 |
| Raw CA error bodies (content not controlled by the plugin) | Error, Warning | C:71, 81, 113, 123, 153, 163, 185, 207, 234, 244, 272 |
| The same error bodies inside exception messages, logged again and **returned to the requester in `StatusMessage`** | Error / result | P:555-562, P:144-145, P:326-327, P:195 |
| Malformed DCV email address | Warning | RM:270 |
| Malformed values of `Enabled`, `SyncFilterDays`, `RenewalWindowDays` (not secrets) | Warning | P:73, 87, 97 |
| Base URL | Debug | C:44 |
| Flow step details and failure reasons, logged at Trace and copied into `StatusMessage` / `EnrollmentContext` | Trace / result | F:36-178, P:583-596 |

Nothing is redacted anywhere. A bearer token or key could reach a log only if the CA echoed it in an error body.

Since stage M4 the subject and issuer of each parsed certificate are no longer logged (the row for P:947): that line
was written by the plugin's own parser, which is gone.

---

## 11. Tests

One test project, `cscglobal-caplugin.Tests` (xunit, Moq, net8.0). `dotnet test` at stage M0 on 2026-12-03: **206 passed,
0 failed, 0 skipped**; the table below is that state. **Today (2026-12-03, after the M8 review fixes): 784 cases, 784
passed, 0 failed, 0 skipped**, in these classes (cases as `dotnet test` counts them, theory rows included):

| Class | Cases now | At M0 |
|---|---|---|
| `CscGlobalClientTests` | 128 | 31 |
| `GatewayInterfaceTests` | 99 | 0 (new) |
| `CSCGlobalCAPluginTests` | 83 | 76 |
| `CredentialHandlingTests` (new in the M8 fixes) | 81 | 0 |
| `RequestManagerTests` | 77 | 77 |
| `CscGlobalConfigTests` | 66 (56 before the M8 fixes) | 0 (new in M2) |
| `RequestIdTests` | 50 | 0 (new) |
| `PemifyTests` | 50 | 0 (new) |
| `CertificateChainTests` | 49 | 0 (new) |
| `StatusMapTests` | 42 | 0 (new) |
| `Conformance.CscGlobalConformanceTests` (the toolkit's suite) | 27 | 0 (new in M6) |
| `Conformance.FakeCscGlobalCaTests` | 19 | 0 (new in M6) |
| `FlowLoggerTests` | 8 | 22 |
| `ReconfigureWhileRunningTests` (new in the M8 fixes) | 5 | 0 |

| Class | Tests | Covers | How the CA is faked |
|---|---|---|---|
| `CSCGlobalCAPluginTests` (TP) | 76 | Initialize parsing; get single record; synchronize (full, incremental, null results, bad certificates, cancel, failure, disabled); revoke; every enroll branch including the order-window decision and flow text; ping; both validate methods; annotations and product ids; end-entity extraction | `Mock<ICscGlobalClient>` put in through `ClientFactory` (TP:32-41); `Mock<ICertificateDataReader>`; self-signed certificates made in the test (TP:50-61) |
| `RequestManagerTests` (TRM) | 77 | Result mapping for enroll, renew, reissue, revoke; DCV matching; status mapping; request building for every product id and older name; custom fields; SAN and EV routing; notifications | No CA; plain objects |
| `CscGlobalClientTests` (TC) | 31 | Constructor edge cases; for each of the seven calls: success parse, 400, other error, body `null`; the path of each request; the date filter | `FakeHttpMessageHandler` returning a canned response (TC:22-40), through the internal constructor |
| `FlowLoggerTests` (TF) | 22 | The plugin's own `FlowLogger` | `Mock<ILogger>` |

(Some of the "Not covered" items below were covered by later stages; the paragraphs "Since ..." at the end of this
section say which. The last of them, "Since the M8 review fixes", gives the state today.)

Not covered (at M0):

- Any call to the real CA or a sandbox. No recorded real responses, apart from one shape noted as seen in production (TC:200-213).
- The HTTP method, headers (`apikey`, `Authorization`) and the **body** of any request as sent on the wire; client
  tests assert only that the URL contains the path. The ASCII encoding and the null-valued JSON fields are not asserted.
- The `status=in=(ACTIVE,REVOKED)` filter text; paging; timeouts; cancellation inside a call.
- `CscGlobalUrl` or `BearerToken` missing while `ApiKey` is present; a malformed URL.
- Status words in another case; `Initial` and `Pending` through get single record.
- A request id longer than 36 characters on any path.
- Revoke with a 400 that has an empty body; that the reason is ignored (tests always pass 0).
- The fallback path when the Gateway has no expiry **and** the CA lookup fails.
- Duplicate CNAME names in DCV details; `ProductParameters` null with custom fields present.
- What `certificateType` the CA returns in a listing (tests use product names, TP:232-234; the revoke test uses `"4"`, TC:323).
- A CSR that arrives with PEM headers or line breaks (tests use `"csr"` and `"sample-csr-body"`).
- A culture in which `/` is not the date separator.
- The explicit `Renew` and `Reissue` enrollment types beyond "returns null".
- Target frameworks net6.0 and net10.0 (tests run on net8.0 only).

Since stage M3 (`dotnet test` on 2026-12-03: **349 passed**, from 246 before the stage): `CscGlobalClientTests` has 128
cases and now asserts, for each of the seven calls, the method, the whole URL, the headers and their order, and the body
as sent (field order, null fields, UTF-8); which calls are repeated and how often; cancellation; the wording of failures;
and how revoke reads a 400 (D1, D2). Still not covered: the real CA; the 100-second timeout; the waits between retries
and `Retry-After`; what any log line contains (the logger is the static `LogHandler`); proxy and TLS behaviour; a
redirect; `net10.0`.

Since stage M4 (`dotnet test` on 2026-12-03: **490 passed**, from 349 before the stage): no test was removed or changed.
141 cases were added in three new classes: `StatusMapTests` (42), `RequestIdTests` (50) and `CertificateChainTests`
(49).
 Now covered, from the list above: status words in another case; `Initial` and `Pending` through get single record;
a request id longer than 36 characters on every path. Still not covered: the real CA; whether the CA ever sends a
certificate in a form other than PEM text; a status word the CA sends that the tests do not name.

Since toolkit 0.1.0-preview.8 (`dotnet test` on 2026-12-03: **490 passed**, the same count): no test was added or
removed. In `CertificateChainTests` the assertions about which exception the **toolkit** throws were changed to
`CaPluginException` for a block that is not base64, a block that is not a certificate, a certificate beside a block
that is not a certificate, and line breaks written as backslash n; the two for a block with nothing in it still say
`CryptographicException`, because that is what preview.8 throws (section 6.13). One assertion about the **plugin**
changed: for a certificate beside a block of bad base64 it expects the certificate, the old parser's answer, where
stage M4 had it expect `""`; the test is renamed
`BadBase64BesideACertificate_ToolkitThrowsUnlessToldToSkip_PluginAnswersTheCertificateAsTheOldParserDid`.

Since stage M5, run 1 (`dotnet test` on 2026-12-03: **506 passed**, from 490 before the run): no test was removed or
changed, and none needed its setup adapted. 16 cases were added in `GatewayInterfaceTests`, which calls the plugin
through `IAnyCAPlugin` as the Gateway does: `Initialize` still refuses null arguments and stores what the operations
not yet moved read; ping and connection validation return without a call to the CA, enabled or disabled; and every
operation not yet moved still reaches the plugin's own method. Still not covered: any log line, the real Gateway.

Since stage M5, run 3 (`dotnet test` on 2026-12-03: **513 passed, 3 failed**, 516 cases, from 507 passing before the
run): no test was removed. Nine cases were added: `GatewayInterfaceTests.Revoke_AnyReason_SendsTheOneRevokeCallAndReturnsRevoked`
(eight reasons through `IAnyCAPlugin`: one PUT, no other call, 50) and
`CSCGlobalCAPluginTests.Revoke_ClientThrows_ThrowsTheClientsExceptionWithItsCause`. Five cases were changed under the
decision of Q34 and renamed: `Revoke_ShortCaRequestId_ThrowsWrappedException` is now
`Revoke_ShortCaRequestId_ThrowsArgumentException`; `Revoke_ErrorWithDescription_ThrowsWrappedException` is now
`Revoke_ErrorWithDescription_ThrowsTheRefusalUnwrapped` and also asserts the text; the three cases of
`RequestIdTests.Revoke_ShortId_FailsWithTheSameTextAndNoCallToTheCa` are now
`Revoke_ShortId_FailsWithTheArgumentExceptionAndNoCallToTheCa` and expect the text without its prefix. Three cases
failed at the end of the run and were changed on 2026-12-03, once Q39 and Q40 were answered, to expect the thrown
refusal and the base class's disabled refusal (the first is now `Revoke_FailedWithNoErrorDescription_ThrowsTheRefusal`,
the other two `Revoke_Disabled_IsRefusedWithoutCallingTheCa` and `Revoke_Disabled_IsRefusedByTheBaseClass`):
`CSCGlobalCAPluginTests.Revoke_FailedWithNoErrorDescription_ReturnsFailedStatus` and
`Revoke_Disabled_ThrowsInvalidOperationException` in `CSCGlobalCAPluginTests` and `GatewayInterfaceTests`. Still not
covered: any log line, the audit lines, the real Gateway.

Since stage M5, run 4 (`dotnet test` on 2026-12-03: **521 passed**, from 516 before the run): no test was removed and
no expectation was changed; the synchronize cases in `CSCGlobalCAPluginTests`, `CertificateChainTests`,
`RequestIdTests`, `StatusMapTests` and `GatewayInterfaceTests` now run through the base class and pass
as written. Five cases were added in `GatewayInterfaceTests`, through `IAnyCAPlugin`:
`Synchronize_Full_QueuesTheSameRecordsInTheCasOrder_WithOneUnfilteredListCall` (ids, order, 40 and 50, the leaf
certificates character for character, product ids including null, no revocation fields, an id listed twice queued
twice, one list call and no other); `Synchronize_Incremental_FiltersBySyncFilterDaysAndNotByTheLastRun` (three cases:
unset, 0, 10); and `Synchronize_ClientThrows_ThrowsTheClientsExceptionWithItsCause_AndCompletesTheBuffer`. Still not
covered by a test that stays: cancellation between records and with a full buffer, a buffer that refuses a record,
any log line, the real Gateway (section 6.17 gives what a temporary probe showed).

Since stage M5, run 5 (`dotnet test` on 2026-12-03: **532 cases, 496 passed, 36 failed**; 521 passed before the
run): no test was removed. Two expectations were changed under Q40, both for the text of the disabled refusal:
`CSCGlobalCAPluginTests.Enroll_Disabled_ReturnsFailedWithoutCallingClient` (contains `Disabled` → contains
`The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.`) and
`GatewayInterfaceTests.Enroll_Disabled_ReturnsThePluginsFailedResult`, renamed
`Enroll_Disabled_ReturnsTheBaseClassFailedResult` (ends with the plugin's sentence → starts with the base class's).
Eleven cases were added in `GatewayInterfaceTests`, through `IAnyCAPlugin` with a real CSR, and pass:
`EnrollNew_OrderAccepted_SameTwoCallsSameRequestAndSameResult`,
`EnrollNew_OrderNotAccepted_ReturnsFailedWithTheStepSummaryAndTheSameText` (three cases),
`EnrollNew_WithPriorCertSn_IsRefusedAfterTheCustomFieldsCall_WithTheSameText`,
`EnrollNew_RegistrationFails_ReturnsFailedWithTheReason_AfterTheSameTwoCalls`,
`RenewOrReissue_StillDecidesAndOrdersInThePluginsOwnCode` (two), `RenewOrReissue_ClientThrows_StillReturnsThePluginsOwnFailedText`
and `ExplicitRenewOrReissue_StillOrdersNothing_AlsoRightAfterARenewOrReissue` (two). They compare the message up to
the appended summary.

The 36 failing cases were left as written by the run, because none failed for a decided reason alone (Q48 to Q52):

- 32 cases fail only because they pass the text `"csr"` as the CSR, which the base class refuses before any CA call
  (11, `The certificate request is not readable: …`). In `RequestIdTests`: `Renewal_LooksUpTheUuid_ButSendsTheStoredIdAsItIs`
  (3), `Reissue_LooksUpAndSendsTheUuid_AndReportsTheIdTheCaReturns` (3),
  `RenewOrReissue_WhenTheCaLookupFails_AsksTheGatewayWithTheStoredIdAsItIs` (3),
  `EnrollNew_ReportsTheUuidTheCaReturns_Unchanged` (5), `Renewal_ShortId_IsStillSentAsItIs`. In
  `CSCGlobalCAPluginTests`: `Enroll_New_Success_ReturnsExternalValidation`, `Enroll_New_CscReturnsError_ReturnsFailedStatus`,
  `Enroll_New_Success_AttachesFlowSummaryAlongsideDcvContext`, `Enroll_RenewOrReissue_MissingPriorCertSn_ReturnsFailure`,
  `Enroll_RenewOrReissue_NoRequestIdFoundForSerial_ReturnsFailure`,
  `Enroll_RenewOrReissue_NullExpirationDate_FallsBackToGetSingleRecordThenReissues`,
  `Enroll_Renewal_ExpiredCertWithApplicantLastName_Succeeds`, `Enroll_Renewal_ExpiredCertMissingApplicantLastName_ReturnsFailure`,
  `Enroll_Reissue_ValidCertWithApplicantLastName_Succeeds`,
  `Enroll_RenewOrReissue_OrderNearExpiryWithinWindow_TriggersRenewalEvenThoughCertNotExpired`,
  `Enroll_RenewOrReissue_OrderFarFromExpiry_TriggersReissueEvenThoughCertExpirationLooksExpired`,
  `Enroll_RenewOrReissue_LiveCertFetchThrows_FallsBackToCertExpiryCheck`,
  `Enroll_RenewOrReissue_LiveCertOrderDateUnparsable_FallsBackToCertExpiryCheck`,
  `Enroll_RenewOrReissue_FlowSummaryIncludesRenewalAnalysisDetail`, `Enroll_Reissue_LegacyProductName_SendsResolvedCertificateType`,
  `Enroll_Reissue_MissingApplicantLastName_ReturnsFailure`, `Enroll_Reissue_RequestIdTooShort_ReturnsFailure`.
  With `"csr"` replaced by a real CSR in a temporary copy (restored afterwards), all 32 passed as written.
- 4 cases use `"csr"` too and would still fail with a real CSR:
  `CSCGlobalCAPluginTests.Enroll_NullProductInfo_ThrowsArgumentNullException` (no exception now),
  `Enroll_UnhandledEnrollmentType_ReturnsNull` (a FAILED result, not null),
  `Enroll_ClientThrows_ReturnsFailureWithFlowSummaryAndErrorDetail` (the base class's failure text has no
  `Flow: Enroll`), and `RequestIdTests.Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid` (asserts how
  the message ends, and the base class appends its summary).

`CSCGlobalCAPluginTests.Enroll_NewWithPriorCertSn_ReturnsFailureWithoutCallingClient` still passed, but because
`"csr"` was refused first; the refusal itself is covered by the added case.

After the decisions of 2026-12-03 (`dotnet test` on 2026-12-03: **540 cases, 539 passed, 1 failed**): no test was
removed.

- Setup only, no assertion changed: the 32 cases above, the three cases below and
  `Enroll_NewWithPriorCertSn_ReturnsFailureWithoutCallingClient` (which now reaches the refusal it is named for)
  send a real CSR in place of `"csr"`. It comes from one helper, `TestCsr` (`cscglobal-caplugin.Tests/TestCsr.cs`):
  an RSA-2048 PKCS#10 request for `CN=new.example.com, O=Example`, made once per run with a key that exists only
  in memory, as one line of base64. `GatewayInterfaceTests` uses the same helper in place of its own. None of the
  32 compares the CSR text sent to the CA; their subject, `CN=test`, was already a distinguished name. All 32 pass.
- Three expectations were changed, each under a decision:
  `Enroll_ClientThrows_ReturnsFailureWithFlowSummaryAndErrorDetail`, renamed
  `Enroll_ClientThrows_ReturnsFailureNamingTheStepAndErrorDetail` (Q49): contains `Flow: Enroll` → the message is
  `operation=enroll; step=SubmitGetCustomFields; code=InvalidOperationException; detail=boom`; FAILED, and that it
  contains `SubmitGetCustomFields` and `boom`, are kept; no registration call is now asserted too.
  `Enroll_UnhandledEnrollmentType_ReturnsNull`, renamed `Enroll_UnhandledEnrollmentType_ReturnsFailedAndOrdersNothing`
  (Q52): null → FAILED, no request id, contains `Unhandled enrollment type Renew for product CSC TrustedSecure OV`,
  one custom fields call and no other.
  `Enroll_NullProductInfo_ThrowsArgumentNullException`, renamed `Enroll_NullProductInfo_IsRefusedWithoutCallingTheCa`
  (Q51): `ArgumentNullException` → FAILED, no request id, contains `no product information`, and no call to the CA
  (a strict mock). Its subject, `subject`, became `CN=test`: the base class refuses a subject that is not a
  distinguished name before the hook runs.
- Eight cases were added in `GatewayInterfaceTests` for the accepted checks of the base class (Q50), each FAILED
  with no request id, the start of the base class's text, and no call to the CA (a strict mock):
  `Enroll_UnreadableCsr_IsRefusedWithoutCallingTheCa` (two: `New`, `RenewOrReissue`),
  `Enroll_CsrWithABrokenSignature_IsRefusedWithoutCallingTheCa`,
  `Enroll_UnknownProductId_IsRefusedWithoutCallingTheCa` (two) and
  `Enroll_SubjectThatIsNotADistinguishedName_IsRefusedWithoutCallingTheCa` (three).
- One case still fails and is left as written: `RequestIdTests.Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid`.
  It asserts how the message ends, and the base class's appended summary, which is not accepted, comes after that
  text (Q48). With the summary cut off, every assertion in it holds (seen in a temporary copy, removed afterwards).
  It passes again when the toolkit's switch (0.1.0-preview.9) is in use.

Since toolkit 0.1.0-preview.9 (`dotnet test -c Release` on 2026-12-03: **548 cases, 548 passed**; with the packages
moved and the plugin not yet changed, 540 cases, 537 passed and 3 failed): no test was removed.

- `RequestIdTests.Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid` passes as written, since the
  plugin switches the appended summary off (`AppendEnrollSummary`).
- Two expectations about what the **toolkit** throws for an empty `CERTIFICATE` block were changed, because
  preview.9 throws the documented exception; what the plugin answers is asserted as before:
  `CertificateChainTests.OldInput_EmptyBlock_ToolkitThrowsAnExceptionItDoesNotDocument_PluginStillAnswersEmpty`,
  renamed `OldInput_EmptyBlock_ToolkitThrows_PluginStillAnswersEmpty` (`CryptographicException` →
  `CaPluginException`), and the case "a leaf, then an empty block" of
  `ToolkitThrows_PluginStillAnswersAsTheOldParserDid` (`throws CryptographicException` → `throws CaPluginException`).
- One helper in `GatewayInterfaceTests` was changed under the decision that the old `StatusMessage` is kept exactly
  (section 14): `AssertMessage`, written in run 5 to compare the message "up to the appended summary", required
  the base class's summary to be there and compared the plugin's text in front of it. It now requires the whole
  message to start and end with the same expected texts and to hold no `[operation=enroll`. The expected texts are
  unchanged. Eight cases use it: `EnrollNew_OrderAccepted_SameTwoCallsSameRequestAndSameResult`,
  `EnrollNew_OrderNotAccepted_ReturnsFailedWithTheStepSummaryAndTheSameText` (three),
  `EnrollNew_WithPriorCertSn_IsRefusedAfterTheCustomFieldsCall_WithTheSameText`,
  `RenewOrReissue_StillDecidesAndOrdersInThePluginsOwnCode` (two) and
  `RenewOrReissue_ClientThrows_StillReturnsThePluginsOwnFailedText`.
- No other enrollment expectation needed a change: `Enroll_NullProductInfo_IsRefusedWithoutCallingTheCa` asserts
  the sentence, not the text in brackets, and the cases for the base class's refusals assert how the message starts.
- Eight cases were added in `GatewayInterfaceTests`:
  `EnabledFalseUnderANameInAnotherCase_IsIgnoredByEveryOperation` (two: `enabled`, `ENABLED`; ping, connection
  validation, get single record, revoke, synchronize and new enrollment all run, each CA call is made once);
  `Enroll_SendsTheCsrTextAsTheGatewayGaveIt_WrappedAsItAlwaysWas` (five forms of the CSR text; the `csr` field of
  a registration and of a reissue is what `Pemify` and base64 give for that text); and
  `EnrollNew_AKeyTheToolkitWouldRefuse_IsStillSentToTheCa` (RSA-1024).

Still not covered by a test that stays: null parameters, a null `ProductID` without parameters, `AlternateSSL` and
undefined enrollment types, an empty or null CSR, any log line, the real Gateway.

Since stage M5, run 6 (`dotnet test -c Release` on 2026-12-03: **561 cases, 561 passed**; 548 before the run; with
the hooks moved and no test touched, 548 cases, 547 passed and 1 failed): no test was removed and none is left
failing.

- One expectation was changed, under the decision of Q49 (the base class's FAILED text replaces the plugin's
  `… failed: {message}` text when a CA call throws during an enrollment of any kind):
  `GatewayInterfaceTests.RenewOrReissue_ClientThrows_StillReturnsThePluginsOwnFailedText`, renamed
  `RenewOrReissue_ClientThrows_ReturnsTheBaseClassFailedText`. The message started `Flow: Enroll  [FAILED]  Total: `,
  ended `\n\nEnrollment failed: boom` and contained `  [FAIL] SubmitGetCustomFields (` → the message is
  `operation=enroll; step=resolve-kind; code=InvalidOperationException; detail=boom`. FAILED and a null context are
  kept. The third of the old assertions went with the text it was about: the base class's text has no step summary,
  and names its own step, not the call (section 6.19, gap 3).
- One test was renamed with no assertion changed, because its name said the plugin's old code:
  `RenewOrReissue_StillDecidesAndOrdersInThePluginsOwnCode` is now `RenewOrReissue_DecidesAndOrdersAsItAlwaysDid`
  (two cases).
- Every other renewal, reissue and decision case passes as written, in `CSCGlobalCAPluginTests`, `RequestIdTests`
  and `GatewayInterfaceTests`, the cases that pin `Flow Step 01` to `Flow Step 04`, the `csr` field and "no call
  to the CA" for a request the base class refuses among them.
- 13 cases were added in `GatewayInterfaceTests`, through `IAnyCAPlugin`:
  `RenewOrReissue_MakesTheSameLookupsAndCallsInTheSameOrder` (three: an order date; no order date and no expiry;
  a failed lookup. The calls to the CA and to the Gateway's reader in one sequence, strict mocks);
  `RenewOrReissue_NothingToDecideBy_IsRefusedAfterTheCustomFieldsCall_WithTheSameText` (two: no serial number, no
  request id);
  `RenewOrReissue_TheOrderFails_ReturnsTheBaseClassFailedTextNamingTheCall` (two: renewal, reissue; Q49);
  `RenewOrReissue_TheSecondReadOfTheRecordFails_FailsTheRequestAndOrdersNothing` (Q49, Q34);
  `RenewOrReissue_WithAPriorSerial_IsDecidedBeforeTheBaseClassRefusesTheRequest_AndOrdersNothing` (three: CSR,
  product id, subject. It records a difference that is **not decided**, section 14: two reads at the CA before the
  refusal, and no order);
  `RenewOrReissue_Disabled_IsRefusedByTheBaseClassBeforeAnythingIsLookedUp` (Q40);
  `RenewOrReissue_TwoRequestsAtOnce_EachActsOnItsOwnDecision` (the first request held at its lookup while a second
  is decided and ordered: each gets its own kind, id and step summary).

Still not covered by a test that stays: a renewal or reissue with a mandatory custom field missing, a Gateway
lookup that throws, the explicit types beyond "one call, no order", any log line, the real Gateway.

Since stage M5, run 7 (`dotnet test -c Release --no-build` on 2026-12-03: **585 cases, 585 passed**; 561 before the
run): no test was removed. The run itself changed no expectation and left four cases failing (581 passed). The two
differences they showed were decided on 2026-12-03 (section 14; Q59 and Q60), and the four expectations were then
changed, each to the base class's `CaBusinessException` with a message that starts
`Unknown product 'Not A Real Product'. Available products: `; nothing else in them was changed.

| Test (name before, where renamed) | Expected before | Expects now |
|---|---|---|
| `CSCGlobalCAPluginTests.ValidateProductInfo_UnknownProduct_Throws` | `ArgumentException` for `Not A Real Product` | `CaBusinessException` `Unknown product 'Not A Real Product'. Available products: …` |
| `CSCGlobalCAPluginTests.ValidateProductInfo_NullConnectionInfo_UnknownProductIsStillRefused` (was `…_NullConnectionInfo_TreatsAsEnabled`) | `ArgumentException` for an unknown product with null connection information | The same `CaBusinessException`. The product is still validated; only the type and text differ. Renamed because the base class does not read the connection information at all |
| `GatewayInterfaceTests.ValidateProductInfo_UnknownProduct_ThrowsTheBaseClassesCaBusinessException` (was `…_ThrowsArgumentException`) | `ArgumentException` whose message starts `Cannot find Not A Real Product` | The same `CaBusinessException` |
| `CSCGlobalCAPluginTests.ValidateProductInfo_DisabledConnectionInfo_UnknownProductIsStillRefused` (was `…_DisabledConnector_SkipsValidationEvenForUnknownProduct`) | Returns: an unknown product is not validated when the connection information says `Enabled` = `false` | The same `CaBusinessException`: an unknown product is refused whatever the connection information says. That a product the plugin offers still validates with that connection information is covered by `GatewayInterfaceTests.ValidateProductInfo_OfferedProduct_Returns_AlsoInAnotherCase_WhateverTheConnectionInfo`, so no case was added |

- Every other existing case passes as written, the M2 annotation cases
  (`Annotations_AreTheSevenSettingsInTheirOldOrder_WithTheOldTypeDefaultAndHiddenFlag`,
  `Annotations_EverySettingHasADescription`) and `GetProductIds_ReturnsCanonicalAndLegacyNames`,
  `GetCAConnectorAnnotations_ContainsExpectedKeys`, `GetTemplateParameterAnnotations_ContainsExpectedKeys`,
  `ProductIdsAndAnnotations_AreThePluginsOwn` and the three `ValidateProductInfo` cases for an offered product
  among them.
- Comments only were changed in `GatewayInterfaceTests`: the class summary and three headings that said which
  operations were not yet moved. `Initialize_SetsWhatTheOperationsNotYetMovedRead` keeps its name, which is now
  out of date.
- 24 cases were added in `GatewayInterfaceTests`, through `IAnyCAPlugin`, each for something that did not change:
  `GetProductIds_AreTheTenCurrentNamesThenTheSevenOlderOnes_InTheirOrder`;
  `GetProductIds_AndBothAnnotations_AreAnsweredBeforeInitialize`;
  `TemplateParameterAnnotations_AreTheTwelveParametersInTheirOldOrder_WithTheOldCommentsTypeDefaultAndHiddenFlag`;
  `ConnectorAnnotations_ThroughTheGateway_StillShowAnEmptyDefaultForTheTwoSecrets`;
  `ValidateProductInfo_OfferedProduct_ReturnsWhateverTheParameters` (eight);
  `ValidateProductInfo_OfferedProduct_Returns_AlsoInAnotherCase_WhateverTheConnectionInfo` (four ids, each with
  five forms of the connection information, on an enabled, a disabled and an uninitialized plugin);
  `EnrollNew_IsNotRefusedForAParameter_AndSendsTheTermAsItWasEntered` (eight).

Still not covered by a test that stays: `A product id is required.` for an empty or missing product id, a null
`productInfo` in product validation, two parameter names that differ only in case, a parameter name in another case at enrollment, any log
line, the real Gateway.

Since stage M6 (`dotnet test -c Release --no-build` on 2026-12-03: **622 cases, 608 passed, 14 failed**; 585 before
the stage): no test was removed, no existing test was touched, and all 585 pass as written. 37 cases were added in
a new folder, `cscglobal-caplugin.Tests/Conformance/`:

- `CscGlobalConformanceTests`: the toolkit's conformance suite (27 cases, all the toolkit's own), run against the
  plugin with its real `CscGlobalClient` over a fake CA. **13 pass and 14 fail; the 14 are left failing.** Section
  16 gives each of them.
- `FakeCscGlobalCaTests`: 10 cases of the repository's own, through `IAnyCAPlugin` with the real client over the
  same fake CA, all passing: an order accepted, read, synchronized and revoked, with the seven calls in order;
  wrong credentials (two); that the log lines of the client and of `RequestManager` reach the logger a test gives
  the plugin, without the credentials; an order the CA has not issued yet; a record the CA does not have; a second
  revocation; renew-or-reissue decided and ordered (two); and D25 for a request supplied as PEM.

Now covered that was not: every request of the client answered by something that reads it (method, path, both
credentials, the JSON body, the `csr` field decoded and signed), and the certificate the plugin hands on parsed as
one the fake CA signed. Still not covered: the real CA (every answer of the fake CA that the code does not show is
made up, section 16), the real Gateway, and what section 16 lists as not exercised by the suite.

Since toolkit 0.1.0-preview.10 and stage M7 (`dotnet test -c Release --no-build` on 2026-12-03: **627 cases, 613
passed, 14 failed**; 622 before): no test was removed and no expectation was changed. No test of run 7 pinned the
reading of parameter names without regard to case (the run left it untested by the owner's answer to Q61), so
none had to be changed. Five cases were added to `GatewayInterfaceTests`, all passing:

- `EnrollNew_ParameterNamesInAnotherCase_AreIgnored_AsBeforeTheMigration`: `applicant first name`,
  `APPLICANT LAST NAME`, `term`, `priorcertsn` and the custom field label `cost center` are unknown names; the
  order is placed with those fields empty and no custom field.
- `RenewOrReissue_PriorSerialUnderANameInAnotherCase_IsNotRead_AsBeforeTheMigration`: refused for the missing
  serial number; the Gateway is not asked for a request id.
- `RenewOrReissue_ApplicantLastNameInAnotherCase_DoesNotOpenTheGate_AsBeforeTheMigration`.
- `EnrollNew_TwoParameterNamesThatDifferOnlyInCase_DoNotFailTheRequest_AndTheExactNameIsRead`.
- `ValidateProductInfo_TwoParameterNamesThatDifferOnlyInCase_Returns`.

Two comments were reworded (the class remarks of `GatewayInterfaceTests` and the comment in
`ConnectorAnnotations_ThroughTheGateway_StillShowAnEmptyDefaultForTheTwoSecrets`); no assertion in them changed.
The failing cases are 14 conformance cases, but not the 14 of stage M6: `The_integration_manifest_lists_exactly…`
passes since stage M7 and `Annotations_have_unique_names_descriptions_and_hidden_secrets` fails since
preview.10 (section 17.5).

Since toolkit 0.1.0-preview.11 (2026-12-03; **628 cases**, 627 before): no test was removed. One case was added,
`FakeCscGlobalCaTests.AnOrderLeftPending_IsReadWithItsCertificate_OnceTheFakeCaIsToldToIssueIt`, for the fake
CA's new `Issue`. No earlier case of the fake CA had to change: `IssueAtOnce` keeps its default. One
expectation was changed, under the Decided row for the description of `CN DCV Email` (section 14): in
`GatewayInterfaceTests`, the row of the template annotations table for that parameter now expects
`OPTIONAL: CN DCV Email (e.g. admin@example.com)`. Two test inputs were changed and no expectation with them:
in `RequestManagerTests`, `GetDomainControlValidation_NoMatchingHost_ReturnsNull` and
`GetRegistrationRequest_MultiNameEmailMethod_MatchesAdditionalSanEmail` use `admin@other.test` for the address
that must not match the domain. It could not be an `example.com` address: the plugin matches the first label
of the address's host against the domain name, and the domain in both tests is `www.example.com`.
The conformance suite's options are set (section 16.3); the failing cases are conformance cases that D25
breaks, between 3 and 6 of them in a run.

Since D25 was fixed (2026-12-03; section 14, Decided; `dotnet test -c Release --no-build`: **686 cases, 686
passed, 0 failed, in each of 15 runs**; 628 before): no test was removed. Two tests that pinned the broken
output for a PEM or multi-line CSR were changed to the fixed behaviour, and nothing else was changed:

- `GatewayInterfaceTests.Enroll_SendsTheCsrTextAsTheGatewayGaveIt_WrappedAsItAlwaysWas` (five forms) is now
  `Enroll_SendsOneLineOfBase64WrappedAsItAlwaysWas_AndPemAsWellFormedPem` (the same five forms). Old: the `csr`
  field of a new enrollment and of a reissue equals base64 of `Pemify` of the text as given, for every form.
  New: base64 of a text written out in the test: for one line of base64 and for base64 with line breaks, the
  lines of 64 characters joined with `\n`; for the three PEM forms (CRLF, LF, blanks around it), the header
  line, those lines and the footer line joined with `\n`. The expectation for one line of base64 is the same
  text as before.
- `FakeCscGlobalCaTests.ARequestSuppliedAsPem_IsSentWithALineBreakInsideItsFooterForSomeLengths_AndOnlyARepairingCaReadsThose`
  is now `ARequestSuppliedAsPem_IsSentAsWellFormedPemForEveryLength_AndAStrictCaReadsEachOne`. Old: of 30
  requests of different lengths supplied as PEM, those whose footer `Pemify` broke are refused by the strict
  fake CA (FAILED, `The certificate request could not be read.`) and accepted by the repairing one; some are
  broken and some are not. New: all 30 are accepted by the strict fake CA and by the repairing one; each `csr`
  field the strict one received is well-formed PEM whose DER is the request's; a copy of the old expression
  shows that some of the 30 are lengths it broke.

58 cases were added:

- `PemifyTests` (new file, 50 cases), on `RequestManager.Pemify` alone. One line of base64 without a header
  gives exactly what a copy of the old expression gives, for every length from 1 to 400, at the edges (1, 63,
  64, 65, 128, 129, 192) and for real requests with RSA keys of 1024, 2048, 3072 and 4096 bits. Empty text
  gives empty text and null throws `NullReferenceException`, both as the old expression. 74 real requests
  (subjects of 1 to 70 characters, four key sizes) written as PEM under both labels, with LF and CRLF, in
  lines of 64, 76, 48, 1 and all characters, as written, without the last line end and with blanks around,
  come out as the header line given, the base64 in lines of 64, the footer line given, `\n` between, nothing
  after, and decode to the same DER. A PEM body of every length from 1 to 400 keeps header and footer whole
  (the old expression broke the footer for about half of them). PEM on one line; PEM with nothing between the
  two lines. Base64 with line breaks and no header gives what one line of the same base64 gives, with no
  header added (real requests, six shapes; every length from 1 to 400). Six texts with a PEM boundary that
  are not one request with matching header and footer are cut as the old expression cut them.
- `FakeCscGlobalCaTests.Enroll_WithAPemCsr_SendsWellFormedPemOfTheSameRequestInTheCsrField` (8 cases: two
  labels, LF and CRLF, lines of 64 and 76), through `IAnyCAPlugin.Enroll` with the real client over the fake
  CA: four real requests (RSA 2048, 3072, 4096; three subjects), each as written, without the last line end
  and with blanks around. The `csr` field the fake CA received decodes to well-formed PEM under the label
  given whose DER is the request's. For the label `CERTIFICATE REQUEST` the order is accepted by the fake CA,
  which repairs nothing. For `NEW CERTIFICATE REQUEST` the answer is not asserted: the fake CA's signer (the
  toolkit's `FakeCa`) does not read that label (Q8).

`TestCsr` got two helpers for these (`Der(subject, key size or key)`, `Pem(der, label, line end, width)`);
`TestCsr.Base64` is made as before. Still not covered: what the real CA does with any of these texts.

**Since the M8 review fixes** (`dotnet test -c Release --no-build` on 2026-12-03: **784 cases, 784 passed, 0 failed**;
686 before; toolkit 0.1.0-preview.12). No test was deleted outright; 56 cases of `CscGlobalConfigTests` were replaced
by 66 that run through the Gateway's `Initialize` (below), and the items below were added or changed. Every
expectation of an existing test is as it was, except where this list says otherwise.

*Added (98 cases):*

- `CredentialHandlingTests` (81 cases), with made-up values, through `IAnyCAPlugin` and through the client alone: an
  API key or a bearer token with a control character (line feed inside, bell, NUL, DEL, carriage return inside; for
  the key also a line ending at either end) is refused naming `apikey` or `Authorization`, nothing reaches the fake CA
  and neither the exception text, the status message, the enrollment context nor any log line holds the value or any
  part of it, on all four of get single record, revoke, synchronize and enroll; a token with blanks, tabs or line
  endings around it is sent trimmed (the fake CA accepts only the exact token, so an order, a read, a synchronization
  and a revocation succeed); a comma, a double quote and an inner blank are sent; a tab is allowed; an empty or blank
  token is still sent as a bare `Bearer` (D8); no log line holds the key or token for a wrong-credential run; a
  password in the address is in neither the `Configuration loaded` line nor the client's Debug line, nor in the text
  and log of a refused or an unreachable call. Each of the last two tests failed when the redactor call on the Debug
  line was taken out (checked, then restored).
- `ReconfigureWhileRunningTests` (5): a registration, a revocation and a read aborted by `Dispose` fail with the new
  text (and the warning about CSC having acted for the first two), through the client and through two `Initialize`
  calls; a failure without disposal does not say it.
- `FlowLoggerTests` (2, against the plugin's real output): `PluginOutput_ASkippedStep_IsShownToTheRequesterInTheEnrollmentContext`
  and `PluginOutput_AFailedTimedStep_IsShownWithItsReason_AndACredentialShapedReasonIsMasked`, the exact entries of the
  enrollment context of a renewal whose order date is missing and whose live read throws.
- `CscGlobalConfigTests` (10 net, see the next list) and the plugin tests of D8 (below).

*The settings tests, now through `IAnyCAPlugin.Initialize`.* Every per-setting case of `CscGlobalConfigTests` called
`CscGlobalConfig.Bind`, which production does not use (the base class binds in `Initialize`); each is now run through
`Initialize` of a plugin with the fake CA, and reads what the plugin then uses: `Enabled`, `SyncFilterDays`,
`RenewalWindowDays`, and, for the address, the credentials and `DefaultPageSize`, the configuration the client is built
from. The expected values are the same as before, case for case (`Enabled_Bound`, `Enabled_Defaulted_IsTrue`,
`Enabled_Malformed_WarnsAndStaysTrue`, `CscGlobalUrl_*`, `Secret_*`, `DefaultPageSize_*`, `SyncFilterDays_*`,
`RenewalWindowDays_*`, `SharedSetting_*`; the old `Bind_ValuesThatAreNotStrings_Bind` is
`Initialize_ValuesThatAreNotStrings_Bind`, `Bind_OneMalformedValue_DoesNotDisturbTheOthers` is
`Initialize_OneMalformedValue_DoesNotDisturbTheOthers`, `Bind_NullConnectionData_GivesDefaults` is
`Initialize_NullConnectionData_GivesDefaults`). Three things went with the removed `Bind`: the `Supplied` set
(asserted that a name was or was not supplied; what follows from it, that `SyncFilterDays` is not changed by a refused
or absent value, is asserted through the plugin and by `SyncFilterDays_MalformedOnALaterInitialize_KeepsTheEarlierValue`,
which stays), `Secrets_AreMaskedByLogSafe` (it tested `Redactor.LogSafe` on an object; it is now
`Secrets_AreNotInTheLogOfInitialize`, which tests the line production writes) and the case-in-another-name test
`Bind_NameInAnotherCase_DoesNotBind` (now `CaseSensitiveSettings_ANameInAnotherCase_IsIgnored`, four names, and
`CaseSensitiveSettings_ANameInAnotherCase_DoesNotBindTheUrlOrTheCredentialsEither`). The four tests that already went
through the plugin (`SyncFilterDays_MalformedOnALaterInitialize_*`, `Annotations_*`, `Initialize_EverySettingMalformed_*`,
`ValidateCAConnectionInfo_EverySettingMalformed_*`) are unchanged. New: `LenientSettings_*` (4) and
`CaseSensitiveSettings_*` (5). Checked: with `LenientSettings` returning false 15 of the cases failed, and with
`CaseSensitiveSettings` returning false 4 failed; both were restored. `EverySettingTheBinderKnows_IsOneThePluginOffers`
compares the schema with a written-out list of the seven names where it compared it with `OfferedSettings`, and two
tests of `GatewayInterfaceTests` compare the annotation names with the same list.

*The two tests of the old client's missing connection data.* `Constructor_NullConnectionData_DoesNotThrowButClientIsInert`
and `Constructor_MissingApiKeyEntry_DoesNotThrowButClientIsInert` (origin/main, `CscGlobalClientTests`) built the
client from the Gateway's dictionary and asserted that construction did not throw and that the first call threw
`NullReferenceException`. The client no longer reads the dictionary (stage M3; D8, Proposed row "Connection settings
missing"), so the intent is restored where it still holds, at the plugin:

| Original assertion | Now | What changed, and the row |
|---|---|---|
| Null connection data: `new CscGlobalClient(config)` does not throw; `SubmitGetCustomFields()` throws `NullReferenceException` | `CscGlobalConfigTests.NullConnectionData_DoesNotThrowOnInitialize_AndTheFirstCallToTheCaFailsForWantOfAnAddress`: `Initialize` with `CAConnectionData` null does not throw; the first call to the CA (get single record, real client) throws `UriFormatException`, and nothing is sent | The exception type: `NullReferenceException` → `UriFormatException` (an empty address). D8 row, section 14 |
| No `ApiKey` entry: construction does not throw; `SubmitGetCustomFields()` throws `NullReferenceException` | `CscGlobalConfigTests.NoApiKeyEntry_DoesNotThrowOnInitialize_AndTheFirstCallIsSentWithAnEmptyApiKeyHeader`: `Initialize` does not throw; the first call is **sent** with an empty `apikey` header (the fake CA answers 401) | "Throws, nothing sent" → "sent with an empty header": the client is not inert any more. D8 row. The client-level tests that replaced the two originals in M3 are kept: `Constructor_EmptyUrl_Throws`, `Constructor_UrlThatIsNotAbsolute_Throws`, `EmptyApiKeyAndBearerToken_AreSentEmpty_AsAnEmptyValueAlwaysWas` |

*Removed or replaced tests of origin/main, each with the reason.* 36 names of origin/main's `CSCGlobalCAPluginTests`,
`CscGlobalClientTests` and `FlowLoggerTests` are no longer in the project. (origin/main itself does not build; the
build fix `373cfe6`, a commit of this branch before the baseline was written, already removed one of them.)

| Test on origin/main | Justification | What covers it now |
|---|---|---|
| `CSCGlobalCAPluginTests.GetProductIds_ReturnsFullList` | Removed by `373cfe6` ("Fix main build broken by a bad merge-conflict resolution"), before the baseline's 206: it asserted 10 ids, and the plugin has always offered 17 (ten and seven older names), as `GetProductIds_ReturnsCanonicalAndLegacyNames` beside it says | `CSCGlobalCAPluginTests.GetProductIds_ReturnsCanonicalAndLegacyNames` (17, four names) and `GatewayInterfaceTests.GetProductIds_AreTheTenCurrentNamesThenTheSevenOlderOnes_InTheirOrder`, which asserts all 17 ids, in order |
| `Enroll_ClientThrows_ReturnsFailureWithFlowSummaryAndErrorDetail` | Renamed, text changed under Q49 | `Enroll_ClientThrows_ReturnsFailureNamingTheStepAndErrorDetail` |
| `Enroll_NullProductInfo_ThrowsArgumentNullException` | Renamed, outcome changed under Q51 | `Enroll_NullProductInfo_IsRefusedWithoutCallingTheCa` |
| `Enroll_UnhandledEnrollmentType_ReturnsNull` | Renamed, outcome changed under Q52 | `Enroll_UnhandledEnrollmentType_ReturnsFailedAndOrdersNothing` |
| `GetSingleRecord_ClientThrows_WrapsException`, `GetSingleRecord_NullCaRequestId_ThrowsWrappedException`, `GetSingleRecord_ShortCaRequestId_ThrowsWrappedException` | Renamed, exception type changed under Q34 | `GetSingleRecord_ClientThrows_ThrowsTheClientsException` (and `_MessageNamesTheFailureItself`), `GetSingleRecord_NullCaRequestId_ThrowsArgumentException`, `GetSingleRecord_ShortCaRequestId_ThrowsArgumentException` |
| `Revoke_Disabled_ThrowsInvalidOperationException`, `Revoke_ErrorWithDescription_ThrowsWrappedException`, `Revoke_FailedWithNoErrorDescription_ReturnsFailedStatus`, `Revoke_ShortCaRequestId_ThrowsWrappedException` | Renamed, outcome changed under Q40, Q34 and the D2 row | `Revoke_Disabled_IsRefusedWithoutCallingTheCa`, `Revoke_ErrorWithDescription_ThrowsTheRefusalUnwrapped`, `Revoke_FailedWithNoErrorDescription_ThrowsTheRefusal`, `Revoke_ShortCaRequestId_ThrowsArgumentException` |
| `ValidateProductInfo_DisabledConnector_SkipsValidationEvenForUnknownProduct`, `ValidateProductInfo_NullConnectionInfo_TreatsAsEnabled` | Renamed, outcome changed under Q59 and Q60 | `ValidateProductInfo_DisabledConnectionInfo_UnknownProductIsStillRefused`, `ValidateProductInfo_NullConnectionInfo_UnknownProductIsStillRefused` |
| `CscGlobalClientTests.Constructor_NullConnectionData_DoesNotThrowButClientIsInert`, `Constructor_MissingApiKeyEntry_DoesNotThrowButClientIsInert` | The client no longer reads the Gateway's dictionary (stage M3, D8) | The two plugin-level tests of the table above |
| `FlowLoggerTests.Constructor_NullLogger_Throws`, `Constructor_NullFlowName_Throws` | The class was removed (Decided row "Plugin `FlowLogger` class"). The checks are the toolkit's `FlowLogger.Begin`; the plugin always passes its logger | **No cover.** Nothing in the plugin can pass a null |
| `Step_NoDetail_DoesNotThrowAndMarksNoFailure`, `Step_WithDetail_DoesNotThrow`, `Step_Action_Success_RecordsSuccess`, `Step_Action_Throws_RecordsFailureAndRethrows`, `Step_ActionWithDetail_Success`, `StepAsync_NoReturnValue_Success`, `StepAsync_NoReturnValue_Throws_RecordsFailureAndRethrows`, `StepAsync_WithReturnValue_Success_ReturnsResult`, `StepAsync_WithReturnValue_Throws_RecordsFailureAndRethrows`, `StepFunc_Success_ReturnsResult`, `StepFunc_Throws_RecordsFailureAndRethrows` | Class removed (same row); the toolkit's `Flow` replaces it | `FlowLoggerTests.DetailedSummary_RepresentativeFlow_IsTheTextRequestersSawBefore` and `SummaryEntries_RepresentativeFlow_AreTheEntriesRequestersSawBefore`, which run every timed overload, successful and throwing (the exception reaches the caller unchanged; `HasFailedSteps` is asserted), and compare the full text; and, against the plugin's real output, `PluginOutput_AFailedTimedStep_…` |
| `Fail_RecordsFailure`, `Skip_DoesNotRecordFailure`, `Branch_EndBranch_RoundTrips` | Same | The same two tests (failed step, skip, branch), `PluginOutput_ASkippedStep_…`, and the `Flow Step`, `[FAIL]` and `[SKIP]` texts in `GatewayInterfaceTests` (`EnrollNew_OrderNotAccepted_…`, `RenewOrReissue_…`) |
| `GetSummary_IncludesAllStepKindsAndCounts`, `GetSummary_NoFailures_ReportsOk` | Same | `DetailedSummary_RepresentativeFlow_…`, `DetailedSummary_NoFailures_ReportsOk` (the text is compared character for character) |
| `GetSummaryEntries_OneEntryPerStepPlusOverview`, `GetSummaryEntries_NoSteps_ReturnsOnlyOverview` | Same | `SummaryEntries_RepresentativeFlow_…`, `SummaryEntries_NoSteps_ReturnsOnlyOverview`, `PluginOutput_*` |
| `Dispose_DoesNotThrow` | Same | **No cover** as a test of its own; every flow of the plugin and of these tests is disposed |

`FlowLoggerTests.EndBranch_WithoutBranch_DoesNotThrow` kept its name and now drives the toolkit's `Flow`. The five other
cases of that class are new in M1 and pin the text to what the plugin's own logger produced.

---

## 12. Defects and risks

Listed, not fixed. "Serious" marks the ones most likely to hurt in production.

| # | What | Where |
|---|---|---|
| D1 | **Serious.** Revoke reports REVOKED (50) for a 400 whose body is empty or `null`, and for any 2xx JSON object regardless of content: success is inferred from the absence of an error object | C:229-239, RM:189-204 |
| D2 | **Serious.** Revoke returns FAILED (11) as a normal return value (no exception) when the CA refuses without a `description`; whether the Gateway treats a returned 11 as a failure is not shown | P:305-322, RM:191-201 |
| D3 | **Serious.** Blocking call: `Task.Run(...).Result` inside an `async` method | P:116-118 |
| D4 | **Serious.** Inner exceptions lost: get single record and revoke rethrow `new Exception(text)` without the original, changing the type and dropping the stack; revoke doubles its prefix | P:145, P:327, P:310-311 |
| D5 | **Serious.** A new `CscGlobalClient` and a new, never disposed `HttpClient` on every read of the property: three or four per enrollment, one per revoke, lookup and sync | P:41, C:288 |
| D6 | **Serious.** Synchronize makes one unpaged request, ignores `meta.numResults` and `DefaultPageSize`; if the CA limits a response, records are silently missed | C:258-284, P:205-218 |
| D7 | **Serious.** Request and response bodies, CSRs, certificates and personal data are logged in full at Trace, and CA error bodies at Error and in requester-facing messages | section 10 |
| D8 | Missing `ApiKey` leaves a half-built client that fails later with `NullReferenceException`; missing `CscGlobalUrl` or `BearerToken` throws `KeyNotFoundException`; none is reported when the CA is saved | C:32-49, P:624-646 |
| D9 | Validate connection checks nothing and ping contacts nothing, so a wrong URL or credential is found only at the first enrollment or sync | P:599-646 |
| D10 | The fallback expiry reads `RevocationDate` from `GetSingleRecord`, which never sets it; that branch always yields null, hence reissue, and costs a second CA call | P:450-452, 461-463, P:135-140 |
| D11 | In the `catch` fallback, `GetSingleRecord` repeats the call that just failed; its failure turns the whole enrollment into FAILED | P:457-466 |
| D12 | `DateTime.TryParse(orderDate)` depends on the server culture and yields an unspecified-kind time compared with `DateTime.UtcNow`; the fallback compares with local `DateTime.Now` | P:439-442, 452 |
| D13 | The sync date uses `ToString("yyyy/MM/dd")`, where `/` is the culture's date separator; on some cultures the filter would not contain slashes | P:177 |
| D14 | Annotation and log say the incremental filter is on expiration date; the query filters `effectiveDate`. `lastSync` is ignored and local `DateTime.Today` is used | P:727, P:178, C:264, P:150 |
| D15 | Enroll returns **null** for the explicit `Renew` and `Reissue` enrollment types, after calling the CA for custom fields | P:546-548 |
| D16 | The custom fields call is made before any validation, also for requests that are then refused without it | P:367 |
| D17 | Request id handling differs by path: renewal sends the untrimmed id, reissue and revoke the first 36 characters, get single record reports under the prefix | P:476-479, 520, 296, 137 |
| D18 | A success result can carry a null `CARequestID` when the response has no `status` | RM:182, 113, 244 |
| D19 | An unknown product id is sent to the CA as certificate type `-1` | RM:360 |
| D20 | `productInfo.ProductParameters` is dereferenced without a null check in custom field mapping and SAN email lookup, although `Enroll` guards its own copy | RM:51, RM:427, P:358 |
| D21 | Duplicate CNAME names in DCV details throw from `Dictionary.Add` **after** the CA has accepted the order; the requester sees FAILED and no id | RM:131, P:396 |
| D22 | DCV email matching is a substring test of the mail host's first label against the SAN | RM:274-275 |
| D23 | Only the SAN key `dnsname`, in that exact spelling, is read; other keys are ignored | RM:419 |
| D24 | Notification emails are split without trimming | RM:371 |
| D25 | **Fixed 2026-12-03 (Decided 2026-12-03, owner; section 14).** Was: `Pemify` re-wraps whatever CSR text it is given at 64 characters without adding or removing headers; a CSR that already has headers or line breaks would be mangled. It is recursive. Now: a CSR with PEM header and footer is sent as well-formed PEM, base64 with line breaks as the same base64 on one line would be, one line of base64 exactly as before; a loop, no recursion. What CSC did with the mangled text was never established (Q65) | Was RM:23-24, 301. Now RM:24-98 (`Pemify` at 50), called at 375, 454, 525 |
| D26 | Request bodies are encoded as ASCII, so a non-ASCII character in any field becomes `?` | C:62, 100, 143 |
| D27 | Get single record decodes the certificate text as ASCII and synchronize as UTF-8 with cleaning; the two can disagree on the same record | P:122-127, P:1055-1094 |
| D28 | Leaf selection returns the first candidate when there are several unrelated end-entity certificates | P:1000-1003; test TP:1232 |
| D29 | The status switch is case-sensitive; a change of case by the CA turns every record into FAILED and drops it from sync | RM:493-511, P:229-230 |
| D30 | Revoked records are synchronized without a revocation date or reason | P:246-252 |
| D31 | The list response is not disposed | C:267 |
| D32 | No timeout, retry or cancellation on any CA call; the sync token is checked only between records | section 9, P:224 |
| D33 | `ValidateProductInfo` skips all checks when disabled and throws `NullReferenceException` for null product info | P:662-670 |
| D34 | `SyncFilterDays` is not reset in `Initialize`; a malformed value keeps whatever was there before | P:77-89 |
| D35 | `Enabled` and `DefaultPageSize` are annotated as `String`; `DefaultPageSize` does nothing; `Enabled` and `RenewalWindowDays` are missing from the manifest and README. **Since stage M7 the manifest lists both (section 14, Proposed; section 17); the README follows at doctool's next run. The rest stands** | P:690-724, IM:16-37 |
| D36 | Get single record does not honour the disabled state. **Fixed in stage M5, run 2 (Decided 2026-12-03, section 14)** | P:106-147 |
| D37 | A new enrollment that carries `PriorCertSN` is refused with a message that tells the user to do a new enrollment | P:375, 385-392 |
| D38 | Renewal and reissue depend on the presence of the `Applicant Last Name` key, not on a value | P:471, 504 |
| D39 | Machine-specific post-build step; duplicate `status` key in the manifest; stale second change log; unused exception type; end-of-life `net6.0` target with a different Keyfactor.PKI version. **The duplicate `status` key is gone since stage M7: `"status": "pilot"` was deleted because the toolkit's tool cannot read the file with it (section 14, Proposed)** | PROJ:15-17, IM:6-8, `Exceptions/RetryCountExceededException.cs`, PROJ:26-30 |
| D40 | The success message says "Order Number" and prints the common name | RM:184 |
| D41 | **Serious.** Any URL was accepted, so with an `http://` address the API key and bearer token went out unencrypted. Found in stage M3; since then the toolkit refuses plain http except to a loopback address (section 14, Q19) | C:40, C:288 |
| D42 | The old client followed redirects, and .NET strips only `Authorization` when it does: the `apikey` header was sent on to wherever the CA (or anything answering in its place) redirected. Found in stage M3; the toolkit's client does not follow redirects | C:288 |
| D43 | A path in `CscGlobalUrl` is silently ignored: `https://host/anything` sends to `https://host/dbs/api/v2/...`. Kept in stage M3 | C:61, C:290 |
| D44 | If the CA quotes the request back in an error (its error has a `value` field), the CSR reached the logs and the requester inside the error text. Since stage M3 the CSR that was sent is replaced before the text is logged or thrown, but not when the CA returns it with JSON escapes inside it, and not in the `description` the plugin copies into `StatusMessage` | C:71, C:81, RM:158-166 |
| D45 | The plugin has no way to dispose its client when the Gateway unloads it (`IAnyCAPlugin` has no such call); the last client lives until the process ends | P |
| D46 | In the renew-or-reissue decision a stored id shorter than 36 characters is not refused: the lookup step fails with the framework's `Substring` text, which is shown to the requester, the fallback runs, and a **renewal is then sent to the CA with the short id** (a reissue is refused). Found in stage M4; kept, part of D17 | P (decision and renewal), `StoredRequestId.cs` |
| D47 | `ExportCollectionToPem` in the plugin class is private and never called. Found in stage M4; left | P |
| D48 | Restore and build warn NU1902 and NU1903: System.Security.Cryptography.Pkcs 8.0.0, which arrives through Keyfactor.PKI 8.1.1, has known moderate and high severity advisories (GHSA-2fmv-rv2c-59x7, GHSA-846f-f764-76mx). Present before stage M4; not caused by the toolkit packages. Noted in stage M4; not changed (rule 12). Still present after the move to Keyfactor.PKI 8.3.1 (2026-12-03): the package is still resolved at 8.0.0. **Resolved 2026-12-03 (M8 review fixes):** the advisory pages give 8.0.2 as the patched version for the 8.x line (9.0.21 and 10.0.13 for the other lines); 8.0.2 is pinned as a direct `PackageVersion` and `PackageReference`. Restore and build no longer warn (NU1902 and NU1903 gone); 782 tests pass. Not resolved and not in scope: the test project alone resolves `System.Formats.Asn1` 5.0.0 (GHSA-447r-wph3-92pm, high), reported by `dotnet list package --vulnerable --include-transitive` but not by restore; it is not reported for the plugin project | `Directory.Packages.props` |

---

## 13. Toolkit mapping

Read from the XML documentation of `Keyfactor.CAPlugin.Toolkit.*` 0.1.0-preview.2 in the NuGet package folder
(packages `abstractions`, `config`, `logging`, `http`, `pki`, `sync`, `core`, `gateway`). The packages `testing`,
`conformance` and `manifest` are present only as 0.1.0-preview.1 and `testing.gateway` is not present, so their types
were **not read**. "Not documented" means the XML has no entry for the member; it may still exist.

| Piece today | Toolkit replacement | Fit, and what has no place |
|---|---|---|
| Connection settings and `Initialize` parsing (section 2) | A class deriving from `PluginConfigBase` with `[Setting]`; `ConfigBinder`; `SettingSchema.Annotations` | `SettingAttribute` documents `Name`, `Default`, `Secret`, `Sources`, `Aliases`, `Unlisted`, `Attestation`. The properties `PluginConfigBase` itself supplies are **not documented** (only `MaxPageSize` is), so it is unknown whether its `Enabled`, page size and sync look-back settings use the names `Enabled`, `DefaultPageSize`, `SyncFilterDays`. The binder collects errors; today a malformed `Enabled`, `SyncFilterDays` or `RenewalWindowDays` falls back to a default with a warning. Annotation types `String` for `Enabled` and `DefaultPageSize` may change |
| `RenewalWindowDays` | `RenewalFields` (`[SettingGroup]`) or `OrderPluginConfigBase` | Members of both are not documented, so the setting name and default they bring are unknown |
| Disabled behaviour | The base class "checked the plugin is enabled"; `CaBusinessException` mentions a disabled CA | Today each operation differs: enroll returns FAILED with a fixed text, revoke throws `InvalidOperationException`, sync completes empty, ping and both validations return quietly, get single record ignores it. What the base class does per operation is not documented |
| Template parameters (section 3) | A product settings class named by `CaPlugin.ProductConfigType`; `EnrollContext.ProductSettings`; shared groups `RequesterFields`, `OrganizationFields`, `ValidityFields` | Group members and their setting names are not documented; the existing names contain spaces and parentheses and must keep binding. **No documented place for parameters whose names are only known at run time** (the CA's custom field labels) or for `PriorCertSN`: `EnrollContext` documents no raw product-parameter member |
| Product ids and older names (section 4) | `CaPlugin.ProductIds` | No documented notion of an older name that is accepted and still advertised, or of case-insensitive matching. `ConstraintsFor(product)` exists for limits only |
| Request id (section 5) | `CaRequestId.Parse(text, adapter)` with `FixedWidthRequestIdAdapter(36)` | Fits: a 36-character prefix and "the rest". A plain UUID has no pipe, so the adapter is asked first. What the adapter returns for an id of exactly 36 characters (an empty last part?) is not documented |
| `CSCGlobalCAPlugin : IAnyCAPlugin` | `CAPluginBase<TConfig>` over `CaPlugin<TConfig>` | Hooks `EnrollNewAsync`, `RenewAsync`, `ReissueAsync`, `RevokeAsync` appear only inside references; `GetRecordAsync` and `Capabilities` have no entry at all |
| Validate connection, ping (no CA call) | `ValidateAsync`, `PingAsync`, optional `PreflightAsync` | The toolkit expects a call to the CA; today there is none. Any call added is a new request to the CA |
| Validate product | Not documented | Today: unknown product throws `ArgumentException("Cannot find …")`; skipped when disabled |
| Enroll result: EXTERNALVALIDATION with an id and a message | `EnrollOutcome.Pending(string, string)` ("reported as EXTERNALVALIDATION") | **No documented place for `EnrollmentContext`**: the DCV instructions (CNAME name and value, email) and the per-step flow entries shown in Command today. `EnrollOutcome.Issued` and `.Failed` are not documented |
| FAILED results built from the CA's `description` | `CaBusinessException`, or a failed outcome | Fits. Today's exact message texts, including the multi-line flow block, would change unless reproduced |
| Outer `catch` turning every exception into FAILED | `EnrollCoreAsync`: "Unexpected faults come back as FAILED with a step-aware summary" | Fits in kind; the text differs |
| Renew-or-reissue decision (6.7) | Override `ResolveRenewOrReissue(config, string)`, `RenewalPolicy.Decide(expiry, windowDays, now)` | `Decide` can take order date + 1 year. **No place for the rest**: the hook is documented without a `CancellationToken` and looks synchronous, while the decision needs an HTTP call to the CA and an async Gateway lookup (rule 11 forbids blocking); the fallback rule ("renew only when already expired, reissue when unknown") differs from `Decide` ("no earlier certificate means New"); the second parameter's meaning is not documented |
| Explicit `Renew` / `Reissue` enrollment types return null | The base routes them to `RenewAsync` / `ReissueAsync` | Behaviour would change from null to a real renewal or reissue |
| "New with `PriorCertSN` is refused", "`Applicant Last Name` must be present" | None | Plugin-specific rules; they would live in the hooks |
| Get single record | `GetRecordAsync` returning `CaCertificateRecord` or null | `CaCertificateRecord` documents `CaRequestId`, `Certificate`, `RevocationReason`; its status and product members are not documented. Today a failure throws; "or null" is a different outcome for a missing record |
| Revoke | `RevokeAsync(config, id, hexSerial, reason, ct)`, `GuardRevocations`, `AuditLog` | `GuardRevocations` defaults to true and reads the record first: **an extra `GET /tls/certificate/{uuid}` that is not sent today**, and a refusal for a certificate that is not issued. No place for "return FAILED without throwing" |
| Revocation reasons (none sent) | `RevocationReasonMap<T>`, `CaPlugin.RevocationReasons` | A map refuses unmapped reasons unless `FallbackTo` is set. Today every reason is accepted and dropped; leaving `RevocationReasons` unset appears to keep that |
| Status switch (section 7) | `StatusMap` | "Matching is case-insensitive": `active` or `PENDING` would map where today they become FAILED. Only `CertStatus.Pending` is documented; whether `CertStatus` has values that the Gateway adapter turns into INITIALIZED (20) and INPROCESS (30) is not documented, nor is the construction of a map (`Resolve` is the only documented member) |
| Synchronize | `ListCertificatesAsync(config, SyncContext, ct)`; `SyncEngine`; `SyncBuffer` | `SyncContext.Since` "already combines the last run and SyncFilterDays"; today `lastSync` is ignored, the default is 5 days from local midnight and the filter is on `effectiveDate` in `yyyy/MM/dd`. The Gateway adapter's known-status lookup would skip unchanged records, which today are always re-sent. No documented place for the product id on a record. Today's rule "emit only GENERATED and REVOKED, skip records without a parsable certificate" is plugin-specific |
| `HttpClient` construction | `HttpClientBuilder.Build(options, logger, handler)` | Enforces https (plain HTTP only for loopback); today any URL is accepted. Members of `HttpOptions` for base address and timeout are not documented |
| Two static headers (`apikey`, `Authorization: Bearer`) | `HeaderAuthenticator`; `JsonApiClient.Authenticator` or `AuthHeaders` | `Authenticator` takes one; sending two fixed headers appears to need `AuthHeaders`. `HeaderAuthenticator`'s constructor is not documented. `BearerAuthenticator` is for fetched tokens and does not fit a pasted one |
| JSON calls | `JsonApiClient.SendAsync(method, path, body, operation, ct, tolerate)`; `ApiJson` | `tolerate` can return a 400 to the caller, which the business-error handling needs. `SendAsync` takes a `System.Text.Json` `JsonNode` body while `ApiJson` is Newtonsoft. **`ApiJson` leaves null properties out on write; today nulls are sent** (for example the five empty `evCertificateDetails` fields), which changes the request. The body encoding is not documented; today it is ASCII |
| No retries | `RetryHandler` | Retries 429 for every method and 5xx/408 for idempotent ones, which includes the `PUT` revoke and all `GET`s. New behaviour; `RetryOptions.MaxAttempts = 1` turns it off |
| Error bodies in exceptions and logs | `CaApiException` with a bounded, redacted excerpt; `TraceHandler` | Fits; texts shown to requesters change |
| Trace logging of requests and CSRs | `Redactor.LogSafe`, `Redactor.Csr`, `TraceHandler` | Fits |
| Plugin `FlowLogger` (steps, branches, skip, multi-line summary, per-step entries) | `Logging.Flow` | AGENTS.md names "the toolkit's `FlowLogger`"; the XML documents a type `Flow` with `Steps`, `Summary` and `Fail`, and `FlowLogger` only through `LogNotices`. `Flow.Summary` is **one line with no request values**; today's summary is a multi-line block with timings and details, and a dictionary form for `EnrollmentContext`. Branch and skip have no documented equivalent |
| Certificate extraction (`GetEndEntityCertificate`, `PreparePemTextFromApi`) | `CertificateChain.Parse(string)`, `.EndEntityBase64` | `Parse` throws when there is no certificate or more than one unrelated end-entity; today those give `""` (record skipped) and "the first one". The CA's value is base64 of PEM text, which `Parse` does not list as an input, so the outer decoding and character cleaning stay in the plugin |
| CSR handling (`Pemify`, base64 of the text) | `PemHelpers.NormalizeCsr`, `CsrReader` | `NormalizeCsr` returns a PEM **with headers**; today none are sent. Using it changes the request |
| SAN handling (`dnsname` key only) | `EnrollContext.Sans` (`SanSet`) | Normalizes several spellings; more SANs could be sent than today |
| Pending orders | `PendingOrders.WaitForIssuanceAsync` | Not used today: enrollment never waits or polls |
| Test doubles (`Mock<ICscGlobalClient>`, `FakeHttpMessageHandler`) | `ScriptedHandler`, `PlaybackHandler`, `FakeCa`, `CertificateFixtures`, `CsrFactory` | In packages not available at preview.2; not read |
| Manifest and docs | `ConfigDocs`, `ManifestSetting` | `ConfigDocs` members are not documented |

---

## 14. Behaviour changes

| What | Old | New | Status (Proposed or Decided) | Date |
|---|---|---|---|---|
| Flow log lines (stage M1). Text in `StatusMessage` and `EnrollmentContext` is unchanged | Written by the plugin at **Trace**, not redacted: `[FLOW:{name}] === BEGIN ===`, `[FLOW:{name}] [OK]\|[FAIL]\|[SKIP] {step} ({n}ms) - {detail}`, `>>`/`<<` branch lines, `=== END ===` with the summary block | Written by the toolkit's `Flow`, redacted: **Information** `[{name}:{correlation id}] begin` and `end ({n} ms)`; **Debug** `step {step}` when a step starts, then Debug `[OK]\|[FAIL]\|[SKIP] {step} …`, branch lines and the `=== END ===` block. Two new Information lines per enroll, revoke and synchronize. The toolkit's `end with failure` and its Error line are never produced, because `Flow.Fail(Exception)` is not called (it would log at Error also for failures the plugin tolerates) | Proposed | 2026-12-03 |
| Target frameworks (stage M1) | `net6.0;net8.0;net10.0`; Keyfactor.PKI 6.3.0 on net6.0 | `net8.0;net10.0`; no net6.0 build | Decided (named in the M1 prompt) | 2026-12-03 |
| Transitive package (stage M1) | Microsoft.Extensions.Logging.Abstractions 8.0.1 | 8.0.2, required by Keyfactor.CAPlugin.Toolkit.Logging 0.1.0-preview.3 | Proposed | 2026-12-03 |
| Setting descriptions shown by the Gateway (stage M2). Names, order, types, defaults and hidden flags of the seven annotations are unchanged | Hand-written `Comments`, for example `CSCGlobal API Key` | The `[Setting]` descriptions in `CscGlobalConfig.cs`; the toolkit appends ` Secret. Accepts the value itself (least preferred).` to `ApiKey` and `BearerToken`. The `SyncFilterDays` text now says effective date and "0 uses 5", as coded (D14, Q12) | Decided (named in the M2 prompt) | 2026-12-03 |
| Warning for a malformed `Enabled`, `SyncFilterDays` or `RenewalWindowDays` (stage M2). The value used is unchanged | `Could not parse {name} value '{raw}' as a bool; defaulting to true` and its two siblings, from `Initialize` only; the two validate methods were silent | The binder's message followed by ` The value is ignored and the default is used.`, for example `Setting 'Enabled' must be true or false (got 'x'). The value is ignored and the default is used.`; from `Initialize`, `ValidateCAConnectionInfo` and `ValidateProductInfo` | Proposed | 2026-12-03 |
| Values the binder accepts and the old parsing did not (stage M2) | `Enabled` = `1`, `0`, `yes`, `no`, `on`: warning, CA stays enabled. `SyncFilterDays` = `1e2` or `7.0`: warning, value unchanged. Blank `Enabled`, `SyncFilterDays`, `RenewalWindowDays`: warning, default | `Enabled` = `0` or `no` **disables the CA**; `1`, `yes`, `on` enable it. `SyncFilterDays` `1e2` is 100, `7.0` is 7. A blank value takes the default without a warning | Proposed | 2026-12-03 |
| `SyncFilterDays` negative, or blank on a second `Initialize` of the same object (stage M2). Synchronize looks back 5 days in both cases on a first `Initialize` | Negative: stored as given. Blank: warning, earlier value kept | Negative: refused by the binder (minimum 0), warning, earlier value kept. Blank: set to 0 | Proposed | 2026-12-03 |
| `ApiKey` or `BearerToken` whose value starts with `env:` or `file:` | Sent as stored | Sent as stored: with toolkit 0.1.0-preview.6 a secret that accepts only the value itself takes such text as the value, so the M2 warning and the empty binding are gone. No difference from the released plugin | Decided | 2026-12-03 |
| `Initialize` with `CAConnectionData` null (stage M2) | `NullReferenceException` | No exception; every setting takes its default. The client still logs its Error and stays unconfigured | Proposed | 2026-12-03 |
| Secret values registered with the toolkit `Redactor` (stage M2) | Not registered | Binding registers the API key and bearer token, so the toolkit's flow log lines mask them wherever they appear, for the life of the process | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M2; the old behaviour is kept until decided | As sections 2 and 6.2: `Enabled` annotated `String`; `SyncFilterDays` default `5`; empty default `""`; seven settings; names matched exactly; a malformed value never stops `Initialize` or a save; no line per defaulted setting | The toolkit would: annotate `Enabled` as `Bool`; give `SyncFilterDays` default `0` ("uses the last synchronization time only"); give `null` for an empty default; add `PageSize`, `ForceCompleteSync`, `IgnoreExpired`, `SyncFailureRatio`, `SyncFailureMinSample`, `TraceHttp`, `MaxExtraWorkPerSync` (and unlisted `EnableExperimentalFeatures`) to the annotations and bind them; match names without regard to case; refuse the whole configuration for one malformed value; log a notice at Information for every defaulted setting and for each pasted secret | Proposed | 2026-12-03 |
| Toolkit packages (flow logger completion after M1) | 0.1.0-preview.3 | 0.1.0-preview.4; no change to other package versions | Decided (named in the prompt) | 2026-12-03 |
| Plugin `FlowLogger` class (flow logger completion after M1) | A plugin class kept the status, note and time of each step and built the summary block and the per-step entries | Deleted. The toolkit's `Flow` is used directly; `Flow.DetailedSummary()` gives the block in `StatusMessage` and `Flow.SummaryEntries()` the entries in `EnrollmentContext`. For text without credential shapes the output is the same character for character (elapsed times aside) | Decided (named in the prompt) | 2026-12-03 |
| Step summary shown to the requester: masking (flow logger completion after M1) | Step notes and failure reasons were copied into `StatusMessage` and `EnrollmentContext` as given; only the log lines were redacted | The toolkit redacts each note and reason when it is recorded: a registered secret (the API key and bearer token since M2) and credential-shaped text (seen: `apikey=…`, `password=…`, `token: …`, `"token":"…"`, `Bearer …`) become `[REDACTED]`. An email address was not masked; `user:pw@` in a URL was not masked until toolkit preview.12, which masks it. The text after the summary (`Enrollment failed: {e.Message}`, the CA's `description`) is still not redacted, so the same value can be masked in the step line and readable below it | Proposed | 2026-12-03 |
| Flow log lines (flow logger completion after M1). Information `begin` and `end ({n} ms)` are unchanged | Debug `step {step}` when a step was recorded or a timed step **started**, then a second Debug line `[OK]\|[FAIL]\|[SKIP] {step} ({n}ms) - {detail}` (none for an ok step without a note); Debug `>> {branch}` indented one level, Debug `<< {branch}` at the end of a branch; Debug `=== END ===` followed by the whole summary block when the flow ended | One Debug line per step, written when the step **ends**: `step {step} OK\|FAIL\|SKIP ({n}ms) - {detail}`, indented `  \| ` per open branch; Debug `>> {branch}` at the outer indent. **No line when a timed step starts** (a call to the CA that hangs leaves no step line), **no `<<` line**, and **no `=== END ===` summary block**: the summary reaches a log only inside a failed enrollment's `StatusMessage`, which the plugin logs at Error | Proposed | 2026-12-03 |
| Toolkit packages (settings overrides after M2) | 0.1.0-preview.4 | 0.1.0-preview.5; no change to other package versions | Decided (named in the prompt) | 2026-12-03 |
| Order of the Warning lines when several connection settings are malformed at once (settings overrides after M2). The text of each line and the values used are unchanged | One line per refused value, in the order the Gateway supplied the values | A secret given as a reference is reported first, in the order supplied; then the other refused values, in the order the toolkit's binder lists the settings (`Enabled`, `SyncFilterDays`, then the plugin's own) | Proposed | 2026-12-03 |
| Toolkit package (stage M3) | Not referenced | Keyfactor.CAPlugin.Toolkit.Http 0.1.0-preview.5. The set of other packages and their versions is unchanged. No toolkit testing package was added | Decided (named in the M3 prompt) | 2026-12-03 |
| One client per configuration (stage M3, D5) | A new `CscGlobalClient` and a new `HttpClient`, never disposed, at every read of the plugin's client property | One client per configuration, reused for every call; replaced, and the old one disposed, when `Initialize` brings a different `CscGlobalUrl`, `ApiKey` or `BearerToken`. A call still running on the old client at that moment is aborted. The client holds **one** `HttpClient` and one `JsonApiClient` over it, which is what was decided (this row said two until 2026-12-03; section 9.1 was right; the toolkit's per-request `Retry` flag made the second one unnecessary). Since 2026-12-03 the aborted call fails with "{operation} was stopped because the CA configuration was changed while the call was running." in place of the toolkit's "{operation} timed out.", see the row "A call aborted by a change of the CA settings" below | Decided | 2026-12-03 |
| Timeout and retry on the read calls (stage M3, D32) | Nothing was ever sent twice. No timeout set; `HttpClient`'s default of 100 seconds applied to each request | GET calls (get certificate, custom fields, list): up to 4 attempts after 408, 429, 502, 503, 504 or a connection failure, waits of about 0.5, 1 and 2 seconds, `Retry-After` followed up to 30 seconds; the repeats are not logged. Registration, renewal, reissue and revoke are sent **once**, as before: retries are switched off for them because the toolkit would repeat them after a 429 (and the PUT after more) and does not document that such a request never reached the CA. Timeout set to 100 seconds, now covering a call with all its attempts and waits. The value was not given in the decision; 100 keeps what applied before, the toolkit's default is 60 | Decided | 2026-12-03 |
| Request and response bodies in the logs (stage M3, D7) | Trace: the whole request JSON for registration, renewal and reissue, from the client and again from the plugin (`Enrollment Request JSON`, `Renewal Request JSON`, `Reissue JSON`); the whole response JSON (`Enrollment Response JSON`, `Renewal Response JSON`, `Reissue Response JSON`, `Revoke Response JSON`, `Single Cert JSON`); the raw renewal response; `File Content` and `Cert String Content` with the certificate text. Error and Warning: the whole CA error body | Trace: `Registration request: certificateType=…, term=…, csr(sha256=…, n chars)` (and for renewal, reissue with `uuid`) from the client only; `Enrollment Response: result: commonName=…, uuid=…, code=…, error: …` and its siblings; `Single Cert: uuid=…, status=…, certificate field of n character(s)`; `File Content: n character(s)`. Error and Warning: the toolkit's excerpt of the body, at most 512 characters, redacted, with the CSR that was sent replaced. Nothing was checked against a real log | Decided | 2026-12-03 |
| Request body encoding (stage M3, D26) | ASCII, `Content-Type: application/json; charset=us-ascii`; a character outside ASCII arrived as `?` | UTF-8, `Content-Type: application/json; charset=utf-8`. The JSON text is otherwise the same, byte for byte | Decided | 2026-12-03 |
| **Plain http to a host that is not loopback (stage M3). Not decided; the stage stopped on this point** | Any address was used as given | `HttpClientBuilder` refuses it: the first operation that needs the CA fails with `CaConfigurationException` "Plain http is allowed only for a loopback address (localhost, 127.0.0.1). Use https for a remote CA." There is no switch. `AllowInsecureHttp` is set so that `http://localhost` and loopback addresses still work, with a Warning from the toolkit when a client is made. A URL with another scheme now fails when the client is made, not at the request | Proposed | 2026-12-03 |
| Redirects (stage M3) | A 3xx answer was followed (`HttpClientHandler` default), with the `apikey` header | Not followed; the call fails as for any other status. The toolkit has no documented setting for it | Proposed | 2026-12-03 |
| Response body in error messages (stage M3). The exception types and the wording around the body are unchanged | The whole body, in `HttpRequestException.Message`, hence in the logs and in `StatusMessage` (`Enrollment failed: Registration request failed with status code {code}: {body}`) | The toolkit's excerpt: at most 512 characters followed by `...(truncated)`, credentials and registered secrets masked, the sent CSR replaced by `csr(sha256=…, n chars)`. The inner exception is the toolkit's `CaApiException` where there was none. For get certificate and custom fields the reason phrase in `Response status code does not indicate success: 404 (Not Found).` is the standard one, not the one the server sent | Proposed | 2026-12-03 |
| CA not reached, or no answer in time (stage M3) | `HttpRequestException` with the socket's message; after 100 seconds `TaskCanceledException`, which synchronize treated as a cancellation | `HttpRequestException` with the toolkit's text, `{operation} could not reach the CA: {reason}` or `{operation} timed out.`, the `CaApiException` inside. For a GET this comes after the fourth attempt. A timeout in synchronize is now logged and rethrown as a failure, not as a cancellation | Proposed | 2026-12-03 |
| Get single record: failure text (stage M3, from removing the blocking wait, D3) | `Error Occurred getting single cert One or more errors occurred. ({reason})` | `Error Occurred getting single cert {reason}`. Still no inner exception (D4) | Proposed | 2026-12-03 |
| Connection settings missing (stage M3, D8), from the client reading `CscGlobalConfig` | `ApiKey` missing: Error `CA connection data is missing required key 'ApiKey'…`, no request, `NullReferenceException` at the first call. `CscGlobalUrl` or `BearerToken` missing: `KeyNotFoundException`. `CAConnectionData` null: Error `CA connection data is null…`, then `NullReferenceException` | A missing value is an empty one. `CscGlobalUrl` missing or empty: `UriFormatException` at the first operation that needs the CA (as an empty URL always gave). `ApiKey` or `BearerToken` missing: **the request is sent** with an empty `apikey` header or `Authorization: Bearer`, as an empty value always was. The two Error lines are no longer written. Still so after toolkit preview.12: `HeaderAuthenticator.Bearer` refuses an empty token, so the client keeps this case by building the header itself when the token is empty or only blanks and tabs (`Authorization: Bearer`). Tests of the old client that expected `NullReferenceException` were replaced, see section 11 ("The two tests of the old client's missing connection data") | Proposed | 2026-12-03 |
| Cancellation during synchronize (stage M3) | The Gateway's token was looked at only between records | It is also passed to the list request: cancelling while the CA is answering ends the request with `OperationCanceledException` | Proposed | 2026-12-03 |
| Toolkit packages (stage M4) | Keyfactor.CAPlugin.Toolkit.Abstractions arrived only through the other toolkit packages; Keyfactor.CAPlugin.Toolkit.Pki was not referenced | Both referenced by the plugin at 0.1.0-preview.7 (`StatusMap` is in Abstractions; `CaRequestId` and `CertificateChain` are in Pki). Pki depends on Abstractions only, so no other package or version changed: Keyfactor.PKI stays 8.1.1 and the Gateway SDK 3.1.0. The toolkit's Gateway, Core and Testing packages are not referenced | Decided (named in the M4 prompt) | 2026-12-03 |
| Certificate forms the old parser did not read (stage M4, section 6.13) | Base64 DER without PEM lines, a PKCS#7 bundle in base64, PEM with indented lines or with blanks in place of line breaks: no certificate found. Synchronize skipped the record with a Warning; get single record returned an empty certificate | `CertificateChain.Parse` reads them: synchronize queues the record and get single record returns the certificate. There is no switch to refuse them, and refusing them would need the plugin's own PEM matching again | Proposed | 2026-12-03 |
| A certificate beside a block whose text is not base64 (stage M4, section 6.13). **No longer a change: removed 2026-12-03.** With toolkit 0.1.0-preview.8 the plugin skips the bad block (`skipUnreadable`) and uses the certificate beside it, as the old parser did. Only the Warning differs, see the next row | The bad block was skipped with a Warning and the certificate beside it was used | On preview.7 only: no certificate, `""`, so synchronize skipped the record with a Warning and get single record returned an empty certificate; the toolkit could not take such text apart (`PemHelpers.SplitCertificates` threw `FormatException`) | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Log lines of certificate parsing (stage M4). `Empty PEM input.` (Warning) and `End-entity certificate exported successfully.` (Trace) are unchanged | Trace `Imported certificate: Subject='…', Issuer='…'` for each certificate and `Skipping empty PEM block.`; Warning `Invalid Base64 inside a PEM block; skipping this block.`, `DER payload failed to parse as X509; skipping this block.`, `Unexpected error while parsing a PEM block; skipping this block.`, `Could not determine end-entity certificate from the provided chain.`; Error `Failed to export end-entity certificate.`; Warning `No valid certificate blocks found in input.` without an exception | None of the per-block lines. Warning `No valid certificate blocks found in input.` now carries the toolkit's exception and is written for every text that yields no certificate. New Warning `The certificate text was not a single clean chain ({the toolkit's reason}); using the first certificate in it that can be the end-entity.` when the old answer was kept for text the toolkit refuses; since toolkit 0.1.0-preview.8 that includes a certificate beside a block of bad base64 | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M4; the old result is kept until decided | Status words matched exactly: `active`, `PENDING`, ` ACTIVE` are FAILED (11) (D29). `Initial` is INITIALIZED (20) and `Pending` INPROCESS (30). A stored id is read as its first 36 characters whatever follows, and refused when shorter. Text without a certificate gives `""`; several possible end-entity certificates give the first (D28); a block that is empty or not a certificate is skipped | The toolkit would: match a status word without regard to case and to blanks around it, so those three would be GENERATED (40), INPROCESS and GENERATED, and such records would be synchronized; know one pending state only; read a stored id shorter than 36 characters as one part and not refuse it; split a stored id at any pipe; throw `CaPluginException` for text without a certificate, for several possible end-entity certificates and (since 0.1.0-preview.8; before, `FormatException` or `CryptographicException`) for a block that is not base64 or not a certificate, and for a block with nothing in it since 0.1.0-preview.9 (preview.8: `CryptographicException`) | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M3; the old request is kept until decided | Body text as Newtonsoft writes it; null properties sent; revoke PUT with an empty `text/plain; charset=utf-8` body; no `User-Agent`; `Accept`, `Authorization`, `apikey` in that order; a path in `CscGlobalUrl` not sent; blanks around the bearer token dropped | The toolkit would: escape `+ & < > '` and every character outside ASCII in the body as `\uXXXX` (`JsonApiClient`); leave null properties out (`ApiJson.Serialize`); send the PUT with no content and no `Content-Type`; add `User-Agent: CAPlugin-Toolkit/0.1`; send `Authorization` and `apikey` before `Accept`; append the request path to a path in the URL; send the bearer token with its blanks | Proposed | 2026-12-03 |
| Order of the request headers | `Accept`, `Authorization`, `apikey` | `Authorization`, `apikey`, `Accept`. Same headers, same values | Decided | 2026-12-03 |
| Toolkit packages (after stage M4) | 0.1.0-preview.7 | 0.1.0-preview.8, every toolkit package; no change to other package versions. The certificate parsing workarounds of stage M4 became `CertificateChain.TryParse` and `PemHelpers.SplitCertificates(text, skipUnreadable: true)`, except for an empty block (section 6.13, Q28). `GatewayStatusCode` is not used before stage M5 | Decided (named in the prompt) | 2026-12-03 |
| Toolkit packages (preview.9), during stage M5 run 5 | 0.1.0-preview.8 | 0.1.0-preview.9, every toolkit package; no change to other package versions. The plugin now overrides `AppendEnrollSummary` (false), `CaseSensitiveSettings` (true), `KeyPolicy` (no rule, in place of `ConstraintsFor`), `OnBound` and `OnConfigured` (in place of its second binding), and reads `EnrollContext.CsrText` and `EnrollContext.RequestedKind`. The last certificate parsing workaround, for an empty block, is gone (section 6.13). A cancelled synchronization no longer waits on a full buffer (section 6.17). In the log at `Initialize`, a known name in another case now gets the base class's Information line for a name it does not know: `Configuration: Setting '{name}' is not recognized by this plugin and was ignored.` (seen for `enabled`) | Decided (named in the prompt) | 2026-12-03 |
| Minimum Gateway SDK (before stage M5) | Keyfactor.AnyGateway.IAnyCAPlugin 3.1.0, Keyfactor.PKI 8.1.1 | Keyfactor.AnyGateway.IAnyCAPlugin 3.3.0, Keyfactor.PKI 8.3.1, which the toolkit's Gateway package needs. Builds with no new warnings and all 490 tests pass unchanged. A breaking change for the changelog: the plugin needs a Gateway that loads these versions. Which Gateway version that is has not been checked, and the manifest still names `24.2.0` (Q2) | Decided | 2026-12-03 |
| Toolkit package (stage M5, run 1) | Keyfactor.CAPlugin.Toolkit.Gateway not referenced | Referenced at 0.1.0-preview.8 (0.1.0-preview.9, then 0.1.0-preview.10, now 0.1.0-preview.11, since 2026-12-03); it brings Keyfactor.CAPlugin.Toolkit.Core and Keyfactor.CAPlugin.Toolkit.Sync, which are now in the plugin's output folder. No other package or version changed | Proposed | 2026-12-03 |
| Plugin class (stage M5, run 1). No difference for the Gateway in the operations not yet moved: it reaches the plugin's own methods (section 6.14) | Implements `IAnyCAPlugin` itself | Derives from the toolkit's `CAPluginBase<CscGlobalConfig>`; `Initialize`, `ValidateCAConnectionInfo` and `Ping` run in the base class | Proposed | 2026-12-03 |
| Log lines of `Initialize` (stage M5, run 1). Information `CA is Enabled\|Disabled.` and `CSCGlobalCAPlugin initialized successfully` and the two Debug `… configured to … days` lines are unchanged | Debug entry and exit lines. Warning for a malformed value: the binder's sentence, for example `Setting 'Enabled' must be true or false (got 'x'). The value is ignored and the default is used.` No line for a setting that takes its default (kept so in stage M2) | No entry and exit lines. The Warning starts with `Configuration: `. **New, from the base class, with no switch:** Information `Configuration: Setting '{name}' not supplied; using default '{value}'.` for every setting left out, and Information `Configuration loaded: {CscGlobalUrl=…, ApiKey=[REDACTED], BearerToken=[REDACTED], …}`, which shows the address and every non-secret value and also lists settings this plugin removed (`PageSize`, `ForceCompleteSync`, `IgnoreExpired`, `SyncFailureRatio`, `SyncFailureMinSample`, `TraceHttp`, `MaxExtraWorkPerSync`, `EnableExperimentalFeatures`) and `MaxPageSize`, with the toolkit's defaults | Proposed | 2026-12-03 |
| Log lines of ping (stage M5, run 1). Information `Ping request received` is unchanged; the result is unchanged | Entry and exit lines. Disabled: **Warning** `The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping Ping.` | Information `[ping:{id}] begin` and `[ping:{id}] end ({n} ms)`; Debug `step preflight OK` and `step ping OK`. Disabled: **Information** `[ping:{id}] The plugin is disabled; ping skipped.` No entry and exit lines | Proposed | 2026-12-03 |
| Log lines of connection validation (stage M5, run 1). The result is unchanged | Debug entry and exit lines and `Validating CA connection info with {n} entries`. Disabled: **Warning** `… Skipping ValidateCAConnectionInfo.` A Warning for each malformed value (since stage M2) | Information `[validate-connection:{id}] begin` and `end ({n} ms)`; Debug `step bind OK`, `step connect OK`. Disabled: **Information** `[validate-connection:{id}] The plugin is disabled; connection check skipped.` **No Warning for a malformed value**: an operator who saves `Enabled` = `maybe` is not told it will be ignored | Proposed | 2026-12-03 |
| Ping before `Initialize` (stage M5, run 1). The Gateway is not known to do this | Returns | `CaConfigurationException` "The plugin has not been configured.", logged at Error | Proposed | 2026-12-03 |
| A setting name in another case, for ping and connection validation (stage M5, run 1). **No longer a change (removed 2026-12-03, toolkit preview.9 CaseSensitiveSettings).** The base class binds names in exact case; `enabled` = `false` is ignored by ping and connection validation again, and `Initialize` logs `Enabled=True` and `CA is Enabled.` alike. Only the log differs: an Information line says the name is not recognized | Names bind in exact case only (kept so in stage M2): `enabled` = `false` is ignored everywhere | On preview.8: the base class binds names without regard to case and has no switch: with `enabled` = `false` ping is skipped and connection validation is skipped, while enroll, revoke and synchronize, not yet moved, still treat the CA as enabled; `Initialize` then logs both `Configuration loaded: {… Enabled=False …}` and `CA is Enabled.` Every operation moved in a later run will bind this way | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Settings bound twice in `Initialize` (stage M5, run 1). **No longer a change (removed 2026-12-03, toolkit preview.9 OnBound and OnConfigured).** The settings are bound once, by the base class; the plugin learns the refused values from `OnBound` and takes the settings over in `OnConfigured` (section 6.14). D34 is kept | Once | On preview.8: once by the base class and once, without logging, by the plugin in exact case, because the base class does not say which values it refused and D34 needs that. No difference in what is stored. Goes away when the last operation that reads the plugin's own copy has moved, except for D34 | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Get single record: exception on failure (stage M5, run 2; section 6.15). Twelve test cases expected the old behaviour of this row and the next; their expectations were changed when the rows were decided | Every failure was `System.Exception` with the text `Error Occurred getting single cert {reason}` and no inner exception (D4): bad id, CA error or 404, no answer, a `certificate` field that is not base64, no URL | The exception as it was thrown, with its inner exception: `ArgumentException` for an id that is null, empty or shorter than 36; `HttpRequestException` (with `CaApiException` inside) for a CA error; `FormatException`; `UriFormatException`. The text is `{reason}` without the prefix. Keeping the old type and text would need the `try/catch` the stage deletes, inside the hook. The decision also applies to revoke, enroll and synchronize when they are moved in later runs | Decided 2026-12-03 (Q34); applies also to the operations moved in later runs | 2026-12-03 |
| Get single record: no certificate (stage M5, run 2) | `Certificate` = `""` for an order without a certificate and for text in which none is found | `Certificate` = null: the base class turns the hook's `""` into null and has no switch | Decided 2026-12-03 (Q35); **to be checked against a Gateway sandbox before release** | 2026-12-03 |
| Get single record when the CA is disabled (stage M5, run 2; D36) | Not checked: the CA was asked and the record returned | `CaBusinessException` "The CA plugin is disabled (Enabled=false). Enable it in the CA configuration."; the CA is not asked. `Enabled` is read from the base class's binding, so on preview.8 `enabled` = `false` in another case refused it too, while enroll, revoke and synchronize still ran; that part is no longer a change (removed 2026-12-03, toolkit preview.9 CaseSensitiveSettings): the name is ignored as before. No switch for the refusal itself. Fixes D36 | Decided 2026-12-03 (Q36) | 2026-12-03 |
| Get single record before `Initialize` (stage M5, run 2). The Gateway is not known to do this | Failed at the client: `Exception("Error Occurred getting single cert Invalid URI: The URI is empty.")` | `CaConfigurationException` "The plugin has not been configured.", logged at Error | Proposed | 2026-12-03 |
| Log lines of get single record (stage M5, run 2). The Trace lines `Keyfactor Ca Id`, `Single Cert`, `File Content`, `Cert String Content` and the Warning for an unknown status word are unchanged | Debug entry and exit lines. On failure Error `Error occurred getting single cert for CA request ID {id}: {message}` with the exception | Information `[get-record:{id}] begin` and `end ({n} ms)`; Debug `step fetch OK`. On failure Error `[get-record:{id}] failed in step 'fetch': {message}` with the exception, and Information `end with failure`; the stored id is no longer in the Error line. Disabled: Information `get-record was refused: …`. Two new Information lines for every lookup | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M5 run 2; the old behaviour is kept until decided | Get single record uses the address and credentials bound in exact case, through the plugin's one client. A 404 from the CA is a failure. The renew-or-reissue fallback reads the record without an `Enabled` check and fails with `Error Occurred getting single cert {reason}` | The toolkit would: have the hook use the settings it is handed, bound without regard to case (`cscglobalurl`, `apikey` would bind; since preview.9 the plugin has the base class bind in exact case, `CaseSensitiveSettings`, so the settings handed to a hook are the plugin's own); have the hook return null for a record the CA does not have, which the base class reports as `CaBusinessException` "The CA has no record '{id}'."; and, were the fallback to call the base class's `GetSingleRecord`, refuse it when disabled and fail the enrollment under the unwrapped text | Proposed | 2026-12-03 |
| Revoke: exception on failure (stage M5, run 3; section 6.16). Five test cases expected the old type or text; their expectations were changed under the decision | Every failure inside the `try` was `System.Exception` with the text `Revoke Failed with message {reason}` and no inner exception (D4); a refusal with a `description` carried the prefix twice | The exception as it was thrown, with its inner exception: `ArgumentException` for an id that is null, empty or shorter than 36; `HttpRequestException` `Revoke Failed with message {description}` for a refusal with a description; the client's `HttpRequestException` (with `CaApiException` inside) for another status or no answer; `InvalidOperationException`, `JsonReaderException`, `UriFormatException`. No prefix | Decided 2026-12-03 (Q34, which named revoke) | 2026-12-03 |
| Revoke refused by the CA without a `description`, or a null response (stage M5, run 3; D2) | **Returned FAILED (11)** as an ordinary result, with a Warning | **`HttpRequestException`** `Revoke Failed: CSC Global refused the revocation without a description` (null response: `Revoke Failed: CSC Global returned no response`); the Warning is unchanged. The hook `RevokeAsync` returns nothing and the base class answers 50 whenever it returns, so 11 cannot be handed back; returning would report REVOKED for a refusal. Removes D2 | Decided | 2026-12-03 |
| Revoke when the CA is disabled (stage M5, run 3) | `InvalidOperationException` "The CSC Global CA is in the Disabled state. Enable it to perform revocations."; Warning `… Rejecting Revoke.`; no CA call | `CaBusinessException` "The CA plugin is disabled (Enabled=false). Enable it in the CA configuration."; Information `revoke was refused: …`; no CA call. No switch | Decided | 2026-12-03 |
| Revoke with `enabled` = `false` in another case (stage M5, run 3). **No longer a change (removed 2026-12-03, toolkit preview.9 CaseSensitiveSettings).** The name is ignored and the certificate revoked, as before | The name was ignored and the certificate revoked | On preview.8: refused as in the row above: the base class reads `Enabled` from its own binding, which matched names without regard to case. Enroll and synchronize, not yet moved, still ran | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Revoke before `Initialize` (stage M5, run 3). The Gateway is not known to do this | Failed at the client: `Exception("Revoke Failed with message Invalid URI: The URI is empty.")` | `CaConfigurationException` "The plugin has not been configured.", logged at Error | Proposed | 2026-12-03 |
| Log lines of revoke (stage M5, run 3). Trace `Revoke Response` and the Warning `Revoke returned a failed status … with no error description` are unchanged | Debug entry and exit lines; the plugin's flow `Revoke` with the step `SubmitRevokeCertificate`; Information `Starting Revoke for CA request ID {id}, reason {n}` and `Revoke succeeded for CA request ID {id}`; on failure Error `Revoke Failed for CA request ID {id} with message {message}` with the exception | Information `[revoke:{id}] begin` and `end ({n} ms)`; Debug `step check-reason OK` and `step revoke OK`, both before the hook runs, so the time of the call to the CA is in no step. **New audit lines, no documented switch:** Information `AUDIT revoke target={stored id} outcome=Attempted serial={serial} reason={n}` before the call and `outcome=Succeeded …` after it, or Warning `AUDIT … outcome=Failed {message}`. On failure Error `[revoke:{id}] failed in step 'revoke': {message}` with the exception and Information `end with failure`. The id in brackets is the flow's own, not the request id | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M5 run 3; the old behaviour is kept until decided | No record is read before a revocation; every reason number is accepted and none is sent; the call uses the address and credentials bound in exact case | The toolkit would by default (`GuardRevocations`) send one more `GET /tls/certificate/{UUID}` before each revocation, answer 50 **without** the PUT for a record already `REVOKED`, refuse with `CaBusinessException` "Record '{id}' is {status}, not issued, so it cannot be revoked." for `Initial`, `Pending` and any word the plugin maps to FAILED (including a word in another case), and fail the revocation when that read fails (404). It is switched off by overriding `GuardRevocations` to false (Q15). With `RevocationReasons` set it would refuse reasons the map lacks; it is left unset. The hook would use the settings it is handed, bound without regard to case (in exact case since preview.9, `CaseSensitiveSettings`) | Proposed. For `GuardRevocations` off: the conformance case that expects the guard is switched off since preview.11 (`UsesRevocationGuard` false), pending this decision; it is not passed (Q67) | 2026-12-03 |
| Synchronize when the CA is disabled (stage M5, run 4; section 6.17). The result is unchanged: nothing queued, the buffer completed, no CA call, no exception | The plugin's own check: Warning `The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping Synchronize.` | The base class's: Information `[synchronize:{id}] The plugin is disabled; synchronization skipped.` For this operation the base class skips; it does not throw the `CaBusinessException` the other operations get | Decided 2026-12-03 (Q40: the base class's handling of a disabled CA replaces the plugin's, for every operation) | 2026-12-03 |
| Synchronize: exception on failure (stage M5, run 4). No difference: the plugin already rethrew the original exception here | The client's exception, rethrown unchanged after an Error line | The client's exception as thrown, with its inner exception; the base class's Error line | Decided 2026-12-03 (Q34, which named synchronize); nothing changed | 2026-12-03 |
| Synchronize with `enabled` = `false` in another case (stage M5, run 4). **No longer a change (removed 2026-12-03, toolkit preview.9 CaseSensitiveSettings).** The name is ignored and the run is made, as before | The name was ignored and the run was made | On preview.8: skipped as in the first row above: the base class reads `Enabled` from its own binding, which matched names without regard to case. Enroll, not yet moved, still ran | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Synchronize: cancellation (stage M5, run 4; section 6.17) | The token was looked at before each record and in `Add`. Records queued before the cancellation stayed in the buffer; `OperationCanceledException` at the next record; a normal return when the token was cancelled after the last record, or before a run whose list was empty | The base class looks at the token before it starts the sequence and between records: `OperationCanceledException` in each of those cases, also where the plugin returned. **Records the hook has yielded but the base class has not yet put in the buffer are dropped.** The buffer is completed. No switch | Proposed | 2026-12-03 |
| Synchronize: cancellation while the Gateway's buffer is full (stage M5, run 4). **No longer a change (removed 2026-12-03, toolkit preview.9).** The base class's add honours the token: probed with a buffer of capacity 1 that nobody read and a token cancelled after 500 ms, `Synchronize` ended after 517 ms with `OperationCanceledException` and the buffer completed, as the old code did | `blockingBuffer.Add(record, token)`: ended at once with `OperationCanceledException`, the buffer completed | On preview.8 the base class added without the token: **`Synchronize` does not return, and the buffer is not completed, until the Gateway takes a record** (still running 5 seconds after the cancellation, with a buffer of capacity 1 that nobody read). Only matters if the Gateway bounds its buffer, which is not known. No switch; the hook does not see the buffer | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Synchronize: the buffer refuses a record (stage M5, run 4) | The exception from `Add` (seen: `InvalidOperationException` for a buffer already completed) ended the run and was rethrown | The base class logs Warning `Sync could not queue record {id}: {message}` for each record, counts it as failed and **returns normally**. No switch, and no limit on the number of such records | Proposed | 2026-12-03 |
| Synchronize before `Initialize` (stage M5, run 4). The Gateway is not known to do this | Failed at the client: `UriFormatException` `Invalid URI: The URI is empty.`; buffer completed | `CaConfigurationException` "The plugin has not been configured.", logged at Error; buffer completed | Proposed | 2026-12-03 |
| Log lines of synchronize (stage M5, run 4). Information `Performing full sync - no date filter applied`, `Performing incremental sync with expiration date filter: {date}`, `Retrieved {n} certificate(s) from CSC Global for sync` and `Sync queued {n} certificate(s), skipped {n}`, every Warning and every Trace line per record are unchanged | Trace `Full Sync? {bool}`; Debug entry and exit lines; the plugin's flow: Information `[Synchronize:{id}] begin` and `end ({n} ms)`, Debug `step DetermineSyncMode …`, `step SubmitCertificateListRequest OK ({n}ms)`, `step QueueCertificates … Queued {n}, skipped {n}`; Information `Csc Global Synchronize Task completed successfully`; Warning `Csc Global Synchronize Task was cancelled`; Error `Csc Global Synchronize Task failed! {flattened exception}` with the exception | Information `[synchronize:{id}] begin` and `end ({n} ms)`; Debug `step list-and-fetch OK`, written before the hook runs, so **the time of the list request is in no step**; Information `[synchronize:{id}] Synchronization finished: seen={n} emitted={n} skipped={n} ({reasons}) failed={n}.`, where seen is what the hook yielded, not what the CA listed. On failure Error `[synchronize:{id}] failed in step 'list-and-fetch': {message}` with the exception and Information `end with failure`. Cancelled: Warning `[synchronize:{id}] The operation was cancelled.` No `Full Sync?`, entry, exit or `completed successfully` line | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M5 run 4; the old behaviour is kept until decided | One unpaged list request. An incremental run filters from today minus the plugin's own `SyncFilterDays` (5 when 0 or unset; an earlier value kept when the new one is missing or malformed, D34; bound in exact case) and ignores `lastSync`. Every listed `ACTIVE` and `REVOKED` order with a certificate is queued on every run. The list request gets the Gateway's own token. The call uses the address and credentials bound in exact case | The toolkit would: hand the hook `SyncContext.Since`, which is `lastSync`, or now minus `SyncFilterDays` days (with the time of day, from the base class's binding without regard to case, 0 meaning "the last run only") when that is above 0; offer `PageSize` (100) for a paged listing; let the hook skip records the Gateway already holds in the same status (`SyncContext.IsUnchangedAsync`, filled from the Gateway's certificate reader) and expired ones (`IgnoreExpired`); with `[EnumeratorCancellation]`, as its documentation asks, give the list request a token linked to one of the base class's in place of the Gateway's; have the hook use the settings it is handed. The hook uses none of these. Had the hook yielded them, the base class would also hand the Gateway `Pending` and `Failed` records and records without a certificate, which the plugin has always left out | Proposed | 2026-12-03 |
| Enroll when the CA is disabled (stage M5, run 5; section 6.18). Still a returned FAILED (11) result and no CA call. Two test expectations were changed under the decision | `{flow summary}\n\nThe CSC Global CA is in the Disabled state. Enable it to perform enrollments.`; Warning | `The CA plugin is disabled (Enabled=false). Enable it in the CA configuration. [operation=enroll; step=start; outcome=Refused]`; Information `enroll was refused: …`. For enrollment the base class returns a failed result; it does not throw `CaBusinessException`. No switch. Since preview.9 (`AppendEnrollSummary` false) the message is the sentence alone, without the text in brackets | Decided 2026-12-03 (Q40) | 2026-12-03 |
| Enroll: failures that were exceptions (stage M5, run 5). Q34 asks for the original exception to reach the Gateway; for enrollment the base class does not allow it: it turns every exception from the hook into a FAILED result (only `OperationCanceledException` is rethrown), and the cause is not handed on. No test expectation was changed for this | New enrollment: FAILED (11) `{flow summary}\n\nEnrollment failed: {message}` | New enrollment: FAILED (11) `operation=enroll; step={last step named}; code={exception type name}; detail={message, redacted}`; no flow summary, no `Enrollment failed: `. Renewal and reissue, not moved, keep the old text. One test expectation was changed under the decision (section 11) | Decided 2026-12-03 (Q49) | 2026-12-03 |
| Enroll: text appended to every `StatusMessage` (stage M5, run 5), for new enrollment, renewal and reissue, on success and on failure. **No longer a change (removed 2026-12-03, toolkit preview.9 AppendEnrollSummary).** The plugin returns false from `AppendEnrollSummary`: the message the hook returns reaches the Gateway unchanged, and a refusal by the base class is its sentence without the text in brackets. `Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid` passes as written | The message ended with the plugin's text | The same text followed by ` [operation=enroll; id={8 hex}; steps=resolve-kind>check-product>parse-csr>key-policy>issue>…; elapsed={n}ms; outcome=Pending]` (or `Failed`). Status, request id, certificate and context are unchanged. No switch in 0.1.0-preview.8. **Not accepted (2026-12-03):** the old `StatusMessage` text is to be kept exactly; the toolkit is to get a switch that turns the appended summary off in 0.1.0-preview.9, and the plugin will use it. Until then no expectation is changed for it and `RequestIdTests.Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid` stays failing | Decided 2026-12-03 (Q48): the appended summary is switched off and the old `StatusMessage` text is kept exactly. No longer a change (removed 2026-12-03, toolkit preview.9 AppendEnrollSummary) | 2026-12-03 |
| Enroll: a CSR the base class cannot read, an empty CSR, or one whose signature does not verify (stage M5, run 5), every enrollment type | Whatever text came was wrapped, encoded and sent to the CA | FAILED (11) `The certificate request is not readable: …` or `The certificate request is invalid or its signature does not verify.` with `[operation=enroll; step=parse-csr; outcome=Refused]` (since preview.9 without the text in brackets); **no CA call**. No switch. The 32 test cases that sent `"csr"` now send a real CSR (section 11) | Decided 2026-12-03 (Q50). To be checked against a Gateway sandbox before release | 2026-12-03 |
| Enroll: the `csr` field for a CSR sent as PEM or with line breaks (stage M5, run 5; D25, Q8). **No longer a change (removed 2026-12-03, toolkit preview.9 EnrollContext.CsrText).** The hook hands `RequestManager` the CSR text exactly as the Gateway sent it, as the old code did (it passed the text on untouched; only `Pemify` in `RequestManager` transforms it), so the `csr` field is the old one for every form of the text. The helper that rebuilt the CSR is deleted. D25 was kept then; it is fixed since 2026-12-03 (the row "the text in the `csr` field" below) | `Pemify` re-wrapped the text as it came, headers and line breaks included, and that was encoded | On preview.8: the hook is given only the parsed CSR, so it rebuilds one line of base64 from `Csr.Pem`; the field is what a one-line base64 CSR always gave (for that form the body is byte for byte the same) | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Enroll: a subject that is not a distinguished name (stage M5, run 5), every enrollment type | The subject was not read | FAILED (11) `The subject '{text}' is not a valid distinguished name: … [operation=enroll; step=issue; outcome=Refused]` (since preview.9 without the text in brackets); **no CA call**. No switch | Decided 2026-12-03 (Q50). To be checked against a Gateway sandbox before release, the subject check in particular: in what form the Gateway sends the subject is not known | 2026-12-03 |
| Enroll: a product id that is not in the list (stage M5, run 5; D19) | Sent to the CA as `certificateType` `"-1"` | FAILED (11) `Unknown product '{id}'. Available products: {all ids}. [operation=enroll; step=check-product; outcome=Refused]` (since preview.9 without the text in brackets); **no CA call**. No switch. A null or empty id, and an id in another case, still pass and are sent as `"-1"` (but see the next two rows for a null id without parameters) | Decided 2026-12-03 (Q50). To be checked against a Gateway sandbox before release | 2026-12-03 |
| Enroll: `productInfo` null (stage M5, run 5). The Gateway is not known to do this | `ArgumentNullException` thrown; no CA call | The hook `EnrollNewAsync` refuses it before any CA call by throwing `CaBusinessException`, which the base class turns into FAILED (11) `The enrollment request carries no product information (no product id and no parameters). Nothing was sent to the CA. [operation=enroll; step=issue; outcome=Refused]` (since preview.9 without the text in brackets), logged at Information. No exception can reach the Gateway from an enrollment. The base class does not tell the hook that `productInfo` was null (a gap in the toolkit): the hook is handed a null `ProductId` and an empty parameter set, and tests for exactly that. New enrollment only: with the other enrollment types the request still reaches the plugin's old code, which makes the custom fields call and orders nothing. The test is now `Enroll_NullProductInfo_IsRefusedWithoutCallingTheCa` | Decided 2026-12-03 (Q51) | 2026-12-03 |
| Enroll new: `productInfo` present, with a null `ProductID` and null or no parameters (stage M5, run 5). Follows from the row above: the hook cannot tell this from a null `productInfo`. The Gateway is not known to do this | Null parameters: FAILED `…Enrollment failed: Object reference not set to an instance of an object.` after the custom fields call (D20). An empty parameter set: ordered as `certificateType` `"-1"` with `""` in every field | Refused as in the row above; **no CA call**. An empty `ProductID` (`""`), and a null one with at least one parameter, are not refused and are still sent as `"-1"`. Not covered by a test of its own (a temporary probe on 2026-12-03 saw the refusal for a `productInfo` with nothing set) | Decided 2026-12-03 ("refuse both": a request with no product id and no parameters is refused with FAILED and no CA call whether `productInfo` itself was null or not) | 2026-12-03 |
| Enroll: product parameters null (stage M5, run 5; D20) | FAILED `…Enrollment failed: Object reference not set to an instance of an object.` after the custom fields call | The base class hands the hook an empty dictionary: **the order is sent**, with `""` in every field | Proposed (Q51) | 2026-12-03 |
| Enroll: the explicit `Renew` and `Reissue` types (stage M5, run 5; D15) | **null** returned after the custom fields call; Warning | FAILED (11) `Unhandled enrollment type {type} for product {id}` (on preview.8 plus the appended summary); the same single call and Warning. A hook cannot return null. The test is now `Enroll_UnhandledEnrollmentType_ReturnsFailedAndOrdersNothing` | Decided 2026-12-03 (Q52) | 2026-12-03 |
| Enroll: `AlternateSSL` and undefined enrollment types (stage M5, run 5) | **null** returned after the custom fields call; Warning | The base class treats them as `New`: **the order is placed**. No switch. Not covered by a test | Decided 2026-12-03 (Q52) | 2026-12-03 |
| Enroll with `enabled` = `false` in another case (stage M5, run 5). **No longer a change (removed 2026-12-03, toolkit preview.9 CaseSensitiveSettings).** The name is ignored and the order placed, as before | The name was ignored and the order placed | On preview.8: refused as in the first row for run 5: the base class reads `Enabled` from its own binding, which matched names without regard to case | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Enroll before `Initialize` (stage M5, run 5). The Gateway is not known to do this | FAILED `…Enrollment failed: Invalid URI: The URI is empty.` | FAILED `operation=enroll; step=start; code=CaConfigurationException; detail=The plugin has not been configured.`, logged at Error | Proposed | 2026-12-03 |
| Log lines of enroll (stage M5, run 5). The plugin's flow lines `[Enroll:{id}] …`, the Debug `Prior cert sn` line, the Warning for `PriorCertSN`, the Trace `Enrollment Response` and every line of renewal and reissue are unchanged | New enrollment: Debug entry and exit; Information `Starting Enroll for product {id}, enrollment type New`; Information `New Enrollment succeeded: …` or Error `New Enrollment failed: …`; Error `Enroll failed for product {id}: {flattened exception}` | Information `[enroll:{id}] begin` and `end ({n} ms)` or `end with failure`, next to the plugin's own `[Enroll:{id}]` lines; Debug `step resolve-kind OK` … `step issue OK` and one per call the hook names; on an exception Error `[enroll:{id}] failed in step '{step}': {message}` with the exception; a refusal at Information. For `RenewOrReissue` also Information `The Gateway left renew or reissue to the plugin; treating the request as Reissue.`, **also when the request ends as a renewal** (the answer is a label until the decision is moved). The five old lines for new enrollment are gone | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M5 run 5; the old behaviour is kept until decided | Any key is sent to the CA. The flow summary in the message and the context is the plugin's own (`Flow: Enroll`, two steps). The calls use the address and credentials bound in exact case. The renew-or-reissue decision, the renewal and the reissue run in the plugin's old code | The toolkit would: refuse keys outside its default list (RSA below 2048, seen with RSA-1024) at step `key-policy`, switched off by overriding `ConstraintsFor` with an empty `KeyPolicy` (since preview.9 by overriding the `KeyPolicy` property with `new KeyPolicy()`, which is documented to apply no rule); offer its own flow (`ctx.Flow`) for the summary; hand the hook the parsed subject, SANs and CSR fields and the settings bound without regard to case (in exact case since preview.9, `CaseSensitiveSettings`), none of which the hook uses beyond the CSR text, the SAN dictionary, the product id and the parameters; and have `ResolveRenewOrReissueAsync` make the decision, which here only answers a label | Proposed. For the empty key policy: the conformance case that expects weak keys to be refused is switched off since preview.11 (`RefusesWeakKeys` false), pending this decision; it is not passed (Q67) | 2026-12-03 |
| Renewal, reissue and the decision: failures that were exceptions (stage M5, run 6; section 6.19). Still a returned FAILED (11) result with no request id and no context, after the same calls. One test expectation was changed under the decision (section 11) | `{flow summary}\n\nEnrollment failed: {message}`: for a custom fields call, a Gateway lookup, a renewal or a reissue that throws (`…Renewal request failed with status code {code}: {body}`), a mandatory custom field that is missing, and a failed second read of the record in the decision's fallback, which read `…Enrollment failed: Error Occurred getting single cert {reason}` | `operation=enroll; step={step}; code={exception type name}; detail={message, redacted}`; no flow summary, no `Enrollment failed: `. The step is `SubmitRenewal` or `SubmitReissue` for the order, `SubmitGetCustomFields` for a request without a prior serial number and for the explicit types, and **`resolve-kind` for everything that fails in the decision hook** (the custom fields call, the Gateway lookup, the second read), because that hook is handed no flow to name a step in. The second read is no longer wrapped: the code is the type as thrown and the detail has no `Error Occurred getting single cert ` (Q34) | Decided 2026-12-03 (Q49: the base class's text when a CA call throws during an enrollment of any kind; Q34 for the unwrapped read) | 2026-12-03 |
| RenewOrReissue: lookups made before the base class's checks (stage M5, run 6; section 6.19). Only for a request that carries a prior serial number and that the base class then refuses: an unreadable or unsigned CSR, a product id not in the list, a subject that is not a distinguished name. The result is unchanged, and no order is sent | Since run 5: FAILED (11) with the base class's refusal, and **no call** to the CA or to the Gateway's certificate reader (before stage M5 the whole order was sent) | The same result, but the decision has run first: `GET /admin/customfields`, the Gateway's `GetRequestIDBySerialNumber` and, when the Gateway holds a request id, `GET /tls/certificate/{UUID}` (with the fallback, the Gateway's expiry and a second `GET`). The base class asks `ResolveRenewOrReissueAsync` before it checks the product id, the CSR and the subject, does not hand it the CSR or the subject, and has no switch for the order. A request without a prior serial number still causes no call. Recorded by the test `RenewOrReissue_WithAPriorSerial_IsDecidedBeforeTheBaseClassRefusesTheRequest_AndOrdersNothing` | Proposed | 2026-12-03 |
| RenewOrReissue: a lookup of the decision fails for a request the base class would refuse (stage M5, run 6). Follows from the row above; not run | Since run 5: FAILED (11) with the base class's refusal (`The certificate request is not readable: …` and its siblings); nothing was looked up | FAILED (11) `operation=enroll; step=resolve-kind; code=…; detail=…`: the fault in the decision is met before the check, and is logged at Error where the refusal was logged at Information | Proposed | 2026-12-03 |
| Log lines of renewal and reissue (stage M5, run 6). The plugin's flow lines `[Enroll:{id}] …` with the steps `SubmitGetCustomFields`, `FetchLiveCertForDecision`, `DetermineRenewOrReissue`, `SubmitRenewal` or `SubmitReissue`, the Debug `Prior cert sn` line, every Warning (no serial number, no request id, one click not available, the failed lookup, the unhandled type), the Trace lines `Renew uUId`, `Reissue uUId`, `Renewal Response`, `Reissue Response` and `RequestManager`'s own lines are unchanged | Debug entry and exit; Information `Starting Enroll for product {id}, enrollment type {type}`; Information `Renewal\|Reissue succeeded: {message}` or Error `Renewal\|Reissue failed: {message}` from the plugin class; Error `Enroll failed for product {id}: {flattened exception}` for an exception; Error `Error occurred getting single cert for CA request ID {id}: {message}` for a failed second read. From the base class, since run 5: Information `…treating the request as Reissue`, whatever was decided | Those five lines are gone. From the base class: Information `The Gateway left renew or reissue to the plugin; treating the request as Renew\|Reissue.`, now what was decided, written after the decision's steps (for the two refusals of 6.7 it says `Reissue`, a label); Debug `step SubmitRenewal OK` or `step SubmitReissue OK`; for an exception Error `[enroll:{id}] failed in step '{step}': {message}` with the exception and Information `end with failure`. The plugin's flow now begins in the decision hook and ends in the hook that follows: **when the base class refuses the request in between, `[Enroll:{id}] begin` has no `end` line** | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M5 run 6; the old behaviour is kept until decided | The decision is the plugin's rule as coded: order date plus one year against `RenewalWindowDays`, the fallbacks, D10, D11, D12. Both refusals of 6.7 are FAILED results with the step summary. The explicit `Renew` and `Reissue` order nothing (D15, FAILED since run 5). The certificate a renewal or reissue replaces is left alone. The step summary is the plugin's own flow | The toolkit would: offer `RenewalPolicy.Decide` for the rule (not used: the rule and its fallbacks are kept as they are); refuse a `Renew` or `Reissue` whose flag is taken out of `Capabilities` with its own message (the flags are left at their defaults, so nothing is refused for them); have the explicit types run the renewal and the reissue, since the same hooks are called for them (the hooks tell them apart by `EnrollContext.RequestedKind` and still order nothing, Q52); offer `RevokeReplacedCertificateAsync` after a renewal or reissue (not called); and offer its own flow for the summary | Proposed | 2026-12-03 |
| Product ids and annotations (stage M5, run 7; section 6.20). **No difference**: recorded because the code that answers is no longer the plugin's | `GetProductIds`, `GetTemplateParameterAnnotations` and `GetCAConnectorAnnotations` were the plugin's own methods | The base class's `GetProductIds` from `ProductIds`: the same 17 names in the same order. The base class's `GetTemplateParameterAnnotations` from `CscGlobalProductConfig`: the same twelve names, order, comments, types, defaults and hidden flags. `GetCAConnectorAnnotations` is the base class's with the empty default of `ApiKey` and `BearerToken` put back by the plugin: the same seven annotations. **The plugin's wrapper is no longer a change (removed 2026-12-03, toolkit preview.10):** the `public new GetCAConnectorAnnotations` is deleted; the base class shows `""` for the two secrets from `[SettingOverride(nameof(ApiKey), AnnotationDefault = "")]` and the same for `BearerToken` on `CscGlobalConfig`. The seven annotations are the same, field by field; the M2 and run 7 annotation tests pass unchanged | Proposed (nothing changed) | 2026-12-03 |
| Product validation: a product id the plugin does not offer (stage M5, run 7; section 6.20). Three test cases expected the old exception; they now expect the new one (section 11) | `ArgumentException` `Cannot find {id} (Parameter 'ProductId')`; Error line `Cannot find product ID {id} in the list of supported CSC Global products` | `CaBusinessException` `Unknown product '{id}'. Available products: {the 17 names}.`, no inner exception; Information `validate-product was refused: …`. The base class refuses before the hook is called and has no switch; keeping the old exception would mean keeping the plugin's own `ValidateProductInfo` | Decided 2026-12-03: the base class's exception and text are accepted (Q59) | 2026-12-03 |
| Product validation: no product id (stage M5, run 7). The Gateway is not known to do this | `productInfo` null: `NullReferenceException`. Product id null, empty or blank: `ArgumentException` `Cannot find {id} (Parameter 'ProductId')` | `CaBusinessException` `A product id is required.` for each of them | Decided 2026-12-03: accepted, for a null `productInfo` and for a null, empty or blank product id (Q59). No test covers it | 2026-12-03 |
| Product validation when the connection information says the CA is disabled (stage M5, run 7; baseline 6.3). One test case expected the old return; it now expects the refusal (section 11) | `Enabled` = `false` in the connection information passed: Warning, return, **nothing validated**, also for a product the plugin does not offer and for a null `productInfo`. The setting of `Initialize` was not looked at | The base class validates the product whatever `Enabled` says, in the argument or at `Initialize`: a product the plugin offers still returns; one it does not offer is refused as in the two rows above. No switch | Decided 2026-12-03: accepted. Product validation is no longer skipped when the connection information says `Enabled` = `false`; a product the plugin does not offer is refused regardless, with the exception of the two rows above (Q60) | 2026-12-03 |
| Product validation: the connection information argument (stage M5, run 7) | Bound leniently, in exact case, for `Enabled` only; a malformed value gave the binder's Warning (the stage M2 row above) and counted as enabled | Not read at all: no Warning for a malformed value. No difference in the result but for the row above | Proposed | 2026-12-03 |
| Product validation: how a product id is compared with the offered names (stage M5, run 7) | By the rules of the invariant culture, without regard to case: an id that differs from an offered name only by a character those rules ignore validated (seen: a soft hyphen, a zero-width space) | Character by character, without regard to case: such an id is refused with `Unknown product …`. An id in another case still validates. (At enrollment such an id used to be sent as type `-1`, D19; since run 5 the base class checks the id there too. This form was not run at enrollment) | Proposed | 2026-12-03 |
| Product parameters whose names differ only in case, in product validation (stage M5, run 7) and in enrollment (**in place since run 5**, found in run 7). **No longer a change (removed 2026-12-03, toolkit preview.10).** With `CaseSensitiveSettings` on, the base class hands the names on in exact case and such a pair no longer faults: product validation returns and the order is placed with the value under the exact name (tests `EnrollNew_TwoParameterNamesThatDifferOnlyInCase_DoNotFailTheRequest_AndTheExactNameIsRead`, `ValidateProductInfo_TwoParameterNamesThatDifferOnlyInCase_Returns`). Whether the Gateway's dictionary can hold such a pair is not known | Product validation did not read the parameters and returned. Enrollment read the Gateway's dictionary as it was and placed the order | The base class copies the parameters into a dictionary that matches names without regard to case, and the copy fails: product validation throws `ArgumentException` `An item with the same key has already been added. Key: {name}`, logged at Error; enrollment is FAILED (11) `operation=enroll; step=check-product; code=ArgumentException; detail=An item with the same key has already been added. Key: {name}`, no CA call. No switch | Proposed; removed 2026-12-03, no longer a change | 2026-12-03 |
| Enrollment: a parameter name in another case (**in place since run 5**, found in run 7; section 6.20). **No longer a change (removed 2026-12-03, toolkit preview.10).** The hooks are handed the names in exact case because the plugin has `CaseSensitiveSettings` on: `applicant first name` and `term` are unknown names again and the fields are sent as `""`, `priorcertsn` is not the prior serial number, `applicant last name` does not open the renewal and reissue gate, and a custom field label matches in exact case only (tests `EnrollNew_ParameterNamesInAnotherCase_AreIgnored_AsBeforeTheMigration`, `RenewOrReissue_PriorSerialUnderANameInAnotherCase_IsNotRead_AsBeforeTheMigration`, `RenewOrReissue_ApplicantLastNameInAnotherCase_DoesNotOpenTheGate_AsBeforeTheMigration`). Rule 1 is kept: every name that bound still binds | Names were read exactly as declared: `applicant first name` was an unknown parameter and the field was sent as `""` | The hooks are handed the case-insensitive copy, so `applicant first name` fills the field (seen for a new enrollment). By the same copy `applicant last name` opens the renewal and reissue gate (D38), `priorcertsn` is read as the prior serial number and a custom field label matches in any case (not run). The documentation says the parameters are handed on "exactly as the Gateway sent them". No switch | Proposed. Not accepted (owner, 2026-12-03, Q61). Plan: the next toolkit version matches product parameter names in exact case when `CaseSensitiveSettings` is on, which this plugin has on; until the plugin is on that version the difference stays and no test is changed for it. Removed 2026-12-03, no longer a change: the plugin is on that version (0.1.0-preview.10) | 2026-12-03 |
| Log lines of product validation (stage M5, run 7). Information `Validated product ID '{id}' configured for AnyGateway` is unchanged | Debug entry and exit lines; Warning `The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping ValidateProductInfo.`; Error `Cannot find product ID {id} in the list of supported CSC Global products` | Information `[validate-product:{id}] begin` and `end ({n} ms)`; Debug `step product-rules OK`; for a refusal Information `[validate-product:{id}] validate-product was refused: {text}`, where there was an Error line; no line for a disabled CA. Two new Information lines for every template validated | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M5 run 7; the old behaviour is kept until decided | `ApiKey` and `BearerToken` are annotated with the default `""`. No template parameter is typed, required or checked: any text is accepted for each and sent to the CA as entered, `Term` included. No lifetime range. The hooks read the parameters by name | The toolkit would: show no default (null) for a secret, kept as `""` by the plugin's `GetCAConnectorAnnotations` around the base class's (Q58); bind the template parameters to typed properties and refuse a template or an enrollment whose value does not fit (`The product settings are not valid: Setting 'Term' must be a number (got 'abc').`), or with the plugin's lenient binder log a Warning and go on, and refuse a missing parameter marked `Required` (not used: every property of `CscGlobalProductConfig` is optional text, Q62); check a lifetime parameter against a range from `ConstraintsFor` (not overridden; the base class's answers null); hand the hooks the typed `EnrollContext.ProductSettings` (not read) | Proposed. For the secrets' default (owner, 2026-12-03, Q58): `""` stays for now and the `public new GetCAConnectorAnnotations` wrapper stays until the toolkit honours an annotation default on a secret, planned for the next toolkit version. **For the secrets' default and the wrapper: no longer a change (removed 2026-12-03, toolkit preview.10).** The toolkit shows a secret's annotation default when one is set for display; the wrapper is deleted and `""` comes from the override on `CscGlobalConfig`. The rest of the row (untyped template parameters, no lifetime range, `ProductSettings` not read) stands | 2026-12-03 |
| Test project packages (stage M6). Nothing is added to the plugin project or to what it ships | The test project referenced no toolkit test package | `Keyfactor.CAPlugin.Toolkit.Conformance` and `Keyfactor.CAPlugin.Toolkit.Testing`, both at `$(CAPluginToolkitVersion)` (0.1.0-preview.9; 0.1.0-preview.10 since the row "Toolkit packages (preview.10)"), in `Directory.Packages.props` (label `Tests`) and in `CSCGlobalCAPlugin.Tests.csproj`. `Testing.Gateway` is on the feed at preview.9 and is not referenced | Proposed (the conformance package is named by the M6 prompt; the testing package carries `FakeCa`, which the prompt names) | 2026-12-03 |
| Result of `dotnet test` (stage M6). No production code changed in this stage | 585 cases, all passing | 622 cases, 608 passing, **14 failing**: 14 of the 27 conformance cases, left failing as findings (section 16). The 585 earlier cases and the 10 new cases of the repository's own pass. A build or a workflow that requires `dotnet test` to succeed now fails (Q74) | Proposed | 2026-12-03 |
| Toolkit behaviour **not** adopted in M6; the plugin is unchanged and the conformance cases that expect it fail (section 16) | Enrollment answers pending (EXTERNALVALIDATION) with the order's UUID and no certificate. A CSR supplied as PEM is re-wrapped with its header and footer (D25; fixed 2026-12-03, the row "the text in the `csr` field" below). A record id shorter than 36 characters is an `ArgumentException` (Q34) and a 404 from the CA an `HttpRequestException` (Q37). No setting is required (D8, D9) and the shared setting `PageSize` is not declared. A null or empty product is refused (Q51). The explicit `Renew` and `Reissue` types are FAILED `Unhandled enrollment type` (Q52) and both are declared as capabilities. No key rule, no record read before a revocation, no summary appended to the enrollment message (Q48). `integration-manifest.json` lacks `Enabled` and `RenewalWindowDays` (D35) | The suite expects: an enrollment that answers Issued with a certificate; a CSR the CA can read whatever its form; `CaBusinessException` for a record the CA does not have, at lookup and at revocation; a configuration without its connection settings, or with a bad `PageSize`, refused with a configuration error; an order for "the default product"; renewal and reissue either done or not declared; a weak key refused before the CA is called; `operation=enroll` in the result message; a manifest that lists every declared setting | Proposed. Each needs the decision named in section 16 (Q64 to Q73); those that contradict a Decided row (Q34, Q48, Q51, Q52) stay as decided unless the owner reopens them | 2026-12-03 |
| Toolkit packages (preview.10), before stage M7 | 0.1.0-preview.9 | 0.1.0-preview.10, every toolkit package (`CAPluginToolkitVersion` in `Directory.Packages.props`); no change to other package versions. The plugin gives `ApiKey` and `BearerToken` an annotation default of `""` on `CscGlobalConfig` and no longer hides `GetCAConnectorAnnotations`; product parameter names reach the hooks in exact case. The rows above for the annotations wrapper and for parameter names in another case are marked no longer a change. The class still names `IAnyCAPlugin`, for `Initialize` only | Decided (named in the prompt) | 2026-12-03 |
| Result of `dotnet test` (toolkit preview.10). Follows from the row above | 622 cases, 608 passing, 14 conformance cases failing (section 16) | 627 cases (5 added, section 11). The conformance case `Annotations_have_unique_names_descriptions_and_hidden_secrets`, which passed, **now fails**: `Assert.Null() Failure … Actual: ""`. The suite at preview.10 still expects no default (null) on a hidden setting, and it now sees the `""` the Gateway has always been given; with the plugin's wrapper it read the base class's method and saw null (section 16.6). Nothing the Gateway is shown has changed. After stage M7 the manifest case passes, so 14 cases fail again, but not the same 14 (section 17.5) | Proposed (Q75). The suite's expectation and the toolkit's own annotation default for a secret contradict each other; neither the test nor the default was changed | 2026-12-03 |
| `integration-manifest.json`: the CA connection settings listed (stage M7; D35, Q16, Q72). Doctool writes the README's CA Connection list from this, so the README shows the same after its next run | Five settings: `CscGlobalUrl`, `ApiKey`, `BearerToken`, `DefaultPageSize`, `SyncFilterDays` | Seven, generated from `CscGlobalConfig` in the order the Gateway shows them: `Enabled` first and `RenewalWindowDays` last are new. The plugin has offered both all along; only the manifest and the README lacked them. Fixes the manifest half of D35 | Proposed (the expected fix; Q16 and Q72 ask for it) | 2026-12-03 |
| `integration-manifest.json`: the descriptions of the five settings already listed (stage M7). Follows the Decided row of stage M2 for the annotations; here it reaches the manifest and, after doctool's next run, the README | `CSCGlobal API URL`, `CSCGlobal API Key`, `CSCGlobal Bearer Token`, `Default page size for use with the API. Default is 100`, `Number of days from today to filter certificates by expiration date during incremental sync.` | The `[Setting]` descriptions of `CscGlobalConfig`, the same text the Gateway shows; for the two secrets followed by ` Secret. Accepts the value itself (least preferred).` `DefaultPageSize` now says it is not used; `SyncFilterDays` says effective date and that 0 uses 5 (D14, Q12) | Proposed | 2026-12-03 |
| `integration-manifest.json`: order of the older product names (stage M7). The 17 names are the same | `…Premium Certificate`, `…EV Certificate`, `…UC Certificate`, `…Premium Wildcard Certificate`, then the three Domain Validated names | The order the plugin has always returned from `GetProductIds`: `…Premium Certificate`, `…Premium Wildcard Certificate`, `…UC Certificate`, `…EV Certificate`, then the three Domain Validated names. The ten current names and the last three are in the same place | Proposed | 2026-12-03 |
| `integration-manifest.json`: the duplicate `status` key (stage M7; D39) | `"status": "pilot"` and, three lines on, `"status": "production"` | The first is deleted; `"status": "production"` stays. The toolkit's tool cannot read a manifest with a key twice (`An item with the same key has already been added. Key: status`). The README's badge already said production, which is what a reader that takes the last value sees; a reader that takes the first value would see a change from pilot to production | Proposed | 2026-12-03 |
| Generated files and checks (stage M7; section 17). No difference for the Gateway: `cscglobal-caplugin/manifest.json` has the same content, re-indented | `integration-manifest.json` and `manifest.json` kept by hand; no check that they agree with the code | The `about.carest` block and `gateway_framework` of `integration-manifest.json`, `cscglobal-caplugin/manifest.json` and `docsource/reference/configuration.md` are written by `tools/generate-manifests.sh` (or `.ps1`) and checked by `dotnet build -p:AnycaManifest=check`; `compatibility.json` declares the minimum Gateway version and the target frameworks; `tools/ci-checks.sh` holds the repository checks. A plain `dotnet build` does none of this and is unchanged | Proposed | 2026-12-03 |
| Toolkit packages (preview.11) | 0.1.0-preview.10 | 0.1.0-preview.11, every toolkit package (`CAPluginToolkitVersion` in `Directory.Packages.props`) and the `caplugin-manifest` tool (`.config/dotnet-tools.json`); no change to other package versions. No production code was changed for it and no earlier test changed its result | Decided (named in the prompt) | 2026-12-03 |
| Description of the enrollment parameter `CN DCV Email`, shown by the Gateway on a template. The name, type, default and use of the parameter are unchanged | `OPTIONAL: CN DCV Email (e.g.` an address at a made-up domain that is not a documentation domain `)` | `OPTIONAL: CN DCV Email (e.g. admin@example.com)`, in `CscGlobalProductConfig.cs`, the integration manifest and the generated reference. One test expectation changed with it (`GatewayInterfaceTests`, the template annotations table). `README.md` shows the old text until doctool writes it again | Decided 2026-12-03 (owner; Q79) | 2026-12-03 |
| Conformance suite options (toolkit preview.11; section 16.3). The plugin is unchanged; only what the suite expects of it | Every option at its default; 14 of 27 cases failing | Set from what this document records: `IssuesAtEnrollment` false with `CompleteIssuanceAsync` (section 6.6), `InvalidSetting` null (lenient binding, D8, D9), `UnknownRecordId` and `ReportsUnknownRecordAsBusinessError` false (Q34), `AppendsEnrollSummary` false (Q48), `MatrixEnrollsWithoutProduct` false (Q51), `MatrixRenewsAndReissues` false (Q52). Also `RefusesWeakKeys` false and `UsesRevocationGuard` false | Decided (named in the prompt) for the options that follow a Decided row or a recorded fact. **For `RefusesWeakKeys` and `UsesRevocationGuard`: the two cases are switched off, not passed, pending the owner's decision on the Proposed rows "not adopted in M5 run 5" (empty key policy) and "not adopted in M5 run 3" (`GuardRevocations` off); Q67** | 2026-12-03 |
| Result of `dotnet test` (toolkit preview.11). Follows from the two rows above | 627 cases, 613 passing, 14 conformance cases failing | 628 cases (1 added for the fake CA). The run differs from one time to the next: 3 to 6 conformance cases fail, all because of D25, the matrix among them every time (section 16.3). Every other case passes. Superseded 2026-12-03 by the last row of this table | Proposed (Q65, Q74); superseded, D25 is fixed | 2026-12-03 |
| Generated files and checks (toolkit preview.11; section 17). `cscglobal-caplugin/manifest.json` is unchanged | The target passed `--name`, `--schema` with a copy of the published schema in `tools/`, and `--docsource docsource/reference`; `tools/ci-checks.sh` had no way to accept a known finding | The target passes `--reference docsource/reference/configuration.md` and neither `--name` nor `--schema`; the integration manifest is validated against the schema built into the tool; `tools/integration-manifest-schema.json` is deleted; `tools/ci-checks.sh` is the preview.11 template's and reads `tools/ci-checks.allow` (one entry). The generated reference now shows `Enabled` as String, `SyncFilterDays` default 5 and `Term` as Number | Decided (named in the prompt) | 2026-12-03 |
| Enroll, renew and reissue: the text in the `csr` field, before it is base64 encoded (**D25 fixed**; Q8, Q65). `RequestManager.Pemify` is now a method with a loop; it was a recursive expression in a static field. It is called as before | **One line of base64, no header**: a `\n` after every 64 characters, none at the end; 64 characters or fewer unchanged. **PEM with header and footer**: cut every 64 characters as it came, the header, the footer and the line breaks already there counted like any other character (a CRLF kept), so the existing lines were broken again and, for about half of all lengths, a line break fell inside the footer line. **Base64 with line breaks, no header**: cut every 64 characters as it came, the existing line breaks kept and counted. **One line of base64 with blanks or a line break before or after it**: the same, the blanks kept and counted. **Any other text**: the same. **Empty**: empty. **Null**: `NullReferenceException` | **One line of base64, no header**: byte for byte the same, for every length (compared with a copy of the old expression for lengths 1 to 400 and for real requests). **PEM with header and footer** of the same label, `CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST`, with LF or CRLF, lines of any width, blanks around it, with or without a last line end: the header line as given, the base64 without its blanks and line breaks in lines of 64 characters, the footer line as given, joined with `\n`, nothing after the footer; it decodes to the same DER. **Base64 with line breaks, no header**, and one line with blanks around it: blanks and line breaks removed, then as one line of the same base64; no header is added. **Other text with a PEM boundary** (another label, a header and footer that differ, one of the two missing, text before the header, more than one block): cut every 64 characters as it came, as before; nothing was decided for it. **Empty** and **null**: as before (the base class refuses both before the hook; only a direct call reaches `Pemify` with them). Not known: what CSC did with the old text for PEM, whether CSC accepts the label `NEW CERTIFICATE REQUEST`, and in what form the Gateway sends the CSR (Q8) | Decided 2026-12-03 (owner) | 2026-12-03 |
| Result of `dotnet test` (D25 fixed). Follows from the row above | 628 cases; 3 to 6 conformance cases failed in a run, all on D25 | 686 cases (58 added, two changed to the fixed behaviour; section 11), 0 failed in each of 15 runs. Of the 27 conformance cases 21 pass for real and 6 are switched off by an option and counted as passed, two of those pending a decision (Q67); the matrix has 8 rows passed, 0 failed (section 16.3) | Decided 2026-12-03 (owner), with the row above | 2026-12-03 |
| Toolkit packages (preview.12), M8 review fixes. Header values are checked by the authenticators and the client; `HeaderAuthenticator.Bearer(token, scheme)` is new; the redactor masks `user:password@` in web addresses | 0.1.0-preview.11 | 0.1.0-preview.12 (`CAPluginToolkitVersion`, and the `caplugin-manifest` tool in `.config/dotnet-tools.json`). `dotnet restore --no-cache` and `dotnet tool restore` done; 686 tests passed unchanged on the new packages, and the generated files did not change | Decided (named in the prompt) | 2026-12-03 |
| Bearer token header built by `HeaderAuthenticator.Bearer` (M8 review finding 3) | `AuthenticationHeaderValue.Parse("Bearer " + token)`. It refused a token with a comma or a double quote inside it, or a line ending at either end, with a `FormatException` whose text repeated the token; it accepted a blank inside the token (checked: `a b` was sent as `Bearer a b`), and a bell, NUL or DEL character | `HeaderAuthenticator.Bearer(token)`: blanks, tabs and line endings at both ends are dropped; a token with a comma or a double quote is **sent as it is**; a control character other than a tab inside the token (line feed, carriage return, NUL, bell, DEL) is refused with a `CaPluginException` that names the `Authorization` header and not the value. An empty or blank token is still sent as a bare `Authorization: Bearer` (D8, Proposed) | Decided (owner decision 2026-12-03: accept) | 2026-12-03 |
| API key with a line break or another control character, and its refusal (M8 review finding 2). Fixed | The value was handed on as it was: with a line break or control character in it the request failed inside .NET's header check, or went out with a broken header, depending on the character; nothing in the plugin refused it, and a key pasted with a line ending was the likely case | The client refuses the value when it is built (at the first call to the CA, not at `Initialize`, as for a URL it cannot use) with a `CaPluginException` that says the `apikey` header holds a line break or control character and never the value. Nothing is sent. A tab is allowed. Empty is still sent (D8). The Gateway sees the message from get single record, revoke and synchronize as the exception, and from an enrollment as `operation=enroll; step=…; code=CaPluginException; detail=…` | Decided 2026-12-03 (fixed, M8 review) | 2026-12-03 |
| Bearer token in exception text (M8 review finding 3). Fixed | The `FormatException` text of the old parse repeated the token, and reached the Gateway unredacted from get single record, revoke and synchronize | No exception or log line the plugin writes holds the token or the key. Tests (`CredentialHandlingTests`) run every control character, both settings and all four operations through `IAnyCAPlugin`, and compare the exception text, the status message, the enrollment context and every log line with the value and with each part of it. No other place was found in the plugin's own code: the key and token are read in `CscGlobalClient` only (a grep of `ApiKey`, `BearerToken` and `CscGlobalUrl` over the plugin project). What the CA itself sends back in an error body still reaches the Gateway after the toolkit's excerpt and redaction (finding 12) | Decided 2026-12-03 (fixed, M8 review) | 2026-12-03 |
| Password in the configured address, in log lines (M8 review finding 8). Fixed | The base class's `Configuration loaded` line and the client's Debug line `CscGlobalClient configured for base URL {url}` printed `https://user:password@host/` as configured | The first is masked by the redactor of preview.12. The second is now passed through `Redactor.Redact` before it is written (`https://user:****@host/` form as the redactor prints it); the rest of the address is shown. What the plugin sends is unchanged: the address given to the toolkit still carries the user information, as the old `HttpClient` base address did. Tested for both lines, and for the error text and the log of a refused and of an unreachable call | Decided 2026-12-03 (fixed, M8 review) | 2026-12-03 |
| A call aborted by a change of the CA settings (M8 review finding 9) | When `Initialize` brings a different URL, key or token the old client is disposed and a call still running on it fails with the toolkit's `{operation} timed out.` | The client notes that it was disposed, and a call that fails with no HTTP status after that says `{operation} was stopped because the CA configuration was changed while the call was running.` For an order, renewal, reissue or revocation it adds `CSC Global may already have acted on the request; check there before sending it again.` When the call fails, its exception type (`HttpRequestException`, with the toolkit's exception inside) and the fact that it is not repeated are unchanged; only the text is. **A registration, renewal, reissue or revocation aborted this way may already have placed or changed an order at CSC Global: the request had been written to the connection, and the plugin has no means of telling whether CSC acted on it. The old text ("timed out") hid that.** A call that starts on a client in the moment after it was disposed gets an `ObjectDisposedException`; that case was not changed | Decided 2026-12-03 (named in the review prompt: wording only) | 2026-12-03 |
| `System.Security.Cryptography.Pkcs` pinned to 8.0.2 (D48; M8 review finding 16) | 8.0.0 through Keyfactor.PKI 8.3.1: GHSA-2fmv-rv2c-59x7 (moderate, `EnvelopedCms.Decode`) and GHSA-846f-f764-76mx (high, `SignedCms.CheckSignature`), both denial of service by CPU exhaustion; patched in 8.0.2 (8.x), 9.0.21, 10.0.13 | 8.0.2, a direct `PackageReference` of the plugin project with its version in `Directory.Packages.props`. It ships in the plugin folder in place of 8.0.0. D48 is resolved for the plugin project | Decided (named in the prompt) | 2026-12-03 |
| Code that only tests used, removed (M8 review finding 15) | `CscGlobalConfig.Bind`, `BoundConnection`, `CscGlobalConfig.OfferedSettings`, and the public `RequestManager.MapReturnStatus(string)` overload; the setting tests called `Bind`, which production does not (the base class binds through `Initialize`) | Removed. The settings tests now run through `IAnyCAPlugin.Initialize`; two tests that read `OfferedSettings` and three that called the overload were pointed at a written-out list and at `MapReturnStatus(word, out _)` with the same expectations. `Redactor.Register` in the client is **kept**: the tests construct the client from configuration objects the binder never saw. Dead on origin/main and left alone: `ExportCollectionToPem` in `CSCGlobalCAPlugin.cs` and `Exceptions/RetryCountExceededException.cs` | Decided (named in the prompt) | 2026-12-03 |
| Found by the M8 review, not changed: a truncated leaf certificate beside an intact intermediate (finding 11) | The old parser answered the intermediate as the end-entity certificate | The answer is empty (the damaged leaf is not read, and the intermediate is no longer taken for the end entity) | Proposed | 2026-12-03 |
| Found by the M8 review, not changed: tabs before the line end of a PEM block (finding 11) | Not accepted (the old parser) | Accepted | Proposed | 2026-12-03 |
| Found by the M8 review, not changed: `Enabled` = `off` (finding 11; the row for the words the binder accepts lists `0` and `no`) | `bool.TryParse`: `off` was not a boolean, so it was a malformed value: Warning, and the CA stayed enabled | The binder reads `off` as false: the CA is disabled | Proposed | 2026-12-03 |
| Found by the M8 review, not changed: a request id that starts with `../../` (finding 11) | Sent to the CA as a path with the dots resolved (a normalized path) | An exception is thrown | Proposed | 2026-12-03 |
| Found by the M8 review, not changed: the value of the `plugin.Enabled` setter (finding 11) | A value set on the property by code outside the plugin took effect on the operations | Whatever is set on the property affects no operation: the base class reads the bound configuration | Proposed | 2026-12-03 |
| Found by the M8 review, not changed: a boolean `ApiKey` value (finding 11) | A boolean in the connection data was sent in the header as `True` (`ToString()`) | Sent as `true` | Proposed | 2026-12-03 |

The six rows above were reported by the M8 review; the old and new behaviour in them is the review's, and was not measured again in this pass.

---

## 15. Open questions

| # | Question |
|---|---|
| Q1 | The toolkit ships `net8.0` only. The plugin targets `net6.0;net8.0;net10.0`. Is `net6.0` to be dropped in M1? |
| Q2 | The toolkit's Gateway package needs Keyfactor.AnyGateway.IAnyCAPlugin 3.3.0 and Keyfactor.PKI 8.3.1; the plugin is on 3.1.0 and 8.1.1. Are those version changes approved (rule 12), and does the Gateway named in the manifest (`24.2.0`) load them? **Version change approved and made 2026-12-03 (section 14). Still open: which Gateway version loads them, and what the manifest should name.** **Stage M7 (2026-12-03): still open, and now in one place.** `gateway_framework` is generated from `minimum_gateway_version` in the new `compatibility.json`, which was given the value the manifest already named, `24.2.0`, so the manifest is unchanged. Nothing was run against a Gateway of any version. Reasons to doubt `24.2.0`: the plugin no longer has a `net6.0` build and needs IAnyCAPlugin 3.3.0 and Keyfactor.PKI 8.3.1; `docsource/configuration.md` (hand-written, unchanged) says "tested and confirmed as working for Anygateway REST 24.2 and above" and "24.4 requires the use of .Net 8", which reads as if 24.2 ran on .NET 6; the toolkit's own table of what each Gateway release loads accepts net8.0 for 24.2.0 but calls itself provisional ("it comes from plugin READMEs and the Gateway team has not confirmed it"). When the answer is known, change `minimum_gateway_version` in `compatibility.json` and regenerate; the Requirements text in `docsource/configuration.md` needs the same review. |
| Q3 | The packages `testing`, `conformance` and `manifest` exist only as 0.1.0-preview.1 on this machine and `testing.gateway` not at all. Which version do stages M4, M6 and M7 use? **Stage M7 (2026-12-03): `manifest` is a .NET tool, not a library; it is installed at 0.1.0-preview.10 through `.config/dotnet-tools.json` (`dotnet tool restore`). The scripts and the MSBuild target that call it ship only in the `templates` package, which was fetched to the package folder to read them (section 17.1).** |
| Q4 | Does the CSC API page the certificate list, and what is its largest response? The code and tests do not show it. What was `DefaultPageSize` meant to do? |
| Q5 | Has any released version stored a request id longer than 36 characters (the `Substring(0, 36)` calls and the "pipe delimiter" comments suggest one was expected)? |
| Q6 | What does the CA return in `certificateType` on a listing: the numeric code sent at enrollment or a product name? Synchronize reports it unchanged as the product id. |
| Q7 | What does the Gateway do with an integer 11 returned from `Revoke`, and with a null `EnrollmentResult`? |
| Q8 | In what form does the Gateway pass the CSR (bare base64 or PEM with headers)? `Pemify` is only correct for bare base64 without line breaks. **2026-12-03: the form the Gateway sends is still not known. Since D25 is fixed (section 14) `Pemify` is also correct for PEM with header and footer and for base64 with line breaks. Left open by the fix: a request under the label `NEW CERTIFICATE REQUEST` is sent under that label, and whether CSC reads it is not known (the fake CA's signer does not); text with a PEM boundary in any other shape is still cut as it came.** |
| Q9 | Does the CA accept or need a revocation reason on `PUT /tls/revoke/{uuid}`? Today none is sent. |
| Q10 | Which other `status` words can the CA return (expired, cancelled, pending variants), and in what case? Only four are handled. |
| Q11 | What does a revoke success body look like? D1 exists because the code never reads it. |
| Q12 | Is the incremental filter meant to be on `effectiveDate` (as coded) or expiration date (as documented)? |
| Q13 | Does the CA require the null-valued JSON fields and the ASCII body it receives today, or would omitted nulls and UTF-8 be accepted? Rule 1 says requests must not change; the toolkit's JSON policy omits nulls. |
| Q14 | Must the requester-facing texts stay exactly as they are (multi-line flow block in `StatusMessage`, per-step entries and DCV instructions in `EnrollmentContext`)? The toolkit documents a one-line summary and no context dictionary. |
| Q15 | May validate connection and ping start calling the CA, and may revoke read the record first (`GuardRevocations`)? Each is a request the CA does not receive today. |
| Q16 | Should `Enabled` and `RenewalWindowDays` appear in the manifest and README? They are offered by the code and listed in neither. **Stage M7 (2026-12-03): the generated manifest lists both (section 14, Proposed); the README will after doctool's next run. Not yet confirmed by the owner as wanted.** |
| Q17 | Are the pre-1.0.2 parameter names (`CN DCV Email (admin@boingy.com)`, `Aplicant Pgone (+nn.nnnnnnnn)`) still present in any deployed template, and should they become aliases? (Both names are written as they shipped; see section 3.) |
| Q18 | How is the renew-or-reissue decision, which needs a CA call and an async Gateway lookup, to be made from `ResolveRenewOrReissue`, which is documented without a cancellation token? **Resolved 2026-12-03 (stage M5, run 6): toolkit 0.1.0-preview.9 has `ResolveRenewOrReissueAsync`, with the product parameters and a token, and the decision is made there (section 6.19). What that hook still lacks is Q54 to Q56.** |
| Q19 | **Stage M3 stopped on this.** The toolkit refuses plain http to any host that is not loopback and has no switch. Is that accepted for this plugin (then the row in section 14 becomes Decided), or must an `http://` address that works today keep working (then the toolkit needs a switch, or the client cannot be built on `HttpClientBuilder`)? Does any deployed CA record have an `http://` address? |
| Q20 | Does the CSC API ever answer with a redirect? The old client followed one; the toolkit's does not. |
| Q21 | Is 100 seconds the timeout wanted, for one call with all its retries? The list is one unpaged request (D6, Q4) and may be the slowest call. |
| Q22 | Does the CSC API send 429 or `Retry-After`, and does a 429 on a registration, renewal, reissue or revoke always mean the request was not acted on? Until that is known those four are not retried. |
| Q23 | Does the Gateway call `Initialize` again on a plugin object that is in use? If it does with changed credentials, the old client is disposed and a call still running on it is aborted. |
| Q24 | May `ApiKey` and `BearerToken` now accept `env:` and `file:` references (`Sources`), since the client reads them from the settings class? They are still declared `Literal`. |
| Q25 | Does the CSC API ever return the `certificate` field as anything but base64 of PEM text (bare base64 DER, PKCS#7)? Since stage M4 such a record would be synchronized where it was skipped (section 6.13). |
| Q26 | Should a status word in another case, or with blanks around it, be accepted as the toolkit's `StatusMap` does (D29, Q10)? Until decided the plugin refuses it as before. |
| Q27 | From stage M5 the base class works with `CertStatus`, which has one pending state. Must get single record keep reporting INITIALIZED (20) for `Initial` and INPROCESS (30) for `Pending`, and does the toolkit's Gateway package offer a way to? Toolkit 0.1.0-preview.8 documents `GatewayStatusCode` on `CaCertificateRecord` and `EnrollOutcome` for this; not used before stage M5. |
| Q28 | Toolkit 0.1.0-preview.8: a `CERTIFICATE` block with nothing in it makes `CertificateChain.Parse` and `TryParse` throw `CryptographicException`, with and without `skipUnreadableBlocks`, and `PemHelpers.SplitCertificates` returns it as a certificate. The documentation says `CaPluginException` only, false from `TryParse`, and that an unreadable block is skipped. Is that to be corrected in the toolkit? Until then the plugin keeps one catch and one per-block test for it (section 6.13). **Resolved 2026-12-03: corrected in toolkit 0.1.0-preview.9 (`CaPluginException` from `Parse` and `SplitCertificates`, false from `TryParse`, the block left out when skipping is on; measured, section 6.13). The catch and the per-block test are deleted.** |
| Q29 | Stage M5: `CAPluginBase` implements every `IAnyCAPlugin` member and none can be overridden, so while operations are moved one at a time the plugin hides the ones not yet moved and names `IAnyCAPlugin` again. Is that the intended way to move a plugin in steps? It ends when the last operation has moved. **After stage M5, run 7 (2026-12-03) the last operation has moved and two methods are still hidden: `Initialize` (Q31, Q32) and `GetCAConnectorAnnotations` (Q58). The class names `IAnyCAPlugin` until both are gone.** **Since toolkit 0.1.0-preview.10 (2026-12-03) only `Initialize` is hidden; the class names `IAnyCAPlugin` for that one.** |
| Q30 | Stage M5: the base class binds setting names without regard to case and offers no `CaseSensitiveKeys`. Is that accepted for this plugin from now on (section 14), or does the toolkit need the switch? **Answered 2026-12-03: not accepted; toolkit 0.1.0-preview.9 has the switch (`CaseSensitiveSettings`) and the plugin uses it. The base class reads names in exact case for every operation; the rows of section 14 that existed only for this are marked no longer a change.** |
| Q31 | Stage M5: the base class's `Initialize` calls no hook and does not expose which values the binder refused or which were supplied. D34 (`SyncFilterDays` keeps its earlier value) therefore needs the plugin's own second binding. When synchronize moves: keep D34 that way, or let a malformed or missing value mean 0 (5 days)? **Resolved in part 2026-12-03: toolkit 0.1.0-preview.9 calls `OnBound` with the binder's result and `OnConfigured` with the settings, and the second binding is gone (section 6.14). `BindResult` gives the refused values but not which names were supplied, so the plugin's `Initialize` still notes the supplied names for D34. Still open: whether D34 is to be kept.** |
| Q32 | Stage M5: the base class's `Initialize` accepts a null config provider and a null certificate reader. The plugin still throws `ArgumentNullException` first. Keep that? (Unchanged with toolkit 0.1.0-preview.9: the base class offers no place for the two checks, so they are what keeps the plugin's own `Initialize` in front of the base class's, section 6.14.) |
| Q33 | Stage M5: the base class logs `Configuration loaded: {…}` with settings this plugin removed, and an Information line for every defaulted setting, at every `Initialize`; neither can be turned off. Accepted? |
| Q34 | Stage M5, run 2: with the plugin's `try/catch` deleted, a failed get single record reaches the Gateway as the original exception (`ArgumentException`, `HttpRequestException`, `FormatException`, `UriFormatException`) and not as `Exception("Error Occurred getting single cert …")`. Twelve test cases expect the old type and text. Accept the new exceptions (then the expectations change), or must the hook rewrap, which keeps D4? Does the Gateway treat the types differently? **Answered 2026-12-03: accepted (section 14). The original exception reaches the Gateway with its cause kept, without the prefix and the plain `Exception`; the hook does not rewrap. The same applies to revoke, enroll and synchronize when they are moved. The test expectations were changed. How the Gateway treats the types was not checked.** |
| Q35 | Stage M5, run 2: the base class gives the Gateway a null `Certificate` where the plugin gave `""` (no certificate yet, or none found in the text). Does the Gateway treat the two alike? The toolkit has no switch. **Answered 2026-12-03: null is accepted (section 14). Still to be checked against a Gateway sandbox before release.** |
| Q36 | Stage M5, run 2: get single record is now refused when the CA is disabled (D36 goes away), by the base class's reading of `Enabled`. Accepted? Does the Gateway look a record up for a disabled CA, for example to finish a pending order? **Answered 2026-12-03: accepted (section 14); the refusal with `CaBusinessException` fixes D36. Whether the Gateway looks a record up for a disabled CA was not checked.** |
| Q37 | Stage M5, run 2: should a 404 from the CA become "no such record" (the hook returns null, the Gateway gets `CaBusinessException` "The CA has no record …") in place of the `HttpRequestException` it is now? The old code made no such distinction. |
| Q38 | Stage M5, run 2: the renew-or-reissue fallback still reads the record with the old wrapping and without the base class, to leave enrollment as it was until its own run. Keep that until then? **Resolved 2026-12-03 (run 6): the workaround is deleted. The decision hook calls the hook `GetRecordAsync` directly, still without the base class's `GetSingleRecord` around it (the base class has already checked `Enabled` for the enrollment), and a failed read is reported by the base class as thrown (section 14, Decided under Q49 and Q34).** |
| Q39 | Stage M5, run 3: the hook `RevokeAsync` returns nothing and the base class answers REVOKED (50) whenever it returns, so the FAILED (11) the plugin returned for a refusal without a `description` (D2, Q7) cannot be kept. The hook now throws `HttpRequestException` there, and one test case that expects 11 fails. Accept the exception (then D2 is closed and the expectation changes), or does the toolkit need a way to return a failed status from a revocation? **Answered 2026-12-03: the throw is accepted; the test now expects it.** |
| Q40 | Stage M5, run 3: revoke on a disabled CA is refused by the base class with `CaBusinessException` and its own text, where the plugin threw `InvalidOperationException` "The CSC Global CA is in the Disabled state. Enable it to perform revocations." Two test cases expect the old type and text and fail. Accept, as for get single record (Q36)? **Answered 2026-12-03: the base class's refusal and text are accepted, for every operation; a later run may update an expectation that fails for this reason alone.** |
| Q41 | Stage M5, run 3: the base class writes `AUDIT revoke …` lines at Information and Warning with the stored id, the serial number and the reason, through the plugin's logger. Accepted, and is the plugin's log the place for them? `CreateAuditSink` and `IAuditSink` are not documented. |
| Q42 | Stage M5, run 3: the revocation guard is switched off to keep the calls to the CA as they were (Q15). Should it be switched on later? It would add a GET per revocation, answer an already revoked certificate without asking the CA to revoke, and refuse an order the plugin maps to FAILED, which today includes every status word it does not know (Q10). |
| Q43 | Stage M5, run 4: on a cancelled synchronization the base class drops records the hook has already yielded but that are not yet in the buffer, and throws `OperationCanceledException` also where the plugin returned normally (cancelled after the last record, or before a run with an empty list). Accepted? Does the Gateway cancel a run, and does it use what a cancelled run delivered? |
| Q44 | Stage M5, run 4: the base class puts a record in the Gateway's buffer without the cancellation token, so with a full buffer `Synchronize` does not end when the run is cancelled; the plugin's `Add(record, token)` did. Is the Gateway's buffer bounded? If it is, the toolkit needs to pass the token. **Resolved 2026-12-03: toolkit 0.1.0-preview.9 passes the token; a cancelled run with a full buffer ends at once with `OperationCanceledException`, as the old code did (probed, section 6.17). Whether the Gateway's buffer is bounded was not checked.** |
| Q45 | Stage M5, run 4: when the buffer refuses a record the base class logs a Warning per record and returns normally, where the plugin let the exception end the run. Accepted? There is no limit on such records on this path (`SyncFailureRatio` did not apply to a hook that yields records). |
| Q46 | Stage M5, run 4: the toolkit's documentation asks for `[EnumeratorCancellation]` on the hook's token. With it the list request gets a token linked to one of the base class's, not the Gateway's own, and `Synchronize_PassesTheGatewaysCancellationTokenToTheClient` fails. The hook therefore passes its own token (the Gateway's) from a local function without the attribute. Keep that, or follow the documentation and change what the test asserts? |
| Q47 | Stage M5, run 4: D34 and "5 days when unset" are kept through the plugin's own exact-case binding (Q31), and `SyncContext.Since` (the last run, or the base class's reading of `SyncFilterDays`) is not used. Should an incremental run start from the last run instead (D14, Q12)? |
| Q48 | Stage M5, run 5: the base class appends ` [operation=enroll; id=…; steps=…; elapsed=…ms; outcome=…]` to the `StatusMessage` of every enrollment result, and it cannot be switched off. Accepted? `Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid` asserts how the message ends and fails on it. If accepted, is the plugin's own `Flow: Enroll` summary still wanted next to it? **Answered 2026-12-03: not accepted. The old `StatusMessage` text is kept exactly; the toolkit gets a switch to turn the appended summary off in 0.1.0-preview.9. Until the plugin is on that version no expectation is changed and that test stays failing (section 14, still Proposed).** **Resolved 2026-12-03: the plugin is on 0.1.0-preview.9 and returns false from `AppendEnrollSummary`; the message is the old text exactly, the test passes as written, and the row in section 14 is Decided and marked no longer a change. The plugin's own `Flow: Enroll` summary stays.** |
| Q49 | Stage M5, run 5: Q34 says failures reach the Gateway as the original exception. For enrollment the base class turns every exception into a FAILED result with the text `operation=enroll; step=…; code=…; detail=…` and does not hand on the cause. Accept that text in place of `{flow summary}\n\nEnrollment failed: {message}`, or should the hook catch and keep the old text? `Enroll_ClientThrows_ReturnsFailureWithFlowSummaryAndErrorDetail` fails on it. **Answered 2026-12-03: the base class's text is accepted when the CA call throws during enrollment (section 14); the hook does not catch. The test, renamed `Enroll_ClientThrows_ReturnsFailureNamingTheStepAndErrorDetail`, now expects it.** |
| Q50 | Stage M5, run 5: the base class refuses, before any CA call and with no switch, a CSR it cannot read or whose signature does not verify, a subject that is not a distinguished name, and a product id that is not in the list (D19). Accepted? 32 test cases pass the text `"csr"` and fail only for this: may they be given a real CSR (with it they pass as written)? **Answered 2026-12-03: the three checks are accepted (section 14), to be checked against a Gateway sandbox before release, the subject check in particular. The 32 cases were given a real CSR and pass with no assertion changed; cases were added for each refusal (section 11).** |
| Q51 | Stage M5, run 5: a null `productInfo` no longer throws `ArgumentNullException` but is ordered as type `-1`, and null product parameters are ordered with empty fields (D20). Should the hook refuse an empty product id and an empty parameter set itself? It cannot tell null from empty. **Answered 2026-12-03 for `productInfo`: the hook must refuse a null `productInfo` so that no order is sent. It does, as a FAILED result (section 14). Correction: the hook is handed a null product id, not `""`, for a null `productInfo` and for a null `ProductID`; it still cannot tell a null `productInfo` from one with a null `ProductID` and no parameters, so that request is refused too (section 14, Proposed). Still open: null product parameters with a product id (D20), and whether an empty product id should be refused.** **Answered 2026-12-03 for the request that looks the same: "refuse both". A request with no product id and no parameters is refused with FAILED and no CA call whether `productInfo` itself was null or not (section 14, Decided).** |
| Q52 | Stage M5, run 5: the explicit `Renew` and `Reissue` types now return FAILED `Unhandled enrollment type …` where `Enroll` returned null (D15), and `AlternateSSL` or an undefined type is ordered as a new enrollment. Does the Gateway send any of these? What should the next run do with the explicit types? **Answered 2026-12-03: both are accepted (section 14): FAILED in place of null for the explicit `Renew` and `Reissue`, and `AlternateSSL` or an undefined type as a new enrollment. Whether the Gateway sends any of them was not checked; what the next run does with the explicit types is still open.** |
| Q53 | Stage M5, run 5: the hook is not given the CSR text as the Gateway sent it, so the `csr` field is rebuilt as one line of base64 from the parsed CSR. That is the same bytes for a one-line base64 CSR and differs for PEM or line-broken input, which `Pemify` mangled (D25, Q8). Accepted? **Resolved 2026-12-03: toolkit 0.1.0-preview.9 gives the hook `EnrollContext.CsrText`, the text as the Gateway sent it. The plugin passes that on and the `csr` field is what the old code sent for every form of the text; the rebuilding is deleted (section 14, no longer a change). In what form the Gateway sends the CSR is still Q8.** |
| Q54 | Stage M5, run 6: the base class asks `ResolveRenewOrReissueAsync` for the decision before it checks the product id, the CSR and the subject, and the decision needs the custom fields call, the Gateway's request id and the record at the CA. A `RenewOrReissue` request with a prior serial number that the base class then refuses has therefore caused up to two reads at the CA (no order). Accepted, or should the toolkit decide after its checks, or hand the hook the CSR and subject? Keeping "no call before a refusal" in the plugin would mean repeating the base class's checks there. |
| Q55 | Stage M5, run 6: the decision hook is handed no request context and nothing it finds can be passed to `RenewAsync` or `ReissueAsync`. The plugin carries the custom fields and its step summary from one hook to the other in an `AsyncLocal`, which relies on the base class calling both in one asynchronous flow (not documented; guarded by two tests, and a hook that finds no decision fails the request without ordering). Is that flow guaranteed, or should the toolkit give the decision hook the `EnrollContext` or a place for its findings? |
| Q56 | Stage M5, run 6: the decision hook can only answer `Renew` or `Reissue` or throw, and has no flow to name a step in. So the two refusals of 6.7 are answered `Reissue` as a label and returned by `ReissueAsync` (the base class logs `treating the request as Reissue` for them), and every fault in the decision is reported as `step=resolve-kind`, not as the call that failed. Accepted? |
| Q57 | Stage M5, run 6: `RenewAsync` and `ReissueAsync` are also called for the Gateway's explicit `Renew` and `Reissue`, which still order nothing and return FAILED `Unhandled enrollment type …` after the custom fields call (Q52). Should an explicit `Renew` now run the renewal and an explicit `Reissue` the reissue, and if so with which of the decision's lookups and refusals? |
| Q58 | Stage M5, run 7: the base class gives a secret no annotation default (null) and no attribute changes that; the plugin has always given `""` for `ApiKey` and `BearerToken`, and an M2 test pins it. The plugin therefore still hides `GetCAConnectorAnnotations` with four lines around the base class's. Does the Gateway treat a null default as it treats `""`? If null is accepted the method goes, the test's expectation changes, and only `Initialize` keeps `IAnyCAPlugin` on the class; otherwise the toolkit needs a way to show an empty default for a secret. **Answered 2026-12-03: the default stays `""` for now. The wrapper stays until the toolkit honours an annotation default on a secret, which is planned for the next toolkit version; the row in section 14 stays as it is. Whether the Gateway treats null as `""` was not checked.** **Resolved 2026-12-03: toolkit 0.1.0-preview.10 shows a secret's annotation default when one is set for display. `CscGlobalConfig` sets `""` for both secrets, the wrapper is deleted, and the annotation tests pass unchanged. One thing follows from it: the conformance suite still expects null (Q75).** |
| Q59 | Stage M5, run 7: product validation refuses a product id the plugin does not offer with `CaBusinessException` `Unknown product '{id}'. Available products: …` where the plugin threw `ArgumentException` `Cannot find {id}`, and a missing product id (or a null `productInfo`) with `CaBusinessException` `A product id is required.` where there was `ArgumentException` or `NullReferenceException`. The base class refuses before the hook and has no switch. Three test cases expect `ArgumentException` and are left failing. Accept the base class's exception (then those expectations change), or must the old one be kept, which means the plugin's own `ValidateProductInfo` again? Does the Gateway show the two differently when a template is saved? **Answered 2026-12-03: the base class's `CaBusinessException` is accepted for an unknown, an empty and a missing product id and for a null `productInfo` (section 14, Decided). The three test cases now expect it and that the message names the product id (section 11). How the Gateway shows the two was not checked.** |
| Q60 | Stage M5, run 7: the base class validates a product whatever `Enabled` says and does not read the connection information it is passed, so a template for a product the plugin does not offer is refused on a disabled CA, where the plugin skipped validation (`ValidateProductInfo_DisabledConnector_SkipsValidationEvenForUnknownProduct`, left failing). A template for an offered product is still saved. Is that covered by the decision of Q40, and is the test to expect the exception of Q59? **Answered 2026-12-03: accepted (section 14, Decided). An unknown product is refused whatever the connection information says about `Enabled`; the test, renamed `ValidateProductInfo_DisabledConnectionInfo_UnknownProductIsStillRefused`, now expects the exception of Q59.** |
| Q61 | Stage M5, found in run 7, in place since run 5: the base class hands the hooks, and validates, a copy of the product parameters that matches names without regard to case. A parameter name in another case is now read at enrollment (`applicant first name`, and by the same copy `applicant last name`, `priorcertsn`, custom field labels), and two names that differ only in case fail the enrollment and the product validation with `ArgumentException` `An item with the same key has already been added.` Accepted? Can the Gateway send such names? The toolkit's documentation says the parameters reach the hook "exactly as the Gateway sent them". **Answered 2026-12-03: not accepted. The toolkit will match product parameter names in exact case when `CaseSensitiveSettings` is on, in the next toolkit version; until the plugin is on it the rows in section 14 stay Proposed and no test is changed. Whether the Gateway can send such names was not checked.** **Resolved 2026-12-03: the plugin is on toolkit 0.1.0-preview.10. A parameter name in another case is ignored again and two names that differ only in case no longer fail the request or the product validation; five tests assert it (section 11) and the two rows in section 14 are marked no longer a change.** |
| Q62 | Stage M5, run 7: `CscGlobalProductConfig` declares every template parameter as optional text, so that the base class's binding can never refuse a template or an enrollment and `Term` is still sent as entered. Should `Term` become a number, or any parameter required? Either would refuse (or, with the lenient binder, warn about) values that are accepted today, and a number cannot have the empty default the annotation has always shown. |
| Q63 | Stage M5, run 7: the base class compares a product id with the offered names character by character without regard to case; the plugin's product validation used the invariant culture's rules, under which an id with an ignorable character (soft hyphen, zero-width space) matched. Accepted? No stored template is known to hold such an id. |
| Q64 | Stage M6: the conformance suite's cases require an enrollment to answer Issued with a certificate (`Enrollment did not issue`), while its own end-to-end matrix accepts "Accepted as pending". This plugin always answers pending: CSC issues after validation and the certificate arrives by synchronization or a record lookup. Six cases stop there, among them the check that no secret is logged. Is the suite to get an option for a CA that issues later (toolkit), or are these six accepted as failing for this plugin? The plugin must not be made to answer Issued to pass. **Answered 2026-12-03 (toolkit 0.1.0-preview.11): the suite has the option. `IssuesAtEnrollment` is false and `CompleteIssuanceAsync` tells the fake CA to issue the order; the plugin is unchanged and still answers pending. The cases now run to their end, and fail only where D25 breaks the request they send (section 16.3, Q65).** |
| Q65 | Stage M6, D25 measured: for a CSR supplied as PEM with header and footer, `Pemify` puts a line break inside the footer line for roughly half of all request lengths (never inside the header). The fake CA's strict reader refuses those (`The certificate request could not be read.`); a reader that repairs the text accepts them. What does the real CSC API do with such a `csr` value, and in what form does the Gateway send the CSR (Q8)? If the Gateway can send PEM, is D25 to be fixed, and in which stage? **Still open. Since toolkit 0.1.0-preview.11 D25 is the only cause of a failing conformance case: five cases fail in some runs and the matrix in every run (section 16.3). On a fake CA that repairs the text all 27 pass (tried, removed again).** **Answered 2026-12-03 (owner): D25 is fixed now (section 14, Decided). A CSR supplied as PEM is sent as well-formed PEM; one line of base64 is sent exactly as before. The fake CA was not made more lenient: its strict reader now reads every request, and no conformance case fails in 15 runs (section 16.3). What the real CSC API did with the malformed `csr` text was never established: nothing in the code, the tests or this work shows whether CSC refused it, repaired it, or ever received it. In what form the Gateway sends the CSR is still open (Q8).** |
| Q66 | Stage M6: for a record the CA does not have, the suite expects `CaBusinessException` from the lookup and from the revocation. Its id (`ffffffffffffffffffff-does-not-exist`, 35 characters) is refused by the plugin as `ArgumentException` before any call (decided, Q34); a 36-character unknown id gives `HttpRequestException` on the fake CA's made-up 404 (Q37, still Proposed). What does CSC answer for an unknown UUID on GET and on PUT revoke, and should either case become a business error? **Answered for the suite, 2026-12-03 (toolkit 0.1.0-preview.11): `UnknownRecordId` is a well-formed 36-character UUID the fake CA never made and `ReportsUnknownRecordAsBusinessError` is false, by the Decided answer to Q34; the lookup case passes because the lookup fails with the client's exception. What CSC answers for an unknown UUID, and whether a 404 should become "no such record" (Q37, Proposed), stay open.** |
| Q67 | Stage M6: the plugin keeps `GuardRevocations` off and an empty key policy (section 14, "not adopted in M5", Proposed; Q15). The suite has a property to be told of each (`UsesRevocationGuard`, `RefusesWeakKeys`); set to false, the case is not run and is counted as passed. They are left at their defaults, so both cases fail. Decide the two behaviours; if the old behaviour stays, may the two properties be set to false? **Not answered. 2026-12-03 (named in the preview.11 prompt): both properties are set to false so that the suite reflects what the plugin does. The two cases, `Weak_keys_are_refused_before_the_CA_is_called` and `Revoking_a_record_the_ca_does_not_know_is_refused_and_revoking_twice_succeeds`, are thereby SWITCHED OFF, not passed: the runner counts them as passed without running them. The two behaviours (empty key policy, revocation guard off) are still Proposed in section 14 and still need the owner's decision; if either is adopted, its property goes back to the default.** |
| Q68 | Stage M6: three conformance cases need a configuration the plugin refuses. The suite's bad value is on the shared setting `PageSize`, which the plugin does not declare (ignored with a Warning), and its "invalid" configuration lacks `CscGlobalUrl`, which is not required (D8, D9). Should `CscGlobalUrl`, `ApiKey` and `BearerToken` become required (a behaviour change: `Initialize` and the validation would refuse what they accept today), and is the suite to accept a plugin-supplied bad value (toolkit)? **Answered for the suite, 2026-12-03 (toolkit 0.1.0-preview.11): `InvalidSetting` is null, the documented value for a plugin whose binder refuses nothing (lenient settings, Decided in M2 and M5; no required setting, D8 and D9). The three cases are then not run. Whether D8 and D9 are to be fixed stays open; if a setting becomes required, `InvalidSetting` names it and the cases run.** |
| Q69 | Stage M6: the matrix row "Enroll with the default product" enrolls without product information and is refused, as decided under Q51. Is that row to be reported as not supported for a plugin that has no default product (toolkit), or is Q51 to be reopened? **Answered 2026-12-03 (toolkit 0.1.0-preview.11): `MatrixEnrollsWithoutProduct` is false and the matrix leaves the row out; Q51 stands.** |
| Q70 | Stage M6: the matrix rows "Renewal" and "Reissue" use the explicit enrollment types and fail with `Unhandled enrollment type` (D15, decided under Q52). They would be reported as not supported if `Renew` and `Reissue` were taken out of the declared capabilities (section 14, "not adopted in M5 run 6", Proposed). The plugin does renew and reissue, through `RenewOrReissue` with the prior serial number, which the suite cannot reach because it configures the core class without a Gateway certificate reader. Which is wanted? **Answered 2026-12-03 (toolkit 0.1.0-preview.11): `MatrixRenewsAndReissues` is false and the matrix leaves the two explicit rows out; Q52 stands and the two capabilities stay declared. Renewal and reissue with a prior serial number are still outside the suite (`FakeCscGlobalCaTests` covers them).** |
| Q71 | Stage M6: `Results_carry_a_flow_summary_on_success_and_on_failure` expects `operation=enroll` in the result message. `AppendEnrollSummary` is off by the decision under Q48. Does the decision stand (then the case stays failing, or the suite needs to be told), or is the summary to be appended after all? **Answered 2026-12-03 (toolkit 0.1.0-preview.11): the decision stands and the suite is told, `AppendsEnrollSummary` is false. The case is then not run (section 16.3).** |
| Q72 | Stage M6: `integration-manifest.json` does not list `Enabled` and `RenewalWindowDays` (D35), and the conformance case that compares it with the declared settings fails. Is stage M7 (the manifest generated from the declarations) the place where that is put right? **Stage M7 (2026-12-03): yes. The generated manifest lists the seven settings and the conformance case passes (section 17).** |
| Q73 | Stage M6: the fake CSC Global CA answers several things the code and the earlier tests do not show: 401 for wrong credentials, 404 for an unknown path or UUID, 405 for a wrong method, an order ACTIVE at once, a new UUID for a renewal or reissue, a 400 for a second revocation, for an order that is not issued and for a filter it cannot read, and the texts of its dates and refusals (listed in the remarks of `FakeCscGlobalCa`). Each should be checked against the CSC API documentation or the sandbox; none is evidence of what CSC does. |
| Q74 | Stage M6: `dotnet test` now ends with 14 failed cases, by the rule that a conformance failure is reported and not made green. The repository's workflow (`keyfactor-bootstrap-workflow-v3.yml`, the shared starter workflow) was not read further and not changed; if it runs the tests, it will fail on this branch. Are the failing cases to stay in the default test run until Q64 to Q72 are answered? **Stage M7 (2026-12-03): unchanged. The default run still ends with 14 failed conformance cases (the manifest case now passes, the annotations case now fails, Q75). The workflow was not read further and not changed, and no workflow was added (Q80).** **Toolkit 0.1.0-preview.11 (2026-12-03): still red, for one cause. 628 cases; in 15 runs between 3 and 6 conformance cases failed, all on D25 (section 16.3, Q65). The run is not the same from one time to the next.** **D25 fixed (2026-12-03): the default run is green. 686 cases, 0 failed, in each of 15 runs. Six conformance cases are switched off by an option and counted as passed, two of them pending a decision (Q67), so green says less than it seems to (section 16.7).** |
| Q75 | Toolkit 0.1.0-preview.10: the plugin now shows `""` as the default of `ApiKey` and `BearerToken` through the toolkit's annotation default, as the owner asked (Q58), and the conformance case `Annotations_have_unique_names_descriptions_and_hidden_secrets` fails on exactly that (`Assert.Null() Failure … Actual: ""`): the suite still expects a hidden setting to have no default. It passed before only because the suite reads the base class's method and the `""` was put back by the plugin's own wrapper, which it did not see. The Gateway is shown the same as ever. Is the suite to accept a default a plugin sets for display (toolkit), or is `""` to become null after all (then the M2 and run 7 annotation tests change, Q58)? Until decided the case stays failing; putting the wrapper back would hide it, not fix it. **Settled by toolkit 0.1.0-preview.11 (2026-12-03): the case passes with the plugin unchanged; the two secrets still show `""`.** |
| Q76 | Stage M7: the schema built into `caplugin-manifest` 0.1.0-preview.10 refuses `"integration_type": "anyca-plugin"` (it lists `caplugin` and not `anyca-plugin`). Keyfactor's published schema, read on 2026-12-03 at both `https://keyfactor.github.io/integration-manifest-schema.json` (the one this manifest names) and `…/v2/integration-manifest-schema.json`, lists `anyca-plugin` and not `caplugin`. The integration type is hand-kept and was not changed; the tool is given a copy of the published schema instead (`tools/integration-manifest-schema.json`, `--schema`). Is the tool's built-in schema to be corrected (toolkit)? Who refreshes the copy in this repository when Keyfactor changes the schema? **Settled by toolkit 0.1.0-preview.11 (2026-12-03): the built-in schema accepts `anyca-plugin` and this manifest. `--schema` and `tools/integration-manifest-schema.json` are gone. The built-in copy is a snapshot the toolkit ships; it was not compared with the published schema, and it changes only with the tool's version.** |
| Q77 | Stage M7: the tool's `--docsource` writes `docsource/configuration.md` as a whole, and in this repository that file is the hand-written input from which Keyfactor's doctool builds the README (overview, requirements, gateway registration, the template tables). The generated reference is therefore written to `docsource/reference/configuration.md`, and the README is left to doctool, which builds its CA Connection list from the manifest. Does doctool show anything from `docsource/reference/`? It was not run here. Should the reference appear in the README, for example through the tool's marker blocks placed in `docsource/configuration.md` (the tool can fill a block in any Markdown file given as `--readme`; the block starts with a second-level heading, and what doctool does with a heading it does not know was not tried)? Until doctool runs, `README.md` still lists five settings with the old descriptions. **Toolkit 0.1.0-preview.11 (2026-12-03): the tool has `--reference <file>` for a repository whose `docsource/configuration.md` is written by hand, and the target uses it for `docsource/reference/configuration.md`. What doctool does with that file is still not known.** |
| Q78 | Stage M7: the generated configuration reference does not show what the Gateway shows where the plugin overrides it: `Enabled` is listed as `Bool` (the Gateway is shown `String`), `SyncFilterDays` with default `0` (the Gateway is shown `5`, and 5 is what applies), `Term` as `String` (the Gateway is shown `Number`). The descriptions are right. Is the reference to follow `AnnotationType` and `AnnotationDefault` (toolkit)? Until then the table in `docsource/reference/configuration.md` is wrong on those three cells. **Settled by toolkit 0.1.0-preview.11 (2026-12-03): the generated reference shows `Enabled` as String, `SyncFilterDays` with default 5 and `Term` as Number. The two secrets are still listed with the default `(secret)`.** |
| Q79 | Stage M7: `tools/ci-checks.sh` fails on two checks (section 17.5). (a) "private key material": `CertificateChainTests.cs` (line 228) holds the header and footer lines of a PEM private key block around the four letters `AAAA`, as an input for the certificate parser; it is not a key. (b) "email addresses that are not documentation or test domains": an address at a made-up domain in the description of the template parameter `CN DCV Email` (shown by the Gateway, pinned by tests, and so in the manifest, the README and the generated reference), an address at another domain in `CHANGELOG.md` (inside the old parameter name) and in this document, and one at a third domain in two tests. None can be put right without changing a text the Gateway shows, a test input or the change log, so nothing was changed. Is the description to use `admin@example.com` (a behaviour change of the kind decided in stage M2), are the tests to be given another domain and another way to write the key block, or is the check to be told of these places (toolkit: it has no allow-list)? **Answered 2026-12-03 (owner; toolkit 0.1.0-preview.11). (a) The check now reads `tools/ci-checks.allow`; it has one entry, approved by the owner, for that line of `CertificateChainTests.cs`. (b) Every such address was changed: the description now says `admin@example.com` (section 14, Decided), the change log and this document write the old parameter name with `admin@example.com`, and the two tests use `admin@other.test`. `README.md` still has the old description on one line until doctool writes it again, and the check fails on that line until then (section 17.5).** **Corrected 2026-12-03 (owner): the old parameter name is history, not an example address. The change log and this document (section 3, Q17) give it as it shipped again, and `tools/ci-checks.allow` has an entry for each of the two files, three entries in all. The description and the two tests keep their new addresses.** |
| Q80 | Stage M7: the toolkit's template runs its checks from a workflow (`.github/workflows/ci.yml`: the repository checks, a build with `-p:AnycaManifest=check`, the tests with coverage and a 70 % coverage threshold; also `codeql.yml`, `release-integrity.yml` and `dependabot.yml`). None was added: the repository checks fail (Q79) and the tests fail (Q74), so the workflow would be red on every pull request; it installs .NET 8 only, and this plugin also builds net10.0; and it uses the `V2BUILDTOKEN` secret for the package feed, which is the owner's to grant. The checks are in `tools/` and are run by hand. Is a workflow wanted, with which of its steps, and is it to be allowed to fail? |
| Q81 | Stage M7: `compatibility.json`, as the tool defines it, holds three things: `minimum_gateway_version` (required), `target_frameworks` and `supported_command_versions`. It has no place for the toolkit version, for the Gateway SDK versions (Keyfactor.AnyGateway.IAnyCAPlugin 3.3.0, Keyfactor.PKI 8.3.1; both are in `Directory.Packages.props` only) or for saying that a version was not verified. The tool ignores a field it does not know (tried), so such fields could be added, unchecked. `supported_command_versions` is left empty ("not stated"). Is that enough, or is the format to grow (toolkit)? |
| Q82 | Stage M7: without `--name` the tool writes the plugin into `manifest.json` as `CSCGlobal` (the assembly name without `CAPlugin`); the file has always said `CSCGlobalCAPlugin`. The old name is kept with `--name CSCGlobalCAPlugin`. Does the Gateway use that key for anything an existing installation depends on? Not checked; kept because it costs nothing. **Settled for the tool by toolkit 0.1.0-preview.11 (2026-12-03): without `--name` it keeps the name an existing `manifest.json` uses and says so; `--name` was dropped and the file is unchanged. What the Gateway does with the key is still not checked.** |
| Q83 | Stage M7: the change log entry is headed `Unreleased`. Which version is this release (the dropped `net6.0` and the raised Gateway SDK are breaking), and are the items the entry leaves out, because section 14 has them as Proposed, to be decided before it? |

---

## 16. Stage M6: the conformance suite

Done 2026-12-03 on toolkit 0.1.0-preview.9. **The current version is 0.1.0-preview.11**, and sections 16.1 to
16.3 say what is so now: the suite's options are set, and the result of today stands first in 16.3, before
the result of stage M6. (At preview.10, in between, case 2 failed and case 26 began to pass; section 17.5.) Sections 16.4 to
16.7 are the findings of stage M6 as they were written, with a note where preview.11 settles one.
**Since 2026-12-03 defect D25 is fixed (section 14, Decided): no conformance case fails, and that result stands
first in 16.3.** The suite's options were not changed for it and the fake CA was not made more lenient.
**No production code changed and no seam was added**: everything
below is in the test project. No existing test was changed. Nothing was fixed in the plugin, because no failure
has a fix that section 14 records as Decided, and no failure is caused by the fake CA.

### 16.1 What was added

| File | What it is |
|---|---|
| `Directory.Packages.props`, `cscglobal-caplugin.Tests/CSCGlobalCAPlugin.Tests.csproj` | The two test packages (section 14) |
| `cscglobal-caplugin.Tests/Conformance/CscGlobalConformanceTests.cs` | `CscGlobalConformanceTests : PluginConformanceTests<CscGlobalConfig>`, and `ConformancePlugin`, the plugin class with a logger and a network supplied |
| `cscglobal-caplugin.Tests/Conformance/FakeCscGlobalCa.cs` | The fake CSC Global CA |
| `cscglobal-caplugin.Tests/Conformance/ConformanceLogging.cs` | Routes what the client and `RequestManager` log to the logger of the test that built them |
| `cscglobal-caplugin.Tests/Conformance/FakeCscGlobalCaTests.cs` | 10 cases (11 since preview.11, 19 since D25 was fixed) of the repository's own that prove the fake CA and its wiring through `IAnyCAPlugin` |

What the suite is given: `CreatePlugin` (a `ConformancePlugin`), `ValidConfig` (`CscGlobalUrl`
`https://csc-global.conformance.test`, `ApiKey`, `BearerToken`), `SecretValues` (the two credentials),
`IntegrationManifestPath` (the `integration-manifest.json` at the root of the repository) and `MatrixReportPath`
(`conformance-matrix.md` in the build output, which git ignores). `SupportsRevocation` and
`MatrixRevocationReasons` are left at the suite's defaults. At stage M6 every other option was at its default
too.

Since toolkit 0.1.0-preview.11 the suite has options for what a plugin does by design, and they are set, each
with a comment that names the row or question it rests on. No case is skipped or edited; an option is the
suite's own way to be told.

| Option | Value | What in this document it rests on |
|---|---|---|
| `IssuesAtEnrollment` | false | Section 6.6: CSC always answers a new order pending, with a UUID and no certificate |
| `CompleteIssuanceAsync(caRequestId)` | Calls `FakeCscGlobalCa.Issue` for that order | The same. The fake CA of the suite leaves an order `Pending` until then (`IssueAtOnce` false) |
| `InvalidSetting` | null | The plugin binds leniently (Decided in M2 and M5) and has no required setting (D8, D9; Q68) |
| `UnknownRecordId` | `ffffffff-ffff-4fff-8fff-ffffffffffff` | Section 5: a request id is the order's 36-character UUID. The fake CA makes random ones and never this one |
| `ReportsUnknownRecordAsBusinessError` | false | Decided, Q34: the original exception reaches the Gateway |
| `AppendsEnrollSummary` | false | Decided, Q48 |
| `MatrixEnrollsWithoutProduct` | false | Decided, Q51 |
| `MatrixRenewsAndReissues` | false | Decided, Q52 |
| `RefusesWeakKeys` | false | **Proposed, not decided**: the empty key policy ("not adopted in M5 run 5") |
| `UsesRevocationGuard` | false | **Proposed, not decided**: `GuardRevocations` off ("not adopted in M5 run 3") |

**The last two switch a case off pending the owner's decision on those Proposed rows (Q67). Those two cases
are not passed.** They were set so that the suite reflects what the plugin does today; if either behaviour is
adopted, its option goes back to the default and the case runs.

### 16.2 The fake CA and how it is wired

The fake CA is an HTTP handler (the toolkit's `ScriptedHandler`) that answers the seven calls `CscGlobalClient`
makes, and signs with the toolkit's `FakeCa` (an issuing key made in memory for each test; no real credential or
key is involved). The two credentials are random text made for each test instance.

Wiring, with seams that were already there: `ConformancePlugin` derives from `CSCGlobalCAPlugin`, overrides
`CreateLogger` only, and sets the internal `ClientFactory` to
`config => new CscGlobalClient(config, ca.Handler, noWait)` (the internal constructor the client's own tests use;
`noWait` leaves out the wait between the attempts of a GET). So the released plugin class, its hooks, its
`RequestManager` and the real client build every request and read every response; only the socket is replaced.

| Call | What the fake CA does |
|---|---|
| any | 401 unless `Authorization: Bearer {token}` and `apikey: {key}` are both the instance's; 404 for another path; 405 for another method |
| `POST /dbs/api/v2/tls/registration` | Reads the JSON body, decodes `csr` from base64, adds a header and footer if the text has none, signs it, stores the order, answers `result` with `status.code` `SUBMITTED` and a new UUID. 400 `{code, description, value}` for a `certificateType` outside 0 to 9 or a CSR it cannot read |
| `POST …/renewal`, `POST …/reissue` | The same, for a known UUID, with a new UUID for the new order; 400 for an unknown one |
| `GET …/certificate/{uuid}` | The record, with `certificate` = base64 of the leaf and the root as PEM when issued; 404 for an unknown UUID |
| `GET …/certificate?filter=…` | `meta.numResults` and `results` for `status=in=(…)` and the optional `effectiveDate=ge=yyyy/MM/dd`; 400 for another filter |
| `PUT …/revoke/{uuid}` | Marks the order and the certificate revoked, answers `revokeSuccess`; 400 for an unknown UUID, an order not issued, or one already revoked |
| `GET /dbs/api/v2/admin/customfields` | The list a test sets (empty by default) |

Two switches for tests: `IssueAtOnce` (default true; false leaves an order `Pending` without a certificate) and
`RepairsBrokenCsrText` (default false: a CSR whose text is not valid PEM is refused, which is how D25 showed
until it was fixed; the suite never set it, and one case of `FakeCscGlobalCaTests` still sets it on a second
fake CA beside the strict one).
Since preview.11 also `Issue(uuid)`, which makes a `Pending` order `ACTIVE` so that its certificate is shown; it
stands for the validation the real CA waits for, is no call of the API, and throws for a UUID the fake CA does
not have. The conformance suite's fake CA runs with `IssueAtOnce` false; `FakeCscGlobalCaTests` keeps the
default, so none of its earlier cases changed, and has one new case for `Issue`.
Paths, methods, headers, field names and the shape of the 400 body are the ones the client and the earlier tests
show. Everything else is made up and is listed in the class remarks and in Q73.

`CscGlobalClient` and `RequestManager` take their loggers from the static `Keyfactor.Logging.LogHandler` when
they are constructed, so the logger the suite hands the plugin does not reach them. `ConformanceLogging` installs
itself once as `LogHandler.Factory` and hands out the logger of the capture the constructing thread is in, and a
logger that writes nothing otherwise, which is what the default factory does. Without it the suite's secret check
would not see the client's lines.

### 16.3 Result

#### Now: D25 fixed (2026-12-03), toolkit 0.1.0-preview.11, the same options

27 conformance cases. **21 pass for real, 6 are switched off by an option, none fails.** The runner has no skip,
so `dotnet test` reports 27 passed; with the rest of the suite, 686 passed and 0 failed. The same in each of
15 runs of the whole suite (`dotnet test -c Release --no-build` after one build). No option was changed, and
the suite's fake CA still repairs nothing (`RepairsBrokenCsrText` false).

| # | Conformance case | Now | By which option, or why |
|---|---|---|---|
| 1 to 13 | As in the table below | Passed for real (7 and 8 as noted there) | Unchanged |
| 14 | `Enrollment_issues_a_parseable_certificate` | **Passed for real, every run** (15 of 15) | Failed in some runs on D25 before. The suite supplies its request as PEM; it now reaches the fake CA as well-formed PEM |
| 15 | `Record_lookup_follows_the_certificate_through_revocation` | **Passed for real, every run** | As 14 |
| 16 | `Revocation_is_audited_with_an_attempt_and_an_outcome` | **Passed for real, every run** | As 14 |
| 17 | `Synchronization_emits_issued_certificates_and_finishes` | **Passed for real, every run** | As 14 |
| 18 | `Secrets_never_appear_in_logs` | **Passed for real, every run** | As 14. It reaches its secret check in every run now |
| 19 | `Results_carry_a_flow_summary_on_success_and_on_failure` | Switched off | `AppendsEnrollSummary` false (Decided, Q48) |
| 20 | `Weak_keys_are_refused_before_the_CA_is_called` | **Switched off, pending a decision; not passed** | `RefusesWeakKeys` false (Q67) |
| 21 | `Revoking_a_record_the_ca_does_not_know_is_refused_and_revoking_twice_succeeds` | **Switched off, pending a decision; not passed** | `UsesRevocationGuard` false (Q67) |
| 22 | `Unknown_record_is_a_business_error` | Passed for real, with the expectation the option gives | Unchanged |
| 23 to 25 | The three invalid-configuration cases | Switched off | `InvalidSetting` null |
| 26 | `The_integration_manifest_lists_exactly_the_settings_the_plugin_declares` | Passed for real | Unchanged |
| 27 | `The_end_to_end_matrix_has_no_failures` | **Passed for real, every run** | Failed in every run on D25 before |

The end-to-end matrix has 8 rows: 8 passed, 0 failed, 0 not supported.

| Matrix row | Outcome | Detail |
|---|---|---|
| Enroll without SANs | Passed | "Accepted as pending (…) and then issued by the CA." |
| Enroll with several SANs | Passed | The same. Failed on D25 before |
| Revoke, five reasons | Passed (5) | "Revoked …; the CA reports it revoked." Failed on D25 before |
| Inventory count | Passed | "Synchronization returned 7 record(s), including all 7 issued by this run." |
| Enroll with the default product | Left out | `MatrixEnrollsWithoutProduct` false (Decided, Q51) |
| Renewal, Reissue | Left out | `MatrixRenewsAndReissues` false (Decided, Q52) |

No case fails, so there is none to explain. What a green run does not show: the six cases that are switched
off check nothing, two of them only until Q67 is decided; and the fake CA's reading of the `csr` text is made
up, so this says nothing about what CSC accepts (Q65, Q73).

#### Before D25 was fixed: toolkit 0.1.0-preview.11, options set (2026-12-03)

27 conformance cases. **15 pass for real, 6 are switched off by an option, 6 fail or can fail, all 6 because of
D25.** The runner has no skip, so a case that is switched off returns at once and is counted as passed; `dotnet
test` therefore reports between 21 and 24 passed and between 3 and 6 failed, and the number differs from run to
run. Measured over 15 runs of the suite; the matrix alone over 12 more.

"Passed for real" means the case ran against the plugin and its assertions held. "Switched off" means the
option makes the case return without checking anything, or leaves the row out of the matrix.

| # | Conformance case | Now | By which option, or why |
|---|---|---|---|
| 1 | `A_cancelled_operation_throws_cancellation…` | Passed for real | |
| 2 | `Annotations_have_unique_names_descriptions_and_hidden_secrets` | Passed for real | Failed at preview.10 only (Q75); the plugin did not change |
| 3 | `Connection_validation_works_on_a_plugin_that_was_never_configured` | Passed for real | |
| 4 | `Disabled_plugin_pings_and_refuses_enrollment_with_a_clear_message` | Passed for real | |
| 5 | `Garbage_request_fails_with_a_readable_message` | Passed for real | |
| 6 | `Generated_documentation_names_every_setting_and_never_a_secret_default` | Passed for real | |
| 7 | `Invalid_configuration_reports_every_problem_at_once` | Passed | It passed with every option at its default too. Whether `InvalidSetting` null also makes this case return at once is not documented and was not found out |
| 8 | `Operations_a_plugin_does_not_declare_fail_with_a_capability_error` | Passed (N/A: every capability is declared) | |
| 9 | `Operations_before_configuration_fail_with_a_configuration_error_not_a_crash` | Passed for real | |
| 10 | `Ping_succeeds_against_the_backend` | Passed for real | |
| 11 | `Product_ids_are_unique_and_every_product_validates` | Passed for real | |
| 12 | `Renewal_and_reissue_are_either_implemented_or_refused_never_sent_as_a_new_order` | Passed for real | Both are refused, as at M6 |
| 13 | `Unknown_product_is_rejected_by_name` | Passed for real | |
| 14 | `Enrollment_issues_a_parseable_certificate` | **Fails in some runs** (11 of 15) | Runs for real since `IssuesAtEnrollment` false: pending answer, `CompleteIssuanceAsync`, certificate read back. Fails when D25 breaks the request it sends: `Enrollment did not issue: … The certificate request could not be read.` Passes otherwise |
| 15 | `Record_lookup_follows_the_certificate_through_revocation` | **Fails in some runs** (11 of 15) | As 14 |
| 16 | `Revocation_is_audited_with_an_attempt_and_an_outcome` | **Fails in some runs** (10 of 15) | As 14 |
| 17 | `Synchronization_emits_issued_certificates_and_finishes` | **Fails in some runs** (11 of 15) | As 14 |
| 18 | `Secrets_never_appear_in_logs` | **Fails in most runs** (14 of 15) | As 14, at its enrollment, before the secret check. In the one run where its requests were intact it reached the check and passed |
| 19 | `Results_carry_a_flow_summary_on_success_and_on_failure` | Switched off | `AppendsEnrollSummary` false (Decided, Q48). That the case then checks nothing is concluded from its behaviour (it never failed while the enrolling cases did); the documentation does not say |
| 20 | `Weak_keys_are_refused_before_the_CA_is_called` | **Switched off, pending a decision; not passed** | `RefusesWeakKeys` false. The empty key policy is Proposed (Q67) |
| 21 | `Revoking_a_record_the_ca_does_not_know_is_refused_and_revoking_twice_succeeds` | **Switched off, pending a decision; not passed** | `UsesRevocationGuard` false. `GuardRevocations` off is Proposed (Q67) |
| 22 | `Unknown_record_is_a_business_error` | Passed for real, with the expectation the option gives | `UnknownRecordId` and `ReportsUnknownRecordAsBusinessError` false (Decided, Q34): the lookup must still fail, and it fails with the client's exception for the fake CA's 404 (the 404 is made up, Q73) |
| 23 | `Configuring_again_replaces_the_configuration_and_a_bad_one_disables_use_until_fixed` | Switched off | `InvalidSetting` null (lenient binding, no required setting) |
| 24 | `Operations_on_an_invalid_configuration_throw_a_configuration_error` | Switched off | As 23 |
| 25 | `Connection_validation_reports_a_bad_value_and_leaves_the_plugin_unchanged` | Switched off | As 23 |
| 26 | `The_integration_manifest_lists_exactly_the_settings_the_plugin_declares` | Passed for real | Since stage M7 |
| 27 | `The_end_to_end_matrix_has_no_failures` | **Fails in every run** (27 of 27) | D25, see the matrix |

The end-to-end matrix now has 8 rows: 2 passed, 6 failed, 0 not supported, the same in each of 12 runs.

| Matrix row | Outcome | Why |
|---|---|---|
| Enroll without SANs | Passed | "Accepted as pending (…) and then issued by the CA." |
| Inventory count | Passed | |
| Enroll with several SANs | Failed, every run | D25: `The certificate request could not be read.` |
| Revoke, five reasons | Failed (5), every run | D25: `Could not issue a certificate to revoke: … The certificate request could not be read.` |
| Enroll with the default product | Left out | `MatrixEnrollsWithoutProduct` false (Decided, Q51) |
| Renewal, Reissue | Left out | `MatrixRenewsAndReissues` false (Decided, Q52) |

**D25 is the only cause left.** Shown by a temporary variant, removed again: with the suite's fake CA set to
repair a broken request text (`RepairsBrokenCsrText`), all 27 cases passed in each of 8 runs, the secret check
and all 8 matrix rows included. D25 was not fixed (Q65). The single cases send a request whose length differs
from run to run, so each fails or passes on its own; the matrix rows that fail did so every time. The share of
broken requests here is higher than the "about half" measured at M6 with other requests; why was not looked
into.

#### At stage M6: toolkit 0.1.0-preview.9, every option at its default

27 conformance cases: **13 passed, 14 failed, none skipped**. The suite has no skip: a case that does not apply
returns at once and is counted as passed (marked N/A below). Only the matrix has a "not supported" outcome. The
set of failing cases was the same in every run; the message of the cases that stop at enrollment alternates
between `did not issue: Order Successfully Created…` and `…The certificate request could not be read.`, because
the suite's CSR differs in length from run to run and D25 breaks some lengths.

Cause classes: (i) plugin behaviour recorded in this baseline; (ii) an M5 switch that keeps old behaviour; (iii)
a limit of the fake CA; (iv) a problem of the toolkit or the suite.

| # | Conformance case | Result | Cause |
|---|---|---|---|
| 1 | `A_cancelled_operation_throws_cancellation…` | Passed | |
| 2 | `Annotations_have_unique_names_descriptions_and_hidden_secrets` | Passed | |
| 3 | `Connection_validation_works_on_a_plugin_that_was_never_configured` | Passed | |
| 4 | `Disabled_plugin_pings_and_refuses_enrollment_with_a_clear_message` | Passed | |
| 5 | `Garbage_request_fails_with_a_readable_message` | Passed | |
| 6 | `Generated_documentation_names_every_setting_and_never_a_secret_default` | Passed | |
| 7 | `Invalid_configuration_reports_every_problem_at_once` | Passed | |
| 8 | `Operations_a_plugin_does_not_declare_fail_with_a_capability_error` | Passed (N/A: every capability is declared) | |
| 9 | `Operations_before_configuration_fail_with_a_configuration_error_not_a_crash` | Passed | |
| 10 | `Ping_succeeds_against_the_backend` | Passed | |
| 11 | `Product_ids_are_unique_and_every_product_validates` | Passed | |
| 12 | `Renewal_and_reissue_are_either_implemented_or_refused_never_sent_as_a_new_order` | Passed (both are refused: FAILED `Unhandled enrollment type`; `RenewOrReissue` without a prior serial number is refused) | |
| 13 | `Unknown_product_is_rejected_by_name` | Passed | |
| 14 | `Enrollment_issues_a_parseable_certificate` | **Failed** | (i) section 6.6: pending by design; (iv) no option for a CA that issues later; (i) D25 for some CSR lengths |
| 15 | `Record_lookup_follows_the_certificate_through_revocation` | **Failed** | As 14: stops at its enrollment |
| 16 | `Revocation_is_audited_with_an_attempt_and_an_outcome` | **Failed** | As 14 |
| 17 | `Synchronization_emits_issued_certificates_and_finishes` | **Failed** | As 14 |
| 18 | `Secrets_never_appear_in_logs` | **Failed** | As 14; the secret check itself is never reached |
| 19 | `Results_carry_a_flow_summary_on_success_and_on_failure` | **Failed** | As 14, and behind it (ii) `AppendEnrollSummary` off, Decided (Q48) |
| 20 | `Weak_keys_are_refused_before_the_CA_is_called` | **Failed** | (ii) empty key policy, Proposed ("not adopted in M5 run 5") |
| 21 | `Revoking_a_record_the_ca_does_not_know_is_refused_and_revoking_twice_succeeds` | **Failed** | (i) `ArgumentException` for a 35-character id, Decided (Q34); (ii) `GuardRevocations` off, Proposed ("not adopted in M5 run 3") |
| 22 | `Unknown_record_is_a_business_error` | **Failed** | (i) Decided (Q34); for a 36-character id, Proposed ("not adopted in M5 run 2", Q37) |
| 23 | `Configuring_again_replaces_the_configuration_and_a_bad_one_disables_use_until_fixed` | **Failed** | (ii) shared settings removed ("not adopted in M2", Proposed); (i) D8, D9; (iv) the bad value is fixed to `PageSize` |
| 24 | `Operations_on_an_invalid_configuration_throw_a_configuration_error` | **Failed** | As 23 |
| 25 | `Connection_validation_reports_a_bad_value_and_leaves_the_plugin_unchanged` | **Failed** | As 23 |
| 26 | `The_integration_manifest_lists_exactly_the_settings_the_plugin_declares` | **Failed** | (i) D35 |
| 27 | `The_end_to_end_matrix_has_no_failures` | **Failed** | See the matrix below |

The end-to-end matrix (written to `conformance-matrix.md` in the build output): 2 passed, 9 failed, 0 not
supported.

| Matrix row | Outcome | Why |
|---|---|---|
| Enroll without SANs | Passed | "Accepted as pending" |
| Inventory | Passed | |
| Enroll with several SANs | Failed | (i) D25: the CSR text is broken; passes on a fake CA that repairs it |
| Enroll with the default product | Failed | (i) refused, `carries no product information…`, Decided (Q51); (iv) cannot be turned off |
| Renewal, Reissue | Failed (2) | (i) D15, `Unhandled enrollment type`, Decided (Q52); "not supported" if the two capabilities were not declared (Proposed, "not adopted in M5 run 6") |
| Revoke, five reasons | Failed (5) | `Could not issue a certificate to revoke`: D25, then the pending answer as in case 14 |

### 16.4 What stands behind the first failure

Measured with temporary variants of the test plugin and of the fake CA, which were removed again; no variant is
in the repository and none changed production code. They show what a case would do if its first obstacle were
gone, so that a decision is not taken on the first message alone.

| Variant | Effect |
|---|---|
| Fake CA that repairs a broken CSR text | The same cases fail; only the alternating message and the matrix row "several SANs" change |
| `RefusesWeakKeys` and `UsesRevocationGuard` set to false | Cases 20 and 21 are not run and are counted as passed |
| Strict settings binding in place of the lenient one | No change to cases 23 to 25 |
| Enrollment made to answer Issued with the certificate, on the repairing fake CA | Cases 14 to 18 pass, the secret check included, with the client's and `RequestManager`'s lines captured; case 19 fails on the missing `operation=enroll` and passes with the summary on; the matrix keeps only the default product, Renewal and Reissue |
| All M5 switches at the toolkit's defaults, and issuing | Still failing: 21, 22, 23 to 25, 26 and the matrix (default product, Renewal, Reissue) |

### 16.5 Findings and the decision each needs

1. **The suite's cases need an issued certificate; the plugin answers pending** (cases 14 to 19, matrix
   "Revoke"). Recorded behaviour, not a defect. Decision: Q64 (a toolkit option, or accept the failures).
2. **D25 is real for PEM input** (case 14 intermittently, matrix "several SANs" and "Revoke"). About half of all
   request lengths are sent with a line break inside the footer. Pinned by
   `ARequestSuppliedAsPem_IsSentWithALineBreakInsideItsFooterForSomeLengths_AndOnlyARepairingCaReadsThose`.
   Decision: Q65, Q8.
3. **Unknown record** (cases 21, 22). Decision: Q66; it touches the Decided answer to Q34.
4. **Old-behaviour switches** (cases 20, 21). Decision: Q67.
5. **No required setting, no `PageSize`** (cases 23 to 25). Decision: Q68.
6. **Default product** (matrix). Decision: Q69; it touches the Decided answer to Q51.
7. **Explicit Renew and Reissue** (matrix). Decision: Q70; it touches the Decided answer to Q52.
8. **No summary in the result message** (case 19). Decision: Q71; it touches the Decided answer to Q48.
9. **Manifest** (case 26). Decision: Q72; expected to close in stage M7.
10. **The default test run is red.** Decision: Q74.

The secret check (case 18) does not reach its assertion. In the variant where it does it passes, and
`WhatTheClientAndTheRequestManagerLog_ReachesTheLoggerGivenToThePlugin_WithoutTheCredentials` asserts the same
for the released behaviour on the paths it runs. That is not a proof for every path.

Since toolkit 0.1.0-preview.11 (2026-12-03): findings 1, 3, 5, 6, 7, 8 and 9 no longer fail a case (Q64, Q66,
Q68 to Q72, each answered in section 15). Finding 4 is not decided: its two cases are switched off, not passed
(Q67). Finding 2 (D25) is what still fails cases, and finding 10 stands because of it (Q65, Q74). The secret
check (case 18) now reaches its assertion whenever D25 leaves its requests intact, and passed each time it did:
once in 15 runs as released, and in 8 of 8 runs on the repairing fake CA.

Since D25 was fixed (2026-12-03; section 14, Decided, Q65): finding 2 is closed. The test that pinned it is now
`ARequestSuppliedAsPem_IsSentAsWellFormedPemForEveryLength_AndAStrictCaReadsEachOne` (section 11). Finding 10
no longer stands: the default test run is green (Q74). The secret check (case 18) reaches its assertion and
passes in every run, on the fake CA that repairs nothing. Finding 4 is as it was (Q67).

### 16.6 What the suite does not exercise

It drives the toolkit's core class (`Configure`, the core operations), not `IAnyCAPlugin`. Not reached: the
Gateway's `Initialize` and its handling of null arguments and of the supplied names (D34); the plugin's
`GetCAConnectorAnnotations` wrapper (Q58); the mapping to the Gateway's status numbers; renewal and reissue
through `RenewOrReissue` with a prior serial number (there is no certificate reader); pending orders and domain
validation; custom fields. The earlier tests and `FakeCscGlobalCaTests` cover part of these.

### 16.7 Toolkit and suite gaps

- The XML documentation of the conformance and testing packages has no text for any case, for
  `SupportsRevocation`, for the `FakeCa` constructor (its argument is a common name, not a distinguished name) or
  what `Sign` throws, for `ScriptedHandler`, `RecordedRequest`, `CsrFactory`, `IssuedCertificate` or
  `ListLogger.Contains`, and it carries no signatures or parameter names. **Signatures were therefore read from
  the metadata of the package assemblies (reflection over names and types)**; no toolkit source and no method
  body was read. The README inside the packages points to documents that are not shipped.
- A case that does not apply cannot be told from one that passed.
- The cases require Issued where the matrix accepts pending (Q64).
- The invalid-configuration cases are tied to `PageSize` and to a missing connection setting (Q68); the
  unknown-record id is fixed at 35 characters (Q66); the "default product" row cannot be turned off (Q69).
- The suite configures the core class, so a Gateway plugin's wrapper and certificate reader are outside it.
- The suite's expectations contradict four Decided rows of this plugin (Q34, Q48, Q51, Q52).
- The suite's CSR differs in length between runs, so a length-dependent defect shows as an alternating message.
- There is no helper for capturing loggers taken from the static `LogHandler`.
- `Testing.Gateway` was not in the package cache; it is on the feed at preview.9 (Q3).

Since toolkit 0.1.0-preview.11 (2026-12-03). Closed: the options for a CA that issues later, for the invalid
setting, for the unknown record id and its error, for the default product row, for the explicit renewal and
reissue rows and for the summary; the four Decided rows no longer contradict the suite. Still so:

- A case that is switched off, or does not apply, is counted as passed and cannot be told from one that passed.
  With six cases switched off here, the count `dotnet test` prints says less than it seems to.
- The XML documentation now has a text for each option, but still none for any case, so which cases an option
  touches is not written down: that `AppendsEnrollSummary` false switches case 19 off as a whole was concluded
  from its behaviour, and whether `InvalidSetting` null touches case 7 is not known. Signatures are still not in
  the documentation; the type of `InvalidSetting` (`KeyValuePair<string, object?>?`) was read from the
  assembly's metadata.
- The suite's CSR differs in length between runs, so D25 showed as cases that failed in some runs and not in
  others, until it was fixed (2026-12-03).
- The suite still drives the core class, not `IAnyCAPlugin`.

---

## 17. Stage M7: generated manifest, documentation and checks

Done 2026-12-03 on toolkit 0.1.0-preview.10. **The current version is 0.1.0-preview.11** (2026-12-03): what it
changed in the mechanism is in 17.1, in the reference in 17.3, in the checks and their results at the end of
17.5, and 17.6 is as things are now. No production code changed in this stage; the plugin's project file
gained one build target that does nothing in a plain build. (With preview.11 one description text in
`CscGlobalProductConfig.cs` changed, by the owner's decision; section 14.) Nothing was run against a real Gateway, the real CA,
Keyfactor's doctool or GitHub Actions.

### 17.1 The mechanism

Read from the packages only. `Keyfactor.CAPlugin.Toolkit.Manifest` is a .NET tool, `caplugin-manifest`. Its
package holds the program and an XML file that names its option types but not its command line; it prints no
usage text. The command line, the build target that runs it, the two scripts around that target, the repository
checks and the format of `compatibility.json` ship in `Keyfactor.CAPlugin.Toolkit.Templates` (the `dotnet new`
template), which no project references; it was fetched into the package folder to be read, not installed. The
template's README and AGENTS.md describe the intended use.

| Part | As the toolkit ships it | In this repository |
|---|---|---|
| The tool | `.config/dotnet-tools.json`, restored with `dotnet tool restore` | The same file, tool version 0.1.0-preview.11 (0.1.0-preview.10 in stage M7). Since preview.11 `dotnet tool run caplugin-manifest -- --help` prints the options |
| Generate and check | A target `AnycaManifest` in the plugin's project file, after `Build`, run when `-p:AnycaManifest=generate` or `=check` is given. It calls `dotnet tool run caplugin-manifest -- --assembly … --out … --docsource … --integration-manifest … --readme … --compatibility … --project … [--check]` | The same target in `cscglobal-caplugin/CSCGlobalCAPlugin.csproj`, with four differences listed below |
| Scripts | `tools/generate-manifests.sh` and `.ps1`: `dotnet tool restore`, then the build with `generate` (default) or `check` | Copied; the project path and the header comment changed |
| Repository checks | `tools/ci-checks.sh`: committed binaries; key files, private key text, credential-like strings and email addresses outside documentation domains; placeholder text in Markdown; vendored code without a declared licence; wording of a README section "Minimum permissions" (a warning); `compatibility.json` present | Copied byte for byte; since preview.11 the preview.11 template's file, again byte for byte. It reads `tools/ci-checks.allow`: one extended regular expression per line, matched against the whole `file:line:text` of a finding of the key, credential, email and placeholder checks. This repository's file has one entry, approved by the owner: the private-key header and footer around `AAAA` in `cscglobal-caplugin.Tests/CertificateChainTests.cs`, a parser input and not a key. The expression names that file and that text |
| Where the checks run | `.github/workflows/ci.yml` (with the tests and a coverage threshold from `tools/check-coverage.sh`), and `codeql.yml`, `release-integrity.yml`, `dependabot.yml` | **Nothing under `.github` was added or changed** (Q80). `check-coverage.sh` was not copied: it is the workflow's threshold, not a repository check |
| Compatibility | `compatibility.json`: `minimum_gateway_version`, `target_frameworks`, `supported_command_versions`. The tool writes `gateway_framework` in the integration manifest from the first and fails when the second differs from the project file | Added (17.4) |

What the tool owns: in `integration-manifest.json` the arrays `about.carest.ca_plugin_config`,
`about.carest.enrollment_config` and `about.carest.product_ids`, and `gateway_framework` when a compatibility file
is given; the whole of `manifest.json`; the whole of `configuration.md` in the folder given as `--docsource`; the
text between the markers `<!-- caplugin-config:begin -->` / `:end` and `<!-- caplugin-compat:begin -->` / `:end`
in the file given as `--readme`. It reads the plugin class, the settings class, the product settings class and the
product ids from the built assembly (the product ids came out as the plugin's `ProductIds` gives them; how the
tool reads them is not documented).
It validates the whole integration manifest against a JSON schema. It writes nothing when a check fails.

The four differences from the template's target, each because this repository was not made from the template:

1. `--name CSCGlobalCAPlugin`. The tool's default name in `manifest.json` is the assembly name without
   `CAPlugin`, which would have changed the key from `CSCGlobalCAPlugin` to `CSCGlobal` (Q82).
2. `--schema tools/integration-manifest-schema.json`, a copy of Keyfactor's published schema fetched on
   2026-12-03 from the address the manifest names in `$schema`. The schema built into the tool refuses the
   integration type `anyca-plugin` (Q76).
3. `--docsource docsource/reference` in place of `docsource`. The tool replaces `configuration.md` in that folder
   as a whole, and `docsource/configuration.md` is the hand-written source of the README (17.3).
4. No `--readme`. `README.md` has no marker blocks and is written by doctool (17.3). The target also runs for the
   `net8.0` build only: the project builds two frameworks and the tool is a net8.0 program.

**Since toolkit 0.1.0-preview.11 (2026-12-03) two differences are left**, and the target's command line is
`--assembly … --out … --reference docsource/reference/configuration.md --integration-manifest … --compatibility …
--project … [--check]`:

- Difference 1 is gone. Without `--name` the tool keeps the name an existing `manifest.json` uses and says so
  (`note: manifest.json already names the plugin 'CSCGlobalCAPlugin'; keeping it.`). `manifest.json` did not change.
- Difference 2 is gone. The schema built into the tool accepts `anyca-plugin` and this manifest, and refuses a
  wrong integration type (tried on a copy outside the repository). `--schema` was dropped and
  `tools/integration-manifest-schema.json` deleted. The built-in schema is a snapshot that ships with the tool;
  it was not compared with the published one.
- Difference 3 is now `--reference docsource/reference/configuration.md`, the tool's own option for a repository
  whose `docsource/configuration.md` is written by hand, in place of `--docsource docsource/reference`. The
  file written is the same one.
- Difference 4 (no `--readme`, the `net8.0` build only) is unchanged.

Done by hand, because the tool could not go on otherwise: the first of the two `status` keys in
`integration-manifest.json` was deleted (the tool stops with `An item with the same key has already been added.
Key: status`); the four options above; the copy of the schema.

### 17.2 The integration manifest, old against new

Compared with `git diff -w` and read field by field. Everything not in this table is identical, including the
order of the top-level keys.

| Field | Old (hand-kept) | New (generated) | Owner |
|---|---|---|---|
| `$schema` | `https://keyfactor.github.io/integration-manifest-schema.json` | Same | Hand-kept |
| `integration_type`, `name`, `support_level`, `link_github`, `update_catalog`, `description`, `release_project`, `release_dir` | `anyca-plugin`, `CSCGlobal CAPlugin REST Gateway Plugin`, `kf-supported`, `true`, `true`, `CSCGlobal CAPlugin for the AnyCA REST Gateway framework`, `cscglobal-caplugin/CSCGlobalCAPlugin.csproj`, `cscglobal-caplugin/bin/Release` | Same | Hand-kept |
| `status` | Twice: `pilot`, then `production` | Once: `production`. **The `pilot` line was deleted by hand** | Hand-kept |
| `gateway_framework` | `24.2.0` | `24.2.0`, now written from `compatibility.json`. **Not verified; Q2** | Generated |
| `about.carest.ca_plugin_config`, names and order | `CscGlobalUrl`, `ApiKey`, `BearerToken`, `DefaultPageSize`, `SyncFilterDays` | `Enabled`, `CscGlobalUrl`, `ApiKey`, `BearerToken`, `DefaultPageSize`, `SyncFilterDays`, `RenewalWindowDays`. **Added: `Enabled`, `RenewalWindowDays` (D35).** The five others keep their order | Generated |
| …`CscGlobalUrl` description | `CSCGlobal API URL` | `Base address of the CSC Global API, for example https://apis.cscglobal.com. Give the scheme and host only: the plugin adds the /dbs/api/v2/... paths itself. CSC supplies the address together with the API key.` | Generated |
| …`ApiKey` description | `CSCGlobal API Key` | `API key issued by CSC Global for the account, sent as the 'apikey' header on every request. Replace it here when CSC issues a new key. Secret. Accepts the value itself (least preferred).` | Generated |
| …`BearerToken` description | `CSCGlobal Bearer Token` | `Bearer token issued by CSC Global for the account, sent as 'Authorization: Bearer <token>' on every request. The plugin does not refresh it: replace it here when it expires or is revoked. Secret. Accepts the value itself (least preferred).` | Generated |
| …`DefaultPageSize` description | `Default page size for use with the API. Default is 100` | `Not used: the plugin reads the certificate list in a single request. Kept so existing CA records still load; changing it has no effect.` | Generated |
| …`SyncFilterDays` description | `Number of days from today to filter certificates by expiration date during incremental sync.` | `Days to look back on an incremental synchronization: certificates whose effective date at CSC is within this many days before today are read. Whole number. Blank, 0 or a value that is not a whole number of 0 or more uses 5. A full synchronization ignores it.` | Generated |
| …`Enabled` description | (absent) | `Enables or disables the plugin. When false the CA record can be saved before credentials exist; Ping and Synchronize skip, Enroll and Revoke fail with a clear message.` (the toolkit's text for its shared setting) | Generated |
| …`RenewalWindowDays` description | (absent) | `Days before the end of the one-year CSC order within which a renew-or-reissue request is sent as a paid renewal; earlier than that it is sent as a free reissue under the same order. Whole number, 1 or more. A value that is not is ignored and 30 is used.` | Generated |
| `about.carest.enrollment_config` | Twelve entries | The same twelve names, order and descriptions, character for character | Generated |
| `about.carest.product_ids` | 17 names; the older names in the order Premium, EV, UC, Premium Wildcard, then the three Domain Validated | The same 17 names; the older names in the order Premium, Premium Wildcard, UC, EV, then the three Domain Validated, which is the order `GetProductIds` has always returned. **Places 12 to 14 differ** | Generated |
| Types, defaults, required and secret flags | Not in the manifest | Not in the manifest: the schema has `name` and `description` only for a setting | |
| Layout | Four spaces | Two spaces | Generated |

Nothing was dropped. `cscglobal-caplugin/manifest.json`: the same key, `assemblypath` and `TypeFullName`; only the
indentation changed (the old file began with three blanks).

### 17.3 The configuration reference and the README

`README.md` is written by Keyfactor's doctool in the release workflow (its last commit is `docs: auto-generate
README and documentation`). Comparing the three files shows where its parts come from: the overview,
requirements, gateway registration and template sections repeat `docsource/configuration.md`, the CA Connection
list repeats `ca_plugin_config` of the integration manifest, and the Compatibility sentence its
`gateway_framework`. Doctool itself was not read or run. The README has no marker blocks.

- `README.md` was **not edited**. Its CA Connection list will show the seven settings and the new descriptions
  after doctool's next run; until then it shows the five old ones.
- `docsource/configuration.md` was **not edited**. It stays hand-kept: letting the tool write it, as the template
  does, would have replaced the whole file with two tables and removed what doctool builds the README from.
- The generated configuration reference is `docsource/reference/configuration.md`: one table of the seven
  connection settings and one of the twelve template parameters, with type, required, default and description.
  Whether doctool shows it anywhere is not known (Q77).

Limits of the generated reference (Q78): it lists `Enabled` as `Bool`, `SyncFilterDays` with default `0` and
`Term` as `String`, where the Gateway is shown `String`, `5` and `Number`; it shows `(secret)` as the default of
the two secrets, where the Gateway is shown an empty text.

Since toolkit 0.1.0-preview.11 (2026-12-03) the generated reference shows `Enabled` as `String`, `SyncFilterDays`
with default `5` and `Term` as `Number`, as the Gateway is shown them. It still shows `(secret)` as the default
of the two secrets. The description of `CN DCV Email` in it, and in the integration manifest, now ends
`(e.g. admin@example.com)` (section 14, Decided). `README.md` was not edited and has the old text on that line
until doctool writes it again.

### 17.4 compatibility.json

```json
{
  "minimum_gateway_version": "24.2.0",
  "target_frameworks": ["net8.0", "net10.0"],
  "supported_command_versions": []
}
```

`minimum_gateway_version` is required by the tool and is written to `gateway_framework`; it repeats what the
manifest already said, so that the manifest does not change, and **is not a tested version** (Q2).
`target_frameworks` must equal the project file's, or the check fails (tried). `supported_command_versions` is
empty, which the tool renders as "Not stated". The format has no field for the toolkit version, for the Gateway
SDK versions (Keyfactor.AnyGateway.IAnyCAPlugin 3.3.0, Keyfactor.PKI 8.3.1) or for "not verified"; those are in
`Directory.Packages.props` and in this document (Q81). The tool warns, at every run: that its table of what each
Gateway release loads is provisional; that Gateway 24.2.0 does not load net10.0, so that build is for newer
Gateways; and that no Command version is stated.

### 17.5 The checks and their results

Run on 2026-12-03 on Windows (the shell scripts with Git Bash).

| Check | How | Result |
|---|---|---|
| Generator, first run | `tools/generate-manifests.sh` | Wrote `manifest.json`, `docsource/reference/configuration.md`, `integration-manifest.json`; exit 0 |
| Generator, second run | The same again | No file changed (hashes compared) |
| Manifest check | `tools/generate-manifests.sh check` (`dotnet build -p:AnycaManifest=check`) | **Passed**: "Manifests, configuration reference and compatibility text are up to date and valid." Also passes when the generated files have other line endings (tried, restored). Three warnings from the tool (17.4), shown by the build as `EXEC : warning`; they appear only when `AnycaManifest` is set |
| Schema validation | Part of the two above, against `tools/integration-manifest-schema.json` | Passed. Against the schema built into the tool: **fails** on `integration_type` (Q76) |
| Conformance case `The_integration_manifest_lists_exactly_the_settings_the_plugin_declares` | `dotnet test` | **Passes** (failed since stage M6 on D35) |
| Repository checks | `bash tools/ci-checks.sh` | **Failed**, exit 1, two findings, both left (Q79): "private key material found" (a parser input in `CertificateChainTests.cs`, not a key) and "email addresses that are not documentation or test domains" (an address at a made-up domain in a template parameter's description and where that is repeated; another in the change log and in this document; a third in two tests; all changed since, see "Since preview.11" below). Passed: no committed binaries, no key files, no credential-like strings, no placeholder text, no undeclared vendored code, `compatibility.json` present. The README has no "Minimum permissions" section, so that check finds nothing to read |
| Build | `dotnet build -c Release` | 0 errors. No warning in a file this stage or the move to preview.10 touched; the warnings are the nullable warnings of the existing code and NU1902/NU1903 (D48) |
| Tests | `dotnet test -c Release --no-build` | 627 cases, 613 passed, 14 failed |

The 14 failing cases are all conformance cases. Against the 14 of section 16.3: case 26 (the manifest) now
passes; case 2, `Annotations_have_unique_names_descriptions_and_hidden_secrets`, now fails, since toolkit
0.1.0-preview.10 and not because of this stage (section 14, Q75); cases 14 to 25 and 27 fail as before.

**Since toolkit 0.1.0-preview.11** (run on 2026-12-03 on Windows, the shell scripts with Git Bash):

| Check | How | Result |
|---|---|---|
| Restore | `dotnet restore --no-cache`, `dotnet tool restore` | Every toolkit package and the tool at 0.1.0-preview.11 |
| Generator, first run | `tools/generate-manifests.sh` | Wrote `docsource/reference/configuration.md` (three cells, 17.3, and the `CN DCV Email` description) and `integration-manifest.json` (that description only); `manifest.json` unchanged; exit 0 |
| Generator, second run | The same again | No file changed (hashes compared) |
| Manifest check | `tools/generate-manifests.sh check`, and `tools/generate-manifests.ps1 check` | **Passed**, exit 0, with the tool's three warnings as before |
| Schema validation | Part of the above, against the schema built into the tool | Passed |
| Repository checks | `bash tools/ci-checks.sh` | **Failed**, exit 1, **one finding**: `README.md` line 395, the old example address in the `CN DCV Email` description. The file is doctool's and was not edited; the finding goes when doctool writes the README from the integration manifest, which has the new text. No entry was added to the allow-list for it. The private-key finding is accepted by the one entry in `tools/ci-checks.allow` (without the file it is reported again, tried). Every other check passes |
| Build | `dotnet build -c Release` | 0 errors. No new warning; the warnings are the nullable warnings of the existing code and NU1902/NU1903 (D48) |
| Tests | `dotnet test -c Release --no-build` | 628 cases. Between 3 and 6 fail, all conformance cases and all on D25 (section 16.3); every other case passes |

**Since D25 was fixed** (2026-12-03, the same machine). The generator was not run: no setting, parameter or
description changed.

| Check | How | Result |
|---|---|---|
| Repository checks | `bash tools/ci-checks.sh` | **Failed**, exit 1, the same **one finding**: `README.md` line 395 (doctool's file, not edited). `tools/ci-checks.allow` has three entries: the one for `CertificateChainTests.cs`, and one each for `CHANGELOG.md` and this document, where the old name of a parameter is given as it shipped (section 3; Q79). |
| Build | `dotnet build -c Release` | 0 errors. No new warning: none in a file or a line this change touched; the warnings are the nullable warnings of the existing code and NU1902/NU1903 (D48) |
| Tests | `dotnet test -c Release --no-build`, 15 times | 686 cases, 0 failed, each time (section 11, section 16.3) |

### 17.6 Generated and hand-kept

| File | Kept how |
|---|---|
| `integration-manifest.json`: `about.carest` and `gateway_framework` | Generated. Change `CscGlobalConfig`, `CscGlobalProductConfig`, `ProductIds` or `compatibility.json`, then run `tools/generate-manifests.sh` |
| `integration-manifest.json`: every other field | By hand |
| `cscglobal-caplugin/manifest.json` | Generated |
| `docsource/reference/configuration.md` | Generated |
| `docsource/configuration.md` | By hand (doctool's source) |
| `README.md` | By doctool, in the release workflow |
| `compatibility.json`, `CHANGELOG.md` | By hand |
| `tools/integration-manifest-schema.json` | Deleted with preview.11: the tool's built-in schema is used (Q76) |
| `tools/ci-checks.sh`, `tools/generate-manifests.sh`, `tools/generate-manifests.ps1`, `.config/dotnet-tools.json` | From the toolkit's template; `ci-checks.sh` is the template's file unchanged |
| `tools/ci-checks.allow` | By hand. Each entry needs a person's approval and a comment line saying why; one entry today |

### 17.7 The change log

`CHANGELOG.md` has a new entry headed `Unreleased` (Q83) with the rows of section 14 that are Decided and that an
operator can notice, grouped as breaking, changed and fixed. Left out: every Proposed row, among them the two new
settings in the manifest and README, the log line changes, the refusal of plain http and the redirects; the
Decided rows marked "no longer a change"; and the Decided rows that change nothing an operator sees (the deleted
flow logger class, the toolkit versions passed through on the way). The stale second change log in
`cscglobal-caplugin/` (D39) was not touched.

### 17.8 Toolkit gaps met in this stage

- The Manifest package does not document the tool's command line, and the tool prints no usage; the options were
  taken from the template's project file, and `--name`, `--schema` and `--release-notes` from the names of the
  option type's properties (metadata only; no source and no method body was read).
- The mechanism (target, scripts, checks, compatibility format) ships only in the template, so a plugin that was
  not made from the template has to fetch the template package to find it. The migration prompt for this stage
  names none of it.
- The built-in schema and Keyfactor's published schema disagree on the integration type (Q76).
- The tool stops on a manifest with a repeated key instead of saying which line to fix.
- `--docsource` replaces a file that doctool repositories keep by hand; there is no marker form for it and no
  word about doctool (Q77). Without `--docsource` the tool writes `config-reference.md` next to `manifest.json`.
- The default plugin name differs from what an existing `manifest.json` says, without a warning (Q82).
- The generated reference ignores `AnnotationType` and `AnnotationDefault` (Q78).
- `compatibility.json` cannot carry the toolkit version, the Gateway SDK versions or a "not verified" mark (Q81).
- The conformance suite at preview.10 still expects no default on a secret, against the toolkit's own new
  annotation default; and the XML documentation of `AnnotationDefault` does not mention secrets (Q75).
- `ci-checks.sh` has no way to accept a known place (Q79), and the template's workflow installs .NET 8 only (Q80).
- The tool's three warnings are printed at every run and cannot be acknowledged. Whether a build that treats
  warnings as errors would stop on them was not tried.

Since toolkit 0.1.0-preview.11 (2026-12-03). Closed: the tool prints its command line with `--help`; the built-in
schema knows `anyca-plugin`; `--reference` writes the reference without touching `docsource/configuration.md`;
the name in an existing `manifest.json` is kept; the reference follows `AnnotationType` and `AnnotationDefault`;
the suite accepts the default on a secret; `ci-checks.sh` has an allow-list. Still so, or new:

- The mechanism still ships only in the template package, which no project references. For preview.11 it had
  to be fetched into the package folder again to get the new `ci-checks.sh`.
- The template has no example `tools/ci-checks.allow`; the format is described in a comment of `ci-checks.sh`
  only. An entry has to match the finding as grep prints it, so a `\n` in a C# string is matched as `\\n`.
- The allow-list cannot help with a generated file that lags behind its source: `README.md` keeps a flagged
  address until doctool runs, and the only ways to a green check before that are an entry nobody should want
  or a hand edit of a generated file.
- The reference still shows `(secret)` as a secret's default where the Gateway is shown `""`.
- The tool's three warnings, `compatibility.json` (Q81) and the template's workflow (Q80) are as before.

---

## 18. Stage M8: the independent review, and what was done about it

### 18.1 Review findings and what was done

An independent review of the branch (after stage M8) listed 16 findings. Status as of 2026-12-03, on toolkit
0.1.0-preview.12. "Fixed in this pass" means a change and a test in this repository; nothing here was run against a real
Gateway or a real CA.

| # | Finding | Status | What, and where |
|---|---|---|---|
| 1 | Live Proposed rows in section 14 | **Recorded and awaiting owner decision** | Not touched. Rows added in this pass that are Proposed: the six differences of finding 11. Every row that still says Proposed needs the owner; none was decided by this pass |
| 2 | An API key with a control character was sent | **Fixed in this pass** | Section 14, "API key with a line break…"; `CredentialHandlingTests` |
| 3 | The bearer token was repeated in the exception text of the old header parse | **Fixed in this pass** | Section 14, "Bearer token header built by `HeaderAuthenticator.Bearer`" and "Bearer token in exception text" (a token the old parse refused for a comma or a double quote is now sent: owner decision 2026-12-03, accept) |
| 4 | The Gateway versions the plugin claims to load on are not verified | **Not assessable without a real Gateway** | `compatibility.json`, the manifest's `gateway_framework` and the README were not touched; the generator still warns that the framework matrix is provisional |
| 5 | Red conformance suite and the secrets test | **Fixed before this pass; two cases still switched off for the owner** | The suite has passed since D25 was fixed (section 16.3): 27 cases, 21 pass for real and 6 are switched off by an option, two of them (`RefusesWeakKeys`, `UsesRevocationGuard`) pending the owner's decision on Q67. The conformance options were not changed. This pass added tests that no log line holds the key, the token or a password in the address, on the paths the suite does not drive |
| 6 | Tests removed or replaced | **Fixed in this pass (cover restored or the gap stated)** | Section 11, "Since the M8 review fixes": every removed name with its justification; the two D8 tests restored at the plugin; two plugin-output tests for the requester-facing summary. Two removed tests have no cover and say so (`Constructor_Null*` of the old logger, `Dispose_DoesNotThrow`) |
| 7 | The settings tests bypassed the production path | **Fixed in this pass** | `CscGlobalConfigTests` runs every case through `IAnyCAPlugin.Initialize`; flipping `LenientSettings` or `CaseSensitiveSettings` fails them (checked) |
| 8 | A password in the configured address was logged | **Fixed in this pass** | `Configuration loaded` by toolkit preview.12; the client's Debug line through `Redactor.Redact`; tested. The address given to the toolkit's HTTP client still carries the user information, as before |
| 9 | A call in flight when `Initialize` replaces the client surfaces as "timed out" | **Fixed in this pass in the plugin (wording only)** | The client notes the disposal and says what happened; when the call fails and how are unchanged. Section 14, "A call aborted by a change of the CA settings". A registration POST aborted this way may already have placed an order at CSC Global |
| 10 | The `AsyncLocal` bridge between the renew-or-reissue decision and the hook that acts on it is fragile | **Recorded; not changed** | `ResolveRenewOrReissueAsync` receives no request context and cannot hand a result to `RenewAsync`/`ReissueAsync`, so the plugin carries the decision in an `AsyncLocal`. A request whose hook runs outside that asynchronous flow fails with "The decision … did not reach the hook that acts on it. No order was sent to the CA." (no order on a guess), (no test drives that failure; `RenewOrReissue_TwoRequestsAtOnce_EachActsOnItsOwnDecision` covers two requests at once). A toolkit change is needed to remove it: the decision hook should get the `EnrollContext` and be able to return a value the next hook receives |
| 11 | Smaller differences not recorded | **Recorded, awaiting owner decision** | Six Proposed rows in section 14, dated 2026-12-03. Their old and new behaviour is the reviewer's, not measured again here |
| 12 | The CA's description of a 400 is not redacted in `StatusMessage` and the Error log (existing before the migration) | **Recorded; not changed; awaiting owner decision** | Confirmed in this pass: `RequestManager` writes the CA's `RegistrationError.Description` as it was sent into `StatusMessage` and into the Error line (`Enrollment failed: …`, `Renewal failed: …`, `Reissue failed: …`, `Revoke failed: …`), with no redaction. A change would alter the text the requester sees |
| 13 | The generated documentation did not match the annotations the Gateway is shown (fixed at preview.11) | **Verified in this pass** | `tools/generate-manifests.sh` run twice: no change to `docsource/reference/configuration.md`, `cscglobal-caplugin/manifest.json` or `integration-manifest.json`; `-p:AnycaManifest=check` passes. The reference lists the same type and default as the Gateway's annotations for all seven settings (`Enabled` String true; `SyncFilterDays` Number 5; …), except the two secrets, where it shows `(secret)` and the Gateway is shown `""` (a known tool gap, section 17.8) |
| 14 | Inaccuracies in this document | **Fixed in this pass** | The Decided row of "One client per configuration" said two `HttpClient`s (it is one); section 9.1 on the wire comparison; section 11's counts; section 14's masking row (`user:pw@` is masked since preview.12); section 2's `Bind` sentence |
| 15 | Dead code | **Fixed in this pass, with two items listed only** | Removed `CscGlobalConfig.Bind`, `BoundConnection`, `OfferedSettings` and `RequestManager.MapReturnStatus(string)` (section 14). Dead on origin/main and left alone: `CSCGlobalCAPlugin.ExportCollectionToPem` and `Exceptions/RetryCountExceededException.cs` (D-list). `Redactor.Register` in the client is kept (tests build the client from objects the binder never saw) |
| 16 | Build and supply chain | **Fixed in this pass for the plugin project; the nullable warnings remain** | `System.Security.Cryptography.Pkcs` pinned to 8.0.2 (D48 resolved; NU1902 and NU1903 gone). The 270 CS86xx nullable warnings of the existing code and tests are unchanged in kind and number (see 18.3). The test project alone still resolves `System.Formats.Asn1` 5.0.0 (GHSA-447r-wph3-92pm), found by `dotnet list package --vulnerable`; not in scope, not changed |

### 18.2 Toolkit gaps met in this pass

- `HeaderAuthenticator.Bearer` refuses an empty token and there is no way to send a bare `Authorization: Bearer`, which
  D8 (Proposed) keeps; the client builds that header itself. The toolkit has no word on what a caller wanting the
  old "a missing value is an empty one" behaviour should do.
- The toolkit reports a call aborted by disposing its `HttpClient` as a timeout (`{operation} timed out.`). The plugin
  works around it with a flag of its own. The toolkit would need to tell cancellation by disposal from a timeout, in
  the `CaApiException` (a kind or a flag), for the plugin not to have to track it.
- `ResolveRenewOrReissueAsync` has no request context and no way to pass a value to the next hook (finding 10).
- `ListLogger` (Testing) offers `AllText` and `Contains` only; a test that needs the level of a line writes its own
  `ILogger`.

### 18.3 Results of this pass

| Check | Result |
|---|---|
| `dotnet build -c Release` | 0 errors; warnings: the nullable warnings of the existing code and tests as before (8 CS8600, 40 CS8601, 2 CS8602, 16 CS8603, 424 CS8618, 38 CS8625 over the two target frameworks), none from a file or line this pass added; NU1902 and NU1903 gone |
| `dotnet test -c Release --no-build` | 784 cases, 784 passed, 0 failed (section 11), three runs |
| `tools/ci-checks.sh` | one finding, the address on `README.md` line 395, until doctool regenerates the README |
| `tools/generate-manifests.sh`, run twice | no change to any generated file on the second run; `-p:AnycaManifest=check` passes |
