## Configuration reference

| Setting | Type | Required | Default | Description |
|---|---|---|---|---|
| `Enabled` | Bool | No | true | Enables or disables the plugin. When false the CA record can be saved before credentials exist; Ping and Synchronize skip, Enroll and Revoke fail with a clear message. |
| `CscGlobalUrl` | String | No |  | Base address of the CSC Global API, for example https://apis.cscglobal.com. Give the scheme and host only: the plugin adds the /dbs/api/v2/... paths itself. CSC supplies the address together with the API key. |
| `ApiKey` | String | No | (secret) | API key issued by CSC Global for the account, sent as the 'apikey' header on every request. Replace it here when CSC issues a new key. Secret: accepts the value itself (least preferred). |
| `BearerToken` | String | No | (secret) | Bearer token issued by CSC Global for the account, sent as 'Authorization: Bearer <token>' on every request. The plugin does not refresh it: replace it here when it expires or is revoked. Secret: accepts the value itself (least preferred). |
| `DefaultPageSize` | String | No | 100 | Not used: the plugin reads the certificate list in a single request. Kept so existing CA records still load; changing it has no effect. |
| `SyncFilterDays` | Number | No | 0 | Days to look back on an incremental synchronization: certificates whose effective date at CSC is within this many days before today are read. Whole number. Blank, 0 or a value that is not a whole number of 0 or more uses 5. A full synchronization ignores it. |
| `RenewalWindowDays` | Number | No | 30 | Days before the end of the one-year CSC order within which a renew-or-reissue request is sent as a paid renewal; earlier than that it is sent as a free reissue under the same order. Whole number, 1 or more. A value that is not is ignored and 30 is used. |

## Product (template) parameters

| Setting | Type | Required | Default | Description |
|---|---|---|---|---|
| `Term` | String | No |  | OPTIONAL: Certificate term (e.g. 12 or 24 months) |
| `Applicant First Name` | String | No |  | OPTIONAL: Applicant First Name |
| `Applicant Last Name` | String | No |  | OPTIONAL: Applicant Last Name |
| `Applicant Email Address` | String | No |  | OPTIONAL: Applicant Email Address |
| `Applicant Phone` | String | No |  | OPTIONAL: Applicant Phone (+nn.nnnnnnnn) |
| `Domain Control Validation Method` | String | No |  | OPTIONAL: Domain Control Validation Method (e.g. EMAIL) |
| `Organization Contact` | String | No |  | OPTIONAL: Organization Contact (selected from CSC configuration) |
| `Business Unit` | String | No |  | OPTIONAL: Business Unit (selected from CSC configuration) |
| `Notification Email(s) Comma Separated` | String | No |  | OPTIONAL: Notification Email(s), comma separated |
| `CN DCV Email` | String | No |  | OPTIONAL: CN DCV Email (e.g. admin@yourdomain.com) |
| `Organization Country` | String | No |  | OPTIONAL: Organization Country |
| `Addtl Sans Comma Separated DCV Emails` | String | No |  | OPTIONAL: Additional SANs DCV Emails, comma separated |
