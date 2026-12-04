Unreleased

Breaking changes
- .NET 6 is no longer supported. The plugin is built for .NET 8 and .NET 10 only; there is no net6.0 folder in the release. A Gateway that runs on .NET 6 cannot load this version.
- The plugin now needs a Gateway that loads Keyfactor.AnyGateway.IAnyCAPlugin 3.3.0 and Keyfactor.PKI 8.3.1 (previously 3.1.0 and 8.1.1). Check your AnyCA Gateway REST version before upgrading.

Changed
- The plugin now uses the Keyfactor.CAPlugin.Toolkit libraries (0.1.0-preview.12). They ship in the plugin folder next to CSCGlobalCAPlugin.dll: install the whole folder, not the plugin DLL alone.
- The descriptions of the CA connection settings shown by the Gateway have been rewritten to say what each setting does and what values it accepts. The setting names, their order, types and defaults are unchanged.
- The description of the enrollment field "CN DCV Email" now gives its example address as admin@example.com. The field's name and use are unchanged.
- Read-only calls to CSC (get certificate, list certificates, custom fields) are now retried, up to 4 attempts, after a 408, 429, 502, 503 or 504 response or a connection failure. Orders, renewals, reissues and revocations are still sent once and never repeated. Each call now has a 100 second limit that covers all of its attempts.
- Request headers are sent in the order Authorization, apikey, Accept. The headers and their values are unchanged.
- When a request to CSC fails, the Gateway now receives the underlying error for a record lookup or a revocation, with its cause, instead of a generic error whose text began "Error Occurred getting single cert" or "Revoke Failed with message".
- A failed enrollment, renewal or reissue caused by an error while calling CSC or the Gateway now has a status message of the form "operation=enroll; step=...; code=...; detail=..." in place of the step summary followed by "Enrollment failed: ...". Successful requests, and the refusals the plugin has always made itself (for example a renewal without a prior certificate serial number), keep their previous messages.
- When the CA is disabled (Enabled = false): enrollment and revocation are refused with "The CA plugin is disabled (Enabled=false). Enable it in the CA configuration."; a record lookup is refused with the same message; synchronization is skipped and says so in the log at Information level instead of Warning.
- An enrollment is now refused before anything is sent to CSC when the CSR cannot be read or its signature does not verify, when the subject is not a valid distinguished name, or when the request carries neither a product ID nor any parameters. The status message says which.
- The enrollment types Renew and Reissue, when the Gateway sends them explicitly, now return a FAILED result "Unhandled enrollment type ..." instead of no result. Renewal and reissue through "renew or reissue" work as before. Any other enrollment type the plugin does not know is handled as a new enrollment.
- Saving a certificate template with a product ID the plugin does not offer is now refused with "Unknown product '<id>'. Available products: ...", and a template without a product ID with "A product id is required.". This check is now also made when the CA is disabled.
- A record lookup for an order that has no certificate yet now returns no certificate rather than an empty text.
- The bearer token is now checked by the toolkit instead of by the .NET header parser. Blanks and line endings around the token are dropped, as before for blanks. A token that contains a comma or a double quote, which the old parser refused, is now sent as it is.
- If the CA connection settings are saved while a call to CSC is still running, that call now fails with "... was stopped because the CA configuration was changed while the call was running" instead of "... timed out". For an order, renewal, reissue or revocation the message adds that CSC may already have acted on the request.
- The package System.Security.Cryptography.Pkcs is now pinned to 8.0.2 (it arrived at 8.0.0 through Keyfactor.PKI). Version 8.0.0 has two published advisories (GHSA-2fmv-rv2c-59x7, GHSA-846f-f764-76mx); the patched library now ships in the plugin folder and the restore warnings are gone.

Fixed
- The plugin no longer creates a new HTTP client, which was never released, for every call to CSC. One client is kept per CA configuration and replaced when the URL, API key or bearer token changes.
- Request and response bodies, CSRs and certificate text are no longer written to the Trace log. The log now has a short description of each request and response; error bodies from CSC are cut to 512 characters with credentials masked.
- Requests are sent as UTF-8. Characters outside ASCII in a request (for example in an organization or contact name) no longer arrive at CSC as "?".
- An enrollment with a product ID the plugin does not offer is refused with "Unknown product ..." instead of being sent to CSC as an invalid certificate type.
- A revocation that CSC refuses without giving a reason is now reported as an error. It was returned as a status number instead of an error.
- A record lookup no longer calls CSC when the CA is disabled.
- A CSR supplied in PEM form (with its BEGIN and END CERTIFICATE REQUEST lines) is now sent to CSC as well-formed PEM. Before, the text could be re-wrapped with a line break inside its last line. A CSR supplied as base64 with line breaks and no header is now sent as the same base64 on one line would be. Requests supplied as a single line of base64 are sent exactly as before.
- An API key or bearer token that was pasted with a line break or another control character inside it (or an API key with one at its end) is now refused with a message that names the setting's header ("apikey" or "Authorization") and nothing is sent to CSC. Before, the value was sent, or the error text repeated it.
- The API key and bearer token no longer appear in error text from a record lookup, a revocation or synchronization, and a password in the CSC address (https://user:password@host/) is no longer written to the log, in the "Configuration loaded" line or in the client's Debug line.

v1.2.0
- Added support for CSC TrustedSecure EV, Multiple Names; CSC TrustedSecure OV Wildcard, Multiple Names; and CSC TrustedSecure DV Wildcard, Multiple Names certificate products
- Renamed all certificate template product IDs to match CSC's current certificate type names (e.g. "CSC TrustedSecure Premium Certificate" is now "CSC TrustedSecure OV", "CSC TrustedSecure Domain Validated SSL" is now "CSC TrustedSecure DV"). Existing Certificate Templates in Command using the old names continue to work; new Templates should use the new names.
- Removed the TemplateSync gateway registration setting. Certificate sync now always maps synced certificates back to their CSC certificate type/template.
- Added .NET 10 as a supported target framework, alongside .NET 6 and .NET 8.
- Enrollment/renewal/reissue failures now include the FlowLogger step-by-step summary ahead of the underlying error message in StatusMessage, instead of just a terse error. Also fixed enrollment failures reporting Status 30 (INPROCESS) instead of the correct FAILED status, and an exception thrown mid-enrollment no longer bubbles up as an unhandled error - it's now returned as a proper failed EnrollmentResult with full flow context.
- Fixed a crash when CSC Global returns a null "price.total" (e.g. reissuing a certificate that is not in an active status) - Price.Total is now nullable instead of causing a JSON deserialization exception.
- Fixed successful Renew and Reissue requests incorrectly reporting Status GENERATED (certificate issued) when CSC Global has only submitted the request and is still waiting on domain control validation. This caused the AnyGateway REST host to crash trying to parse a certificate that doesn't exist yet. Renew/Reissue now report EXTERNALVALIDATION, matching new enrollment, and surface the pending CNAME/email DCV instructions the same way.
- Fixed the "Addtl Sans Comma Separated DCV Emails" enrollment field never actually being read during enrollment, due to a typo in the code looking up "DVC" instead of "DCV". Per-domain DCV emails for additional SANs on unrelated domains were silently ignored, falling back to the primary CN's DCV email - which does not have authority to validate a different domain.
- On successful enrollment/renewal/reissue, the FlowLogger step summary is now attached to EnrollmentContext as one entry per step (rendered as separate bullets by Command's enrollment UI, alongside any DCV instructions) instead of one multi-line block, since that UI does not render embedded newlines.

v.1.1.1
- Added Incremental Sync that goes back X Number of days
- Fixed issue with parsing certain certificates that were in zip format
- Fixed Missing Default Values for Template Enrollment Parameters
- Fixed Issue Template Configuration Params Missing and Certificate Profile Mapping Not Present

v.1.0.2
- Warning: enrollment field/template parameter with the name "CN DCV Email (admin@boingy.com)" has been renamed to "CN DCV Email" to make it compatible with the REST gateway. "Aplicant Pgone (+nn.nnnnnnnn)" has also been renamed to "Applicant Phone".
- Updated dependencies.
- Added support for default values via enrollment parameters configured in the AnyGateway REST certificate template.
- Fixed issue with non-ASCII characters breaking the gateway.

v1.0.1 
- Fixed issue with SANs not being read correctly.

v1.0

- Initial Release.
