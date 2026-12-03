// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.CAPlugin.Toolkit.Config;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal;

/// <summary>
///     The enrollment (template) parameters of the CSC Global plugin, under the names the plugin has always used.
///     The base class builds <c>GetTemplateParameterAnnotations</c> from this class: the same twelve names in the
///     same order, each optional, not hidden and with an empty default.
/// </summary>
/// <remarks>
///     <para>
///         The class declares the parameters; it does not read them. <see cref="RequestManager" /> still takes each
///         value from the parameters as the Gateway sent them, together with the ones that cannot be declared here:
///         <c>PriorCertSN</c> and the CA's custom fields, whose names are known only when the CA is asked.
///     </para>
///     <para>
///         Once the plugin names this class as its <c>ProductConfigType</c> the base class also binds the parameters
///         to it before every enrollment and when a template is saved, and refuses the request when a value does not
///         fit its property or a required one is missing. The plugin has never refused a parameter, so every
///         property is text and none is required: any value binds, and so does none. <c>Term</c> is shown to the
///         Gateway as a number, as it always was, and is still passed to the CA as the text that was entered.
///     </para>
/// </remarks>
[SettingOverride(nameof(Term), AnnotationType = "Number")]
public sealed class CscGlobalProductConfig
{
    [Setting(Name = EnrollmentConfigConstants.Term, Default = "",
        Description = "OPTIONAL: Certificate term (e.g. 12 or 24 months)")]
    public string Term { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.ApplicantFirstName, Default = "",
        Description = "OPTIONAL: Applicant First Name")]
    public string ApplicantFirstName { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.ApplicantLastName, Default = "",
        Description = "OPTIONAL: Applicant Last Name")]
    public string ApplicantLastName { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.ApplicantEmailAddress, Default = "",
        Description = "OPTIONAL: Applicant Email Address")]
    public string ApplicantEmailAddress { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.ApplicantPhone, Default = "",
        Description = "OPTIONAL: Applicant Phone (+nn.nnnnnnnn)")]
    public string ApplicantPhone { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.DomainControlValidationMethod, Default = "",
        Description = "OPTIONAL: Domain Control Validation Method (e.g. EMAIL)")]
    public string DomainControlValidationMethod { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.OrganizationContact, Default = "",
        Description = "OPTIONAL: Organization Contact (selected from CSC configuration)")]
    public string OrganizationContact { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.BusinessUnit, Default = "",
        Description = "OPTIONAL: Business Unit (selected from CSC configuration)")]
    public string BusinessUnit { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.NotificationEmailsCommaSeparated, Default = "",
        Description = "OPTIONAL: Notification Email(s), comma separated")]
    public string NotificationEmailsCommaSeparated { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.CnDcvEmail, Default = "",
        Description = "OPTIONAL: CN DCV Email (e.g. admin@yourdomain.com)")]
    public string CnDcvEmail { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.OrganizationCountry, Default = "",
        Description = "OPTIONAL: Organization Country")]
    public string OrganizationCountry { get; set; } = string.Empty;

    [Setting(Name = EnrollmentConfigConstants.AdditionalSansCommaSeparatedDcvEmails, Default = "",
        Description = "OPTIONAL: Additional SANs DCV Emails, comma separated")]
    public string AdditionalSansCommaSeparatedDcvEmails { get; set; } = string.Empty;
}
