// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;

public interface ICscGlobalClient
{
    Task<RegistrationResponse> SubmitRegistrationAsync(
        RegistrationRequest registerRequest, CancellationToken cancellationToken = default);

    Task<RenewalResponse> SubmitRenewalAsync(
        RenewalRequest renewalRequest, CancellationToken cancellationToken = default);

    Task<ReissueResponse> SubmitReissueAsync(
        ReissueRequest reissueRequest, CancellationToken cancellationToken = default);

    Task<CertificateResponse> SubmitGetCertificateAsync(string certificateId,
        CancellationToken cancellationToken = default);

    Task<List<GetCustomField>> SubmitGetCustomFields(CancellationToken cancellationToken = default);

    Task<CertificateListResponse> SubmitCertificateListRequestAsync(string? dateFilter = null,
        CancellationToken cancellationToken = default);

    Task<RevokeResponse> SubmitRevokeCertificateAsync(string uuId, CancellationToken cancellationToken = default);
}