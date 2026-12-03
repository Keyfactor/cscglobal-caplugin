// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.CAPlugin.Toolkit.Pki;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal;

/// <summary>
///     Reads the CA's order UUID out of a request id the Gateway has stored, with the toolkit's
///     <see cref="CaRequestId" />.
/// </summary>
/// <remarks>
///     <para>
///         The plugin stores the CA's UUID, 36 characters, and nothing else. It has always read an id by taking its
///         first 36 characters, so it also accepts a UUID followed by more text, and refuses an id shorter than 36
///         characters. <see cref="FixedWidthRequestIdAdapter" /> reads the longer form; a UUID alone is one part.
///     </para>
///     <para>
///         The plugin still writes the id as the CA's UUID, unchanged. That is also what
///         <see cref="CaRequestId" /> writes for an id of one part without a pipe or a backslash in it.
///     </para>
/// </remarks>
internal static class StoredRequestId
{
    /// <summary>The length of the CA's UUID as text.</summary>
    public const int UuidLength = 36;

    private static readonly FixedWidthRequestIdAdapter WrittenBeforeTheToolkit = new(UuidLength);

    /// <summary>
    ///     The UUID in a stored id. False for an id that is null, empty or shorter than a UUID, which the plugin
    ///     has always refused.
    /// </summary>
    public static bool TryReadUuid(string? stored, out string uuid)
    {
        uuid = string.Empty;
        if (string.IsNullOrEmpty(stored) || stored.Length < UuidLength) return false;

        if (CaRequestId.TryParse(stored, out var id, WrittenBeforeTheToolkit) && id != null &&
            id[0].Length == UuidLength && stored.StartsWith(id[0], StringComparison.Ordinal))
        {
            uuid = id[0];
            return true;
        }

        // Only an id with a pipe in it gets here, and not one with the pipe straight after the UUID. CaRequestId
        // takes a pipe for its own separator and does not ask the adapter; the plugin never gave a pipe a meaning.
        // The id is read by width alone, as it always was. No id the plugin wrote has a pipe unless the CA's
        // UUID had one.
        uuid = WrittenBeforeTheToolkit.TryAdapt(stored, out id) && id != null
            ? id[0]
            : stored; // exactly a UUID long: the adapter leaves it alone, and it is the UUID
        return true;
    }

    /// <summary>
    ///     The UUID in a stored id, for the one place that never checked the length first: the lookup that decides
    ///     between renewal and reissue. A shorter id failed there with the exception of
    ///     <see cref="string.Substring(int, int)" />, whose text reaches the requester in the step summary. The same
    ///     exception with the same text is thrown here.
    /// </summary>
    public static string ReadUuid(string stored)
    {
        if (TryReadUuid(stored, out var uuid)) return uuid;
        throw new ArgumentOutOfRangeException("length", "Index and length must refer to a location within the string.");
    }
}
