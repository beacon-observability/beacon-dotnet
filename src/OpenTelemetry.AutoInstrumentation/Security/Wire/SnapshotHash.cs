// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beacon.Security.V1;

namespace OpenTelemetry.AutoInstrumentation.Security;

internal static class SnapshotHash
{
    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    public static string Compute(IEnumerable<Component> dependencies)
    {
#if NETFRAMEWORK
        using var sha = SHA256.Create();
        var bytes = sha.ComputeHash(CanonicalBytes(dependencies));
#else
        var bytes = SHA256.HashData(CanonicalBytes(dependencies));
#endif
        const string alphabet = "0123456789abcdef";
        var characters = new char[bytes.Length * 2];
        for (var index = 0; index < bytes.Length; index++)
        {
            characters[index * 2] = alphabet[bytes[index] >> 4];
            characters[(index * 2) + 1] = alphabet[bytes[index] & 15];
        }

        return new string(characters);
    }

    public static byte[] CanonicalBytes(IEnumerable<Component> dependencies)
    {
        var rows = new List<byte[]>();
        foreach (var dependency in dependencies)
        {
            if (string.IsNullOrEmpty(dependency.Name))
            {
                throw new InvalidOperationException("invalid_component_name");
            }

            var fields = new List<string>();
            if (dependency.HasArtifactSha256)
            {
                fields.Add("\"artifact_sha256\":" + Quote(dependency.ArtifactSha256));
            }

            if (dependency.HasIdentityHash)
            {
                fields.Add("\"identity_hash\":" + Quote(dependency.IdentityHash));
            }

            fields.Add("\"name\":" + Quote(dependency.Name));
            fields.Add("\"version\":" + Quote(dependency.Version));
            rows.Add(Utf8.GetBytes("{" + string.Join(",", fields) + "}"));
        }

        rows.Sort(CompareBytes);
        using var output = new MemoryStream();
        output.WriteByte((byte)'[');
        for (var index = 0; index < rows.Count; index++)
        {
            if (index > 0)
            {
                output.WriteByte((byte)',');
            }

            output.Write(rows[index], 0, rows[index].Length);
        }

        output.WriteByte((byte)']');
        return output.ToArray();
    }

    private static int CompareBytes(byte[] left, byte[] right)
    {
        for (var index = 0; index < Math.Min(left.Length, right.Length); index++)
        {
            var difference = left[index].CompareTo(right[index]);
            if (difference != 0)
            {
                return difference;
            }
        }

        return left.Length.CompareTo(right.Length);
    }

    private static string Quote(string value)
    {
        // Reject unpaired UTF-16 surrogates before escaping. Never normalize or replace input.
        _ = Utf8.GetByteCount(value);
        var result = new StringBuilder("\"");
        foreach (var character in value)
        {
            result.Append(character switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\b' => "\\b",
                '\f' => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                < ' ' => "\\u" + ((int)character).ToString("x4", CultureInfo.InvariantCulture),
                _ => character.ToString(),
            });
        }

        return result.Append('"').ToString();
    }
}
