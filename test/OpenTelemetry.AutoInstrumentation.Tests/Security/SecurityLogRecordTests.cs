// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using Newtonsoft.Json.Linq;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

public class SecurityLogRecordTests
{
    [Fact]
    public void SharedExamplesPreserveBodyIdentityAndTimestamp()
    {
        var root = Environment.GetEnvironmentVariable("BEACON_SECURITY_SPEC") ?? Path.Combine(AppContext.BaseDirectory, "Security", "log-binding");
        foreach (var path in Directory.GetFiles(Path.Combine(root, "examples/log-records"), "*.json"))
        {
            var expected = JObject.Parse(File.ReadAllText(path));
            var inputName = Path.GetFileName(path) switch
            {
                "finding.json" => "finding-v2.json",
                "finding-occurrence.json" => "finding-occurrence-v2.json",
                "sbom-inventory.json" => "sbom-inventory-v2.json",
                var name => "siem/inputs/" + name,
            };
            var input = File.ReadAllText(Path.Combine(root, "examples", inputName));
            var actual = SecurityLogRecord.Bind(input);
            Assert.True(JToken.DeepEquals(JObject.Parse((string)expected["body"]!), JObject.Parse(actual.Body)), path);
            Assert.Equal((string?)expected["attributes"]!["event_id"], actual.EventId);
            Assert.Equal((string?)expected["time_unix_nano"], checked((actual.Timestamp.Ticks - 621355968000000000L) * 100).ToString(System.Globalization.CultureInfo.InvariantCulture));
            Assert.DoesNotContain('\n', actual.Body);
            Assert.Equal(actual.Body, SecurityLogRecord.Bind(input).Body);
            Assert.Equal(actual.EventId, SecurityLogRecord.Bind(input).EventId);
        }
    }

    [Theory]
    [InlineData("1970-01-01T00:00:00Z")]
    [InlineData("1969-12-31T23:59:59Z")]
    [InlineData("2263-01-01T00:00:00Z")]
    [InlineData("2026-02-30T00:00:00Z")]
    [InlineData("2026-10-02T00:00:00.123456789Z")]
    public void RejectsUnsetOutOfRangeOrUnrepresentableTime(string time)
    {
        var input = new JObject { ["event_name"] = "beacon.security.finding", ["observed_at"] = time, ["occurrence_id"] = "test" };
        Assert.ThrowsAny<Exception>(() => SecurityLogRecord.Bind(input.ToString()));
    }
}
