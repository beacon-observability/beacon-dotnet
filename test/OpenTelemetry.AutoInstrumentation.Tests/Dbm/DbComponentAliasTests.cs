// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using Newtonsoft.Json.Linq;
using OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;
using OpenTelemetry.Trace;
using Xunit;

namespace OpenTelemetry.AutoInstrumentation.Tests.Dbm;

public class DbComponentAliasTests
{
    private static readonly JObject Vectors = JObject.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Dbm", "trace-db-service-mapping.json")));

    public static IEnumerable<object[]> Cases()
    {
        foreach (var item in Vectors["cases"]!)
        {
            yield return [(string)item["name"]!, item.ToString()];
        }
    }

    [Fact]
    public void NormalizesBothSidesOnce()
    {
        var aliases = (JObject)Vectors["system_aliases"]!;
        Assert.Equal(17, aliases.Count);
        Assert.Equal(22, Vectors["cases"]!.Count());
        foreach (var pair in aliases.Properties())
        {
            var mapping = new DbComponentAliasMapping($" {pair.Name.ToUpperInvariant()} = Mixed Case ", Assert.Fail);
            Assert.Equal((string)pair.Value!, DbComponentAliasMapping.Normalize(pair.Name));
            Assert.Equal("Mixed Case", mapping.Resolve(null, (string)pair.Value!));
        }
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void AppliesContractAtSynchronousExport(string name, string json)
    {
        var item = JObject.Parse(json);
        Assert.Equal(name, (string?)item["name"]);
        var warnings = new List<string>();
        var mapping = new DbComponentAliasMapping((string?)item["config"], warnings.Add);
        var source = (bool)item["supported"]! ? "Npgsql" : "Npgsql.Custom";
        var kind = (string?)item["span_kind"] == "CLIENT" ? ActivityKind.Client : ActivityKind.Internal;
        var tags = ((JObject)item["attributes"]!).Properties().ToDictionary(p => p.Name, p => ((JValue)p.Value).Value);
        var result = Export(mapping, source, kind, tags);
        foreach (var expected in ((JObject)item["expected"]!["attributes"]!).Properties())
        {
            tags[expected.Name] = (string?)expected.Value;
        }

        Assert.Equal(tags, result);
        if (!mapping.Enabled && string.IsNullOrWhiteSpace((string?)item["config"]))
        {
            Assert.Empty(warnings);
        }
    }

    [Theory]
    [InlineData("Npgsql")]
    [InlineData("MySqlConnector")]
    [InlineData("connector-net")]
    [InlineData("OpenTelemetry.Instrumentation.SqlClient")]
    [InlineData("OpenTelemetry.Instrumentation.EntityFrameworkCore")]
    [InlineData("Oracle.ManagedDataAccess")]
    [InlineData("Oracle.ManagedDataAccess.Core")]
    [InlineData("OpenTelemetry.Instrumentation.StackExchangeRedis")]
    [InlineData("MongoDB.Driver")]
    [InlineData("Elastic.Clients.Elasticsearch.ElasticsearchClient")]
    [InlineData("Elastic.Transport")]
    public void ConfiguredAliasWinsOnlyOnMatch(string source)
    {
        var mapping = new DbComponentAliasMapping("postgres=Orders DB", Assert.Fail);
        var tags = new Dictionary<string, object?> { ["db.system.alias"] = "manual", ["db.system"] = "Postgres" };
        Assert.Equal("Orders DB", Export(mapping, source, ActivityKind.Client, tags)["db.system.alias"]);
        tags["db.system.name"] = "mysql";
        Assert.Equal(tags, Export(mapping, source, ActivityKind.Client, tags));
    }

    [Theory]
    [InlineData("OpenTelemetry.AutoInstrumentation.MongoDB", "mongodb", "MDB")]
    [InlineData("OpenTelemetry.AutoInstrumentation.AdoNet", "sqlite", "Lite")]
    [InlineData("MongoDB.Driver", "mongodb", "MDB")]
    public void MatchesOnlyExactDatabaseClientSources(string source, string system, string alias)
    {
        Assert.NotNull(source);
        var mapping = new DbComponentAliasMapping("mongodb=MDB,sqlite=Lite", Assert.Fail);
        var tags = new Dictionary<string, object?> { ["db.system.name"] = system };
        Assert.Equal(tags, Export(mapping, source, ActivityKind.Server, tags));
        Assert.Equal(tags, Export(mapping, source + ".Custom", ActivityKind.Client, tags));
        Assert.Equal(tags, Export(mapping, source.ToUpperInvariant(), ActivityKind.Client, tags));
        var result = Export(mapping, source, ActivityKind.Client, tags);
        Assert.True(result.TryGetValue("db.system.alias", out var actual));
        Assert.Equal(alias, actual);
    }

    private static Dictionary<string, object?> Export(DbComponentAliasMapping mapping, string name, ActivityKind kind, Dictionary<string, object?> tags)
    {
        using var source = new ActivitySource(name);
        using var exporter = new SnapshotExporter();
        var builder = Sdk.CreateTracerProviderBuilder().AddSource(name);
        if (mapping.Enabled)
        {
            builder.AddProcessor(_ => new DbComponentAliasProcessor(mapping));
        }

        using var provider = builder.AddProcessor(_ => new SimpleActivityExportProcessor(exporter)).Build();
        using (var activity = source.StartActivity("query", kind))
        {
            Assert.NotNull(activity);
            foreach (var tag in tags)
            {
                activity.SetTag(tag.Key, tag.Value);
            }
        }

        return exporter.Tags;
    }

    private sealed class SnapshotExporter : BaseExporter<Activity>
    {
        public Dictionary<string, object?> Tags { get; private set; } = [];

        public override ExportResult Export(in Batch<Activity> batch)
        {
            foreach (var activity in batch)
            {
                Tags = activity.TagObjects.ToDictionary(pair => pair.Key, pair => pair.Value);
            }

            return ExportResult.Success;
        }
    }
}
