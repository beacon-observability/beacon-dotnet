// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using Newtonsoft.Json.Linq;
using OpenTelemetry.AutoInstrumentation.Instrumentations.AdoNet.Integrations;
using OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;
using OpenTelemetry.AutoInstrumentation.Security;
using Xunit;

namespace OpenTelemetry.AutoInstrumentation.Tests.Dbm;

public class DbmTests
{
    public static IEnumerable<object[]> Cases()
    {
        var vectors = JObject.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Dbm", "trace-dbm-context-propagation.json")));
        foreach (var group in new[] { "config_cases", "format_cases", "sql_cases" })
        {
            foreach (var item in vectors[group]!)
            {
                yield return [group, (string)item["name"]!, item.ToString()];
            }
        }
    }

#if !NETFRAMEWORK
    [Theory]
    [InlineData("ExecuteNonQuery")]
    [InlineData("ExecuteScalar")]
    [InlineData("ExecuteDbDataReader")]
    public void DataSourceCommandPreservesSecurityCleanupAndActivityWhenConnectionIsUnsupported(string method)
    {
        using var source = Npgsql.NpgsqlDataSource.Create("Host=localhost");
        using var command = source.CreateCommand("SELECT 1");
        using var request = SecurityRequestContext.Begin("dbm");
        request.Taint.Source(command.CommandText, "http.request.parameter", "id", "request.query");
        using var activity = new System.Diagnostics.Activity("database");
        using var first = SecuritySqlScope.Begin(command, method);
        Assert.NotNull(first);

        var state = DbmScope.Enter(command, security: first, activity: activity);
        Assert.Same(activity, state.Activity);
        Assert.Same(first, state.State);
        Assert.Null(DbmScope.Current);
        switch (method)
        {
            case "ExecuteNonQuery":
                CommandExecuteNonQueryIntegration.OnMethodEnd(command, 0, null, state);
                break;
            case "ExecuteScalar":
                CommandExecuteScalarIntegration.OnMethodEnd(command, 0, new InvalidOperationException(), state);
                break;
            case "ExecuteDbDataReader":
                CommandExecuteDbDataReaderIntegration.OnMethodEnd(command, 0, new OperationCanceledException(), state);
                break;
        }

        using var second = SecuritySqlScope.Begin(command, method);
        Assert.NotNull(second);
    }
#endif

    [Theory]
    [MemberData(nameof(Cases))]
    public void ConformsToBeaconContract(string group, string name, string json)
    {
        var item = JObject.Parse(json);
        Assert.Equal(name, (string?)item["name"]);
        if (group == "config_cases")
        {
            var warnings = new List<string>();
            var settings = new DbmSettings(key => (string?)item["properties"]![key], key => (string?)item["env"]![key], warnings.Add);
            var expected = item["expected"]!;
            Assert.Equal((string?)expected["propagation_mode"], settings.Mode);
            Assert.Equal((bool)expected["always_append_sql_comment"]!, settings.Append);
            Assert.Equal((bool)expected["warn_once"]! ? 1 : 0, warnings.Count);
            return;
        }

        var context = item["context"] ?? item;
        var attributes = context["attributes"]!.ToObject<Dictionary<string, string?>>()!;
        var trace = (string?)context["traceparent"];
        if (group == "format_cases")
        {
            Assert.Equal((string?)item["expected_comment"], DbmComment.Format(attributes, trace));
            return;
        }

        var config = item["config"]!;
        var options = new DbmSettings(
            _ => null,
            key => key switch
            {
                "BEACON_DBM_PROPAGATION_MODE" => (string?)config["propagation_mode"],
                "BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT" => config["always_append_sql_comment"]!.ToString(),
                _ => null
            },
            Assert.Fail);
        var sql = (string)item["sql"]!;
        var actual = DbmComment.Rewrite(sql, options, attributes, (string?)context["statement_type"] == "prepared", trace, (bool)context["supported"]!, (string?)context["span_kind"]);
        Assert.Equal((string?)item["expected_sql"], actual);
    }

    [Fact]
    public void RejectsUntrustedMetadataAndEncodesUtf8()
    {
        var fields = new Dictionary<string, string?>
        {
            ["service.name"] = "雪☃*/",
            ["db.query.parameter.0"] = "sensitive",
            ["db.statement"] = "SELECT 1",
            ["traceparent"] = "forged"
        };
        Assert.Equal("/*service.name='%E9%9B%AA%E2%98%83%2A%2F'*/", DbmComment.Format(fields, null));
    }

    [Theory]
    [InlineData("postgresql", "SELECT 1 -- note;\n")]
    [InlineData("postgresql", "SELECT 1 -- note;\r")]
    [InlineData("mysql", "SELECT 1 # note;\r\n")]
    [InlineData("mariadb", "SELECT 1 -- note;\n  ")]
    public void AppendsAfterTerminatedLineCommentWithSemicolon(string system, string sql)
    {
        const string comment = "/*service.name='orders'*/";
        Assert.Equal(sql + comment, SqlBoundary.Insert(sql, system, false, true, comment));
    }

    [Theory]
    [InlineData("postgresql", "SELECT $tag$open")]
    [InlineData("postgresql", "SELECT 'unterminated")]
    [InlineData("postgresql", "SELECT 1 /* open")]
    [InlineData("mysql", "SELECT `open")]
    [InlineData("mariadb", "SELECT 'a\\b'")]
    [InlineData("microsoft.sql_server", "SELECT [open")]
    [InlineData("oracle.db", "SELECT nq'<open")]
    public void LeavesAmbiguousAppendBoundariesAlone(string system, string sql)
    {
        Assert.Same(sql, SqlBoundary.Insert(sql, system, false, true, "/*service.name='orders'*/"));
    }

    [Theory]
    [InlineData("postgresql", "  SELECT 1;\n")]
    [InlineData("mysql", "CALL p();")]
    [InlineData("mariadb", "SELECT 1 # note\n")]
    [InlineData("microsoft.sql_server", "SELECT [a]]b];")]
    public void DetectsPriorInjectionWhenPlacementChanges(string system, string sql)
    {
        const string comment = "/*db.namespace='orders'*/";
        var annotated = SqlBoundary.Insert(sql, system, false, true, comment);
        Assert.NotEqual(sql, annotated);
        Assert.Same(annotated, SqlBoundary.Insert(annotated, system, false, false, comment));
    }

    [Fact]
    public void AliasesRejectConflictsAndDoNotLeakConfiguration()
    {
        var warnings = new List<string>();
        var options = new DbmSettings(
            _ => null,
            key => key switch
            {
                "BEACON_DBM_PROPAGATION_MODE" => "service",
                "BEACON_SERVICE_MAPPING" => "postgres=secret,postgresql=other,postgres=secret,MySQL=Orders DB,invalid",
                _ => null
            },
            warnings.Add);
        Assert.Null(options.Alias("postgresql"));
        Assert.Equal("Orders DB", options.Alias("mysql"));
        Assert.DoesNotContain("secret", Assert.Single(warnings), StringComparison.Ordinal);
    }
}
