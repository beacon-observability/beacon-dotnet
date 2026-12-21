// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using OpenTelemetry.AutoInstrumentation.CallTarget;
using OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.AdoNet.Integrations;

/// <summary>
/// ADO.NET DbCommand.ExecuteScalar instrumentation.
/// </summary>
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataCommonAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteScalarMethodName,
    returnTypeName: ClrNames.Object,
    parameterTypeNames: [],
    minimumVersion: AdoNetConstants.SystemDataCommonMinVersion,
    maximumVersion: AdoNetConstants.SystemDataCommonMaxVersion,
    integrationName: AdoNetConstants.IntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteScalarMethodName,
    returnTypeName: ClrNames.Object,
    parameterTypeNames: [],
    minimumVersion: AdoNetConstants.SystemDataMinVersion,
    maximumVersion: AdoNetConstants.SystemDataMaxVersion,
    integrationName: AdoNetConstants.IntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.NetStandardAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteScalarMethodName,
    returnTypeName: ClrNames.Object,
    parameterTypeNames: [],
    minimumVersion: AdoNetConstants.NetStandardMinVersion,
    maximumVersion: AdoNetConstants.NetStandardMaxVersion,
    integrationName: AdoNetConstants.IntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataCommonAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteScalarMethodName,
    returnTypeName: ClrNames.Object,
    parameterTypeNames: [],
    minimumVersion: AdoNetConstants.SystemDataCommonMinVersion,
    maximumVersion: AdoNetConstants.SystemDataCommonMaxVersion,
    integrationName: "Security",
    type: InstrumentationType.Security,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteScalarMethodName,
    returnTypeName: ClrNames.Object,
    parameterTypeNames: [],
    minimumVersion: AdoNetConstants.SystemDataMinVersion,
    maximumVersion: AdoNetConstants.SystemDataMaxVersion,
    integrationName: "Security",
    type: InstrumentationType.Security,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.NetStandardAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteScalarMethodName,
    returnTypeName: ClrNames.Object,
    parameterTypeNames: [],
    minimumVersion: AdoNetConstants.NetStandardMinVersion,
    maximumVersion: AdoNetConstants.NetStandardMaxVersion,
    integrationName: "Security",
    type: InstrumentationType.Security,
    kind: IntegrationKind.Derived)]
#if !NETFRAMEWORK
[InstrumentMethod(
    "Npgsql",
    "Npgsql.NpgsqlCommand",
    "ExecuteScalar",
    "System.Object",
    [],
    "10.0.3",
    "10.0.3",
    "Dbm",
    InstrumentationType.Dbm)]
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.MySqlCommand",
    "ExecuteScalar",
    "System.Object",
    [],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
#endif
public static class CommandExecuteScalarIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget>(TTarget instance)
    {
        var activity = AdoNetInstrumentation.StartActivity(instance, AdoNetConstants.ExecuteScalarMethodName);
        var security = SecuritySqlScope.Begin(instance!, AdoNetConstants.ExecuteScalarMethodName);
        return DbmScope.Enabled ? DbmScope.Enter(instance, security: security, activity: activity) : new CallTargetState(activity, security);
    }

    internal static CallTargetReturn<TReturn> OnMethodEnd<TTarget, TReturn>(TTarget instance, TReturn returnValue, Exception? exception, in CallTargetState state)
    {
        using var security = DbmScope.Exit(state) as SecuritySqlScope;
        AdoNetInstrumentation.StopActivity(state.Activity, exception);
        return new CallTargetReturn<TReturn>(returnValue);
    }
}
