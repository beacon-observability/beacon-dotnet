// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Data;
using OpenTelemetry.AutoInstrumentation.CallTarget;
using OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.AdoNet.Integrations;

/// <summary>
/// ADO.NET DbCommand.ExecuteDbDataReader instrumentation.
/// </summary>
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataCommonAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteDbDataReaderMethodName,
    returnTypeName: AdoNetConstants.DbDataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.SystemDataCommonMinVersion,
    maximumVersion: AdoNetConstants.SystemDataCommonMaxVersion,
    integrationName: AdoNetConstants.IntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteDbDataReaderMethodName,
    returnTypeName: AdoNetConstants.DbDataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.SystemDataMinVersion,
    maximumVersion: AdoNetConstants.SystemDataMaxVersion,
    integrationName: AdoNetConstants.IntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.NetStandardAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteDbDataReaderMethodName,
    returnTypeName: AdoNetConstants.DbDataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.NetStandardMinVersion,
    maximumVersion: AdoNetConstants.NetStandardMaxVersion,
    integrationName: AdoNetConstants.IntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SqliteMicrosoft.AssemblyName,
    typeName: AdoNetConstants.SqliteMicrosoft.CommandTypeName,
    methodName: AdoNetConstants.ExecuteReaderMethodName,
    returnTypeName: AdoNetConstants.SqliteMicrosoft.DataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.SqliteMicrosoft.MinVersion,
    maximumVersion: AdoNetConstants.SqliteMicrosoft.MaxVersion,
    integrationName: AdoNetConstants.SqliteMicrosoft.SqliteIntegrationName,
    type: InstrumentationType.Trace,
    kind: IntegrationKind.Direct)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataCommonAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteDbDataReaderMethodName,
    returnTypeName: AdoNetConstants.DbDataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.SystemDataCommonMinVersion,
    maximumVersion: AdoNetConstants.SystemDataCommonMaxVersion,
    integrationName: "Security",
    type: InstrumentationType.Security,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SystemDataAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteDbDataReaderMethodName,
    returnTypeName: AdoNetConstants.DbDataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.SystemDataMinVersion,
    maximumVersion: AdoNetConstants.SystemDataMaxVersion,
    integrationName: "Security",
    type: InstrumentationType.Security,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.NetStandardAssemblyName,
    typeName: AdoNetConstants.DbCommandTypeName,
    methodName: AdoNetConstants.ExecuteDbDataReaderMethodName,
    returnTypeName: AdoNetConstants.DbDataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.NetStandardMinVersion,
    maximumVersion: AdoNetConstants.NetStandardMaxVersion,
    integrationName: "Security",
    type: InstrumentationType.Security,
    kind: IntegrationKind.Derived)]
[InstrumentMethod(
    assemblyName: AdoNetConstants.SqliteMicrosoft.AssemblyName,
    typeName: AdoNetConstants.SqliteMicrosoft.CommandTypeName,
    methodName: AdoNetConstants.ExecuteReaderMethodName,
    returnTypeName: AdoNetConstants.SqliteMicrosoft.DataReaderTypeName,
    parameterTypeNames: [AdoNetConstants.CommandBehaviorTypeName],
    minimumVersion: AdoNetConstants.SqliteMicrosoft.MinVersion,
    maximumVersion: AdoNetConstants.SqliteMicrosoft.MaxVersion,
    integrationName: AdoNetConstants.SqliteMicrosoft.SqliteIntegrationName,
    type: InstrumentationType.Security,
    kind: IntegrationKind.Direct)]
#if !NETFRAMEWORK
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.MySqlCommand",
    "ExecuteDbDataReader",
    "System.Data.Common.DbDataReader",
    ["System.Data.CommandBehavior"],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
#endif
public static class CommandExecuteDbDataReaderIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget>(TTarget instance, CommandBehavior behavior)
    {
        var activity = AdoNetInstrumentation.StartActivity(instance, AdoNetConstants.ExecuteDbDataReaderMethodName);
        var security = SecuritySqlScope.Begin(instance!, AdoNetConstants.ExecuteDbDataReaderMethodName);
        return DbmScope.Enabled ? DbmScope.Enter(instance, security: security, activity: activity) : new CallTargetState(activity, security);
    }

    internal static CallTargetReturn<TReturn> OnMethodEnd<TTarget, TReturn>(TTarget instance, TReturn returnValue, Exception? exception, in CallTargetState state)
    {
        using var security = DbmScope.Exit(state) as SecuritySqlScope;
        AdoNetInstrumentation.StopActivity(state.Activity, exception);
        return new CallTargetReturn<TReturn>(returnValue);
    }
}
