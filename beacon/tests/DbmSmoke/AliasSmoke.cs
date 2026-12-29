// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using Npgsql;
using StackExchange.Redis;

internal static class AliasSmoke
{
    internal static void Run(string[] args)
    {
        // The agent has no peer resolver. Model an application rule for the first
        // endpoint of each pair, including Redis commands reported after the call.
        var peers = new HashSet<string> { args[1], args[3] };
        using var completed = new CountdownEvent(2);
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name is "Npgsql" or "OpenTelemetry.Instrumentation.StackExchangeRedis",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.PropagationData,
            ActivityStarted = activity =>
            {
                if (peers.Contains(activity.TraceId.ToHexString().TrimStart('0')))
                {
                    activity.SetTag("peer.service", "billing-db");
                }

                Console.WriteLine($"START {activity.TraceId} {activity.SpanId} {activity.ParentSpanId}");
            },
            ActivityStopped = activity =>
            {
                if (activity.Source.Name == "OpenTelemetry.Instrumentation.StackExchangeRedis")
                {
                    completed.Signal();
                }
            }
        };
        ActivitySource.AddActivityListener(listener);
        foreach (var port in args.Skip(1))
        {
            using var parent = new Activity("request");
            parent.SetParentId($"00-{port.PadLeft(32, '0')}-1111111111111111-01").Start();
            Console.WriteLine($"PARENT {parent.TraceId} {parent.SpanId}");
            if (port == args[1] || port == args[2])
            {
                using var connection = new NpgsqlConnection($"Host=127.0.0.1;Port={port};Username=postgres;Database=postgres;SSL Mode=Disable");
                connection.Open();
                using var command = new NpgsqlCommand("SELECT current_query()", connection);
                Console.WriteLine($"SQL {port} {command.ExecuteScalar()}");
            }
            else
            {
                using var redis = ConnectionMultiplexer.Connect($"127.0.0.1:{port}");
                redis.GetDatabase().Ping();
            }
        }

        if (!completed.Wait(TimeSpan.FromSeconds(15)))
        {
            throw new TimeoutException("Missing Redis activities");
        }
    }
}
