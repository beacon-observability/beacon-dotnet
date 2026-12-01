// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

if (args.Length > 0 && args[0] == "--service")
{
    ServiceHost.Run(args[1]);
}
else
{
    await Probe.Run();
}

internal static class Probe
{
    internal static async Task Run()
    {
        try
        {
            string? traceId;
            string? spanId;
            string response;
            using (var source = new ActivitySource("SingleFileFix.Probe"))
            using (var activity = source.StartActivity("business-root"))
            using (var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) })
            {
                traceId = activity?.TraceId.ToString();
                spanId = activity?.SpanId.ToString();
                response = await client.GetStringAsync(Environment.GetEnvironmentVariable("PROBE_URL"));
            }

            var result = new { success = response == "ok", runtime = Environment.Version.ToString(), corelib = typeof(object).Assembly.Location, traceId, spanId };
            File.WriteAllText(Environment.GetEnvironmentVariable("PROBE_RESULT")!, JsonSerializer.Serialize(result));
            Console.WriteLine(JsonSerializer.Serialize(result));
        }
        catch (Exception error)
        {
            File.WriteAllText(Environment.GetEnvironmentVariable("PROBE_RESULT")!, JsonSerializer.Serialize(new { success = false, error = error.ToString() }));
            throw;
        }
    }
}

internal static class ServiceHost
{
    private static readonly ManualResetEventSlim Stop = new();
    private static readonly ServiceMain MainCallback = Main;
    private static readonly ServiceHandler HandlerCallback = Handle;
    private static IntPtr statusHandle;
    private static string name = "";

    internal static void Run(string serviceName)
    {
        name = serviceName;
        var entries = new[] { new ServiceEntry { Name = name, Main = MainCallback }, new ServiceEntry() };
        if (!StartServiceCtrlDispatcher(entries))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private static void Main(int count, IntPtr arguments)
    {
        statusHandle = RegisterServiceCtrlHandler(name, HandlerCallback);
        if (statusHandle == IntPtr.Zero)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }

        SetStatus(4, 1);
        try
        {
            Probe.Run().GetAwaiter().GetResult();
            Stop.Wait(TimeSpan.FromSeconds(60));
        }
        finally
        {
            SetStatus(1, 0);
        }
    }

    private static void Handle(int control)
    {
        if (control == 1)
        {
            SetStatus(3, 0);
            Stop.Set();
        }
    }

    private static void SetStatus(int state, int accepted)
    {
        var status = new ServiceStatus { Type = 16, State = state, AcceptedControls = accepted };
        SetServiceStatus(statusHandle, ref status);
    }

    private delegate void ServiceMain(int count, IntPtr arguments);
    private delegate void ServiceHandler(int control);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? Name;
        public ServiceMain? Main;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int Type;
        public int State;
        public int AcceptedControls;
        public int Win32ExitCode;
        public int ServiceSpecificExitCode;
        public int CheckPoint;
        public int WaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcher([In] ServiceEntry[] entries);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandler(string name, ServiceHandler handler);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
}
