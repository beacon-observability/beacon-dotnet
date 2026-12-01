# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0
import base64
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import threading
import time
import urllib.request
import winreg

HERE = Path(__file__).resolve().parent
OUT = Path(os.environ['RUNNER_TEMP']) / 'singlefile-validation'
OUT.mkdir(exist_ok=True)
HOME = OUT / 'otel'
EXPECTED = (HERE / 'loader-under-test.sha256').read_text().strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', **kwargs)


def fields(data):
    position = 0
    def integer():
        nonlocal position
        value = shift = 0
        while True:
            b = data[position]
            position += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7
    while position < len(data):
        key = integer()
        number, wire = key >> 3, key & 7
        if wire == 0:
            value = integer()
        elif wire == 1:
            value = data[position:position + 8]
            position += 8
        elif wire == 2:
            length = integer()
            value = data[position:position + length]
            position += length
        elif wire == 5:
            value = data[position:position + 4]
            position += 4
        else:
            raise ValueError(f'Invalid protobuf wire type {wire}')
        yield number, value


def decode_spans(body):
    spans = []
    for n, resource in fields(body):
        if n != 1:
            continue
        for n, scope in fields(resource):
            if n != 2:
                continue
            for n, span in fields(scope):
                if n == 2:
                    value = dict(fields(span))
                    spans.append(dict(trace_id=value[1].hex(), span_id=value[2].hex(), parent_span_id=value.get(4, b'').hex(), name=value.get(5, b'').decode()))
    return spans


url = 'https://github.com/open-telemetry/opentelemetry-dotnet-instrumentation/releases/download/v1.19.1/'
archive = OUT / 'opentelemetry-dotnet-instrumentation-windows.zip'
for name in [archive.name, 'checksums.txt']:
    urllib.request.urlretrieve(url + name, OUT / name)
checksums = (OUT / 'checksums.txt').read_text()
assert any(archive.name in line and digest(archive) in line for line in checksums.splitlines())
shutil.unpack_archive(archive, HOME)
loader = HOME / 'net/OpenTelemetry.AutoInstrumentation.Loader.dll'
original = loader.read_bytes()
patch = base64.b64decode((HERE / 'loader-under-test.base64').read_text())
assert hashlib.sha256(patch).hexdigest() == EXPECTED
probe_hashes = {str(p.relative_to(HOME)): digest(p) for p in HOME.rglob('*') if p.is_file()}

fixture = OUT / 'fixture'
fixture.mkdir(exist_ok=True)
for name in ['Probe.csproj', 'Program.cs']:
    shutil.copy2(HERE / name, fixture / name)
for mode, contained, single in [('single', 'true', 'true'), ('fdd', 'false', 'false'), ('scd', 'true', 'false')]:
    command = ['dotnet', 'publish', str(fixture / 'Probe.csproj'), '-c', 'Release', '-r', 'win-x64', '--self-contained', contained, '-p:PublishSingleFile=' + single, '-p:PublishTrimmed=false', '-p:RuntimeFrameworkVersion=8.0.31', '-o', str(OUT / mode)]
    result = run(command, timeout=180)
    (OUT / f'build-{mode}.txt').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr

results = []
for case, mode, patched, service in [('original-single-console', 'single', False, False), ('original-single-service', 'single', False, True), ('patched-single-console', 'single', True, False), ('patched-single-service', 'single', True, True), ('patched-fdd-console', 'fdd', True, False), ('patched-scd-console', 'scd', True, False)]:
    loader.write_bytes(patch if patched else original)
    records = []
    requests = []
    collector_errors = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(dict(path=self.path, traceparent=self.headers.get('traceparent')))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ok')
        def do_POST(self):
            try:
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                if self.headers.get('Content-Encoding') == 'gzip':
                    body = gzip.decompress(body)
                records.append(dict(path=self.path, content_type=self.headers.get('Content-Type'), spans=decode_spans(body)))
                self.send_response(200)
                self.send_header('Content-Type', 'application/x-protobuf')
                self.send_header('Content-Length', '0')
                self.end_headers()
            except Exception as error:
                collector_errors.append(str(error))
                self.send_error(500)
        def log_message(self, *args):
            pass
    server = HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    logs = OUT / case
    logs.mkdir(exist_ok=True)
    report = logs / 'application.json'
    exe = OUT / mode / 'Probe.exe'
    before = digest(exe)
    settings = {
        'CORECLR_ENABLE_PROFILING': '1',
        'CORECLR_PROFILER': '{918728DD-259F-4A6A-AC2B-B85E1B658318}',
        'CORECLR_PROFILER_PATH_64': str(HOME / 'win-x64/OpenTelemetry.AutoInstrumentation.Native.dll'),
        'DOTNET_STARTUP_HOOKS': str(HOME / 'net/OpenTelemetry.AutoInstrumentation.StartupHook.dll'),
        'DOTNET_EnableDiagnostics': '1',
        'OTEL_DOTNET_AUTO_HOME': str(HOME),
        'OTEL_DOTNET_AUTO_LOG_DIRECTORY': str(logs),
        'OTEL_LOG_LEVEL': 'debug',
        'OTEL_SERVICE_NAME': case,
        'OTEL_TRACES_EXPORTER': 'otlp',
        'OTEL_METRICS_EXPORTER': 'none',
        'OTEL_LOGS_EXPORTER': 'none',
        'OTEL_TRACES_SAMPLER': 'always_on',
        'OTEL_DOTNET_AUTO_TRACES_ADDITIONAL_SOURCES': 'SingleFileFix.Probe',
        'OTEL_EXPORTER_OTLP_PROTOCOL': 'http/protobuf',
        'OTEL_EXPORTER_OTLP_ENDPOINT': f'http://127.0.0.1:{server.server_port}/otel',
        'OTEL_BSP_SCHEDULE_DELAY': '100',
        'PROBE_URL': f'http://127.0.0.1:{server.server_port}/business',
        'PROBE_RESULT': str(report),
    }
    status = {}
    if not service:
        environment = {k: v for k, v in os.environ.items() if not k.startswith(('OTEL_', 'CORECLR_', 'COR_', 'DOTNET_STARTUP', 'DOTNET_ADDITIONAL', 'DOTNET_SHARED'))}
        environment.update(settings)
        process = run([str(exe)], env=environment, timeout=45)
        (logs / 'console.txt').write_text(process.stdout + process.stderr)
        status['exit_code'] = process.returncode
    else:
        service_name = 'OtelSingleFileValidation' + ('Fixed' if patched else 'Original')
        create = run(['sc.exe', 'create', service_name, 'binPath=', f'"{exe}" --service {service_name}', 'start=', 'demand'], timeout=30)
        assert create.returncode == 0, create.stdout + create.stderr
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 'SYSTEM\\CurrentControlSet\\Services\\' + service_name, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, 'Environment', 0, winreg.REG_MULTI_SZ, [k + '=' + v for k, v in settings.items()])
            start = run(['sc.exe', 'start', service_name], timeout=40)
            (logs / 'service-start.txt').write_text(start.stdout + start.stderr)
            status['service_start_exit'] = start.returncode
            deadline = time.monotonic() + (20 if patched else 5)
            while not report.exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            query = run(['sc.exe', 'queryex', service_name], timeout=15)
            (logs / 'service-query.txt').write_text(query.stdout + query.stderr)
            status['service_running'] = 'RUNNING' in query.stdout
            status['service_pid'] = int(re.search(r'PID\s*:\s*(\d+)', query.stdout).group(1)) if re.search(r'PID\s*:\s*(\d+)', query.stdout) else 0
        finally:
            run(['sc.exe', 'stop', service_name], timeout=20)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                query = run(['sc.exe', 'query', service_name], timeout=10)
                if 'STOPPED' in query.stdout:
                    break
                time.sleep(0.2)
            if status.get('service_pid'):
                # Flush OTLP and release the loaded probe DLL before the next case.
                run(['powershell', '-NoProfile', '-Command', f'Wait-Process -Id {status["service_pid"]} -Timeout 15 -ErrorAction SilentlyContinue'], timeout=20)
            delete = run(['sc.exe', 'delete', service_name], timeout=15)
            (logs / 'service-delete.txt').write_text(delete.stdout + delete.stderr)
    server.shutdown()
    server.server_close()
    application = json.loads(report.read_text()) if report.exists() else None
    contents = '\n'.join(p.read_text(errors='replace') for p in logs.glob('*.log'))
    spans = [s for record in records for s in record['spans']]
    matching_http = [s for s in spans if any(q['traceparent'] and q['traceparent'].split('-')[1:3] == [s['trace_id'], s['span_id']] for q in requests)]
    root_spans = [s for s in spans if s['name'] == 'business-root']
    parent_matches = bool(root_spans and any(s['parent_span_id'] == root['span_id'] and s['trace_id'] == root['trace_id'] for s in matching_http for root in root_spans))
    row = dict(case=case, service=service, application_sha256=before, application_unchanged=before == digest(exe), application=application, process=status, tracer_initialized='OpenTelemetry tracer initialized.' in contents, startup_failure='Error in StartupHook initialization' in contents, hresult_failure='0x80131621' in contents, fallback_used='retrying with the agent context' in contents, requests=requests, otlp=records, collector_errors=collector_errors, matching_http_span=bool(matching_http), parent_child_context_matches=parent_matches)
    results.append(row)
    (OUT / 'results.json').write_text(json.dumps(dict(platform=platform.platform(), patch_sha256=EXPECTED, results=results), indent=2))
    print(json.dumps(row), flush=True)
    assert row['application_unchanged'] and not collector_errors
    if patched:
        assert application and application['success'], row
        if mode == 'fdd':
            # Framework-dependent apps use the installed .NET 8 servicing patch.
            assert application['runtime'].startswith('8.0.'), row
        else:
            # The customer-relevant bundled runtime must be exactly 8.0.31.
            assert application['runtime'] == '8.0.31', row
        assert row['tracer_initialized'] and not row['startup_failure'] and row['matching_http_span'] and parent_matches, row
        assert any(record['path'] == '/otel/v1/traces' for record in records), row
        if service:
            assert status['service_start_exit'] == 0 and status['service_running'], row
        else:
            assert status['exit_code'] == 0, row
    else:
        assert row['startup_failure'] and row['hresult_failure'] and not row['tracer_initialized'], row

changed = [str(p.relative_to(HOME)) for p in HOME.rglob('*') if p.is_file() and probe_hashes[str(p.relative_to(HOME))] != digest(p)]
assert changed == ['net\\OpenTelemetry.AutoInstrumentation.Loader.dll'], changed
single = [r for r in results if 'single' in r['case']]
assert len({r['application_sha256'] for r in single}) == 1
summary = dict(platform=platform.platform(), self_contained_runtime='8.0.31', patch_sha256=EXPECTED, changed_probe_files=changed, single_file_exe_unchanged=True, results=results, passed=True)
(OUT / 'results.json').write_text(json.dumps(summary, indent=2))
print('PASS: real Windows, same single-file EXE, only the delivered Loader DLL replaced; console and Windows Service OTLP traces verified.')
