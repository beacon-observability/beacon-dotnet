# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

"""Run with OTEL_DOTNET_AUTO_HOME, Docker, Python 3 and opentelemetry-proto."""

import os
import secrets
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest


class Collector(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/v1/traces"
        request = ExportTraceServiceRequest.FromString(self.rfile.read(int(self.headers["Content-Length"])))
        for resource in request.resource_spans:
            for scope in resource.scope_spans:
                for span in scope.spans:
                    self.server.spans.append((resource.resource, scope.scope, span))
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.end_headers()


def attributes(record):
    return {a.key: getattr(a.value, a.value.WhichOneof("value")) for a in record.attributes}


def check(server, ports, mapping=None, mode=None, exporter=None, sampled=True):
    server.spans = []
    home = Path(os.environ["OTEL_DOTNET_AUTO_HOME"]).resolve()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("OTEL_", "BEACON_"))}
    env.update(
        OTEL_DOTNET_AUTO_HOME=str(home),
        OTEL_SERVICE_NAME="alias-smoke",
        OTEL_RESOURCE_ATTRIBUTES="service.instance.id=fixture",
        OTEL_DOTNET_AUTO_LOGS_ENABLED="false",
        OTEL_DOTNET_AUTO_METRICS_ENABLED="false",
        OTEL_TRACES_SAMPLER="always_on" if sampled else "always_off",
        OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{server.server_port}",
        OTEL_EXPORTER_OTLP_PROTOCOL="http/protobuf",
    )
    for key, value in [
        ("BEACON_SERVICE_MAPPING", mapping),
        ("BEACON_DBM_PROPAGATION_MODE", mode),
        ("OTEL_TRACES_EXPORTER", exporter),
    ]:
        if value is not None:
            env[key] = value
    with tempfile.TemporaryDirectory() as logs:
        env["OTEL_DOTNET_AUTO_LOG_DIRECTORY"] = logs
        output = subprocess.check_output(
            [home / "instrument.sh", "dotnet", "bin/Debug/net10.0/DbmSmoke.dll", "aliases", *ports],
            text=True,
            env=env,
            timeout=60,
        )
        log = "".join(p.read_text() for p in Path(logs).glob("*Managed*"))
        assert log.count("BEACON_SERVICE_MAPPING") == int("secret" in (mapping or "")), log
        assert "secret" not in log and "[Error]" not in log, log

    if not sampled or exporter == "none":
        assert not server.spans
        return {}
    enabled = bool(mapping and mapping.strip())
    results = {}
    for resource, scope, span in server.spans:
        tags = attributes(span)
        sql = scope.name == "Npgsql"
        assert sql or scope.name == "OpenTelemetry.Instrumentation.StackExchangeRedis"
        assert span.kind == span.SPAN_KIND_CLIENT
        port = str(tags["server.port"])
        assert port in (ports[:2] if sql else ports[2:])
        assert tags["server.address"] == "127.0.0.1"
        assert tags.get("peer.service") == ("billing-db" if port in ports[::2] else None)
        assert tags.get("db.system.name", tags.get("db.system")) == ("postgresql" if sql else "redis")
        alias = "Orders DB" if sql else "Cache"
        assert tags.pop("db.system.alias", None) == (alias if enabled else None), tags
        trace, child, parent = span.trace_id.hex(), span.span_id.hex(), span.parent_span_id.hex()
        assert trace == port.zfill(32) and f"PARENT {trace} {parent}" in output
        assert f"START {trace} {child} {parent}" in output
        if sql and "db.query.text" in tags:
            line = next(s for s in output.splitlines() if s.startswith(f"SQL {port} "))
            if mode == "full":
                assert "db.system.alias='Orders%20DB'" in line
                assert f"traceparent='00-{trace}-{child}-01'" in line
            else:
                assert line == f"SQL {port} SELECT current_query()"
        identity = attributes(resource)
        assert identity["service.name"] == "alias-smoke"
        # These identify a new process and a fresh PostgreSQL session on each run.
        for key in ("process.pid", "process.creation.time"):
            identity.pop(key, None)
        tags.pop("db.npgsql.connection_id", None)
        key = (port, "db.query.text" in tags)
        assert key not in results
        results[key] = (identity, scope.name, scope.version, span.name, trace, span.flags, tags)
    assert all((port, i < 2) in results for i, port in enumerate(ports)), results
    return results


def exercise(ports):
    with HTTPServer(("127.0.0.1", 0), Collector) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            rules = "postgres=Orders DB,redis=Cache"
            baseline = check(server, ports)
            assert check(server, ports, " \t") == baseline
            assert check(server, ports, rules) == baseline
            assert check(server, ports, rules, "disabled", "otlp") == baseline
            assert check(server, ports, rules + ",secret,db2=x,ibm.db2=y", "full") == baseline
            check(server, ports, rules, sampled=False)
            check(server, ports, rules, exporter="none")
        finally:
            server.shutdown()
    print("Database alias OTLP checks passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization to enable assertions")
    os.chdir(Path(__file__).resolve().parent)
    subprocess.run(["dotnet", "build", "-m:2"], check=True)
    os.environ["PGPASSWORD"] = os.environ["POSTGRES_PASSWORD"] = secrets.token_hex(16)
    with ExitStack() as stack:
        ports = []
        for image, port, ready in [
            ("postgres:16.15", "5432", ["pg_isready", "-h", "127.0.0.1"]),
            ("redis:6.2.3-alpine", "6379", ["redis-cli", "ping"]),
        ]:
            for _ in range(2):
                container = subprocess.check_output(
                    [
                        "docker",
                        "run",
                        "-d",
                        "--cpus=0.5",
                        "-p",
                        f"127.0.0.1::{port}",
                        "-e",
                        "POSTGRES_PASSWORD",
                        image,
                    ],
                    text=True,
                ).strip()
                stack.callback(subprocess.run, ["docker", "rm", "-fv", container], check=True)
                address = subprocess.check_output(["docker", "port", container, port], text=True)
                ports.append(address.strip().split(":")[-1])
                for attempt in range(60):
                    if not subprocess.run(
                        ["docker", "exec", container, *ready], capture_output=True
                    ).returncode:
                        break
                    time.sleep(1)
                else:
                    raise TimeoutError(image)
        exercise(ports)
