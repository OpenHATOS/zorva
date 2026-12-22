#!/usr/bin/env python3
"""Minimal OpenObserve fixture for the Fedora VM telemetry scenario.

It records OTLP ingest bodies and answers the device summary and log search
queries only after the expected telemetry has arrived.
"""
import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MARKER = b"zorva-e2e-marker"
LOCK = threading.Lock()
STATE = {"metrics": [], "logs": [], "browser": []}


def device_id(sql):
    match = re.search(r'"?zorva_device_id"?\s*=\s*\'([^\']+)\'', sql)
    return match.group(1) if match else None


def schema():
    names = [
        "_timestamp",
        "zorva_device_id",
        "body",
        "severity",
        "systemd_unit",
        "syslog_identifier",
        "process_pid",
        "host_name",
    ]
    return {"name": "device_logs", "stream_type": "logs", "schema": [{"name": name} for name in names]}


def search(body):
    query = body.get("query", {})
    sql = query.get("sql", "")
    hits = []
    total = 0
    if '"device_logs"' in sql:
        did = device_id(sql)
        with LOCK:
            found = any(MARKER in item for item in STATE["logs"])
        if did and found and "zorva-e2e-marker" in sql:
            hits = [{
                "_timestamp": int(time.time() * 1_000_000),
                "zorva_device_id": did,
                "body": "zorva-e2e-marker",
                "severity": "err",
                "systemd_unit": "zorva-e2e-marker.service",
                "syslog_identifier": "logger",
                "process_pid": "1",
            }]
            total = 1
    elif '"system_cpu_utilization"' in sql:
        did = device_id(sql)
        with LOCK:
            metrics_seen = bool(STATE["metrics"])
        if did and metrics_seen:
            hits = [{
                "_timestamp": int(time.time() * 1_000_000),
                "zorva_device_id": did,
                "value": 0.25,
            }]
            total = 1
    return {"hits": hits, "total": total, "is_partial": False}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def send_json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        elif path == "/api/default/streams/device_logs/schema":
            self.send_json(200, schema())
        else:
            self.send_json(404, {"code": 404})

    def do_POST(self):
        path = urlparse(self.path).path
        body = self.read_body()
        if path == "/api/default/v1/metrics":
            with LOCK:
                STATE["metrics"].append(body)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/api/default/v1/logs":
            stream = self.headers.get("stream-name", "device_logs")
            with LOCK:
                if stream == "browser_telemetry":
                    STATE["browser"].append(body)
                else:
                    STATE["logs"].append(body)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/api/default/_search":
            try:
                payload = json.loads(body or b"{}")
                self.send_json(200, search(payload))
            except (ValueError, TypeError):
                self.send_json(400, {"code": 400})
        else:
            self.send_json(404, {"code": 404})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=15080)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
