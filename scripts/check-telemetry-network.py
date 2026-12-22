#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "PyYAML==6.0.5",
# ]
# ///
"""Check that the telemetry store does not publish a host port."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    sys.exit(1)


def dig(obj: Any, *keys: Any) -> Any:
    current = obj
    for key in keys:
        if isinstance(current, dict):
            if key not in current:
                return None
            current = current[key]
        elif isinstance(current, list) and isinstance(key, int):
            if key < 0 or key >= len(current):
                return None
            current = current[key]
        else:
            return None
    return current


def run_helm(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["helm", *args],
        text=True,
        capture_output=True,
        check=False,
    )


def load_yaml_stream(text: str) -> list[dict[str, Any]]:
    return [doc for doc in yaml.safe_load_all(text) if doc is not None]


def find_resource(
    resources: list[dict[str, Any]],
    kind: str,
    name: str | None = None,
) -> dict[str, Any] | None:
    for item in resources:
        if item.get("kind") != kind:
            continue
        if name is not None and dig(item, "metadata", "name") != name:
            continue
        return item
    return None


def main() -> None:
    compose = yaml.safe_load(
        Path("server/deploy/compose/compose.yaml").read_text(encoding="utf-8")
    )
    store = compose["services"]["openobserve"]
    if "ports" in store or "network_mode" in store:
        fail("OpenObserve must not publish ports or use network_mode")
    if dig(store, "healthcheck", "test") != ["CMD", "/openobserve-health"]:
        fail("OpenObserve must use the exec-form health probe")

    quadlet = Path("server/deploy/quadlet/zorva-openobserve.container").read_text(
        encoding="utf-8"
    )
    networks = re.findall(
        r"^\s*Network\s*=\s*([^\s#]+)\s*$", quadlet, flags=re.IGNORECASE | re.MULTILINE
    )
    if (
        re.search(
            r"^\s*(PublishPort|PodmanArgs)\s*=",
            quadlet,
            flags=re.IGNORECASE | re.MULTILINE,
        )
        or networks != ["zorva.network"]
    ):
        fail(
            "OpenObserve Quadlet must use only zorva.network and must not publish ports or use PodmanArgs"
        )
    if not re.search(
        r'^\s*HealthCmd\s*=\s*\["CMD",\s*"/openobserve-health"\]\s*$',
        quadlet,
        flags=re.MULTILINE,
    ):
        fail("OpenObserve Quadlet must use the exec-form health probe")

    chart = "server/deploy/helm/zorva"
    options = [
        "--set",
        "image=example/server",
        "--set",
        "serverSecret=server",
        "--set",
        "tlsSecret=tls",
        "--set",
        "telemetry.existingSecret=telemetry",
    ]

    lint_result = run_helm("lint", chart, *options)
    if lint_result.returncode != 0:
        fail(f"Helm lint failed: {lint_result.stderr}")

    rendered_result = run_helm("template", "test", chart, *options)
    if rendered_result.returncode != 0:
        fail(f"Helm template failed: {rendered_result.stderr}")
    resources = load_yaml_stream(rendered_result.stdout)

    store_service = find_resource(resources, "Service", "test-openobserve")
    if dig(store_service, "spec", "type") != "ClusterIP":
        fail("OpenObserve Helm Service must be ClusterIP")

    store_sts = find_resource(resources, "StatefulSet", "test-openobserve")
    server_dep = find_resource(resources, "Deployment", "test-server")
    claim = find_resource(resources, "PersistentVolumeClaim", "test-openobserve-data")
    if dig(claim, "metadata", "annotations", "helm.sh/resource-policy") != "keep":
        fail("OpenObserve data claim must survive chart removal")

    volumes = dig(store_sts, "spec", "template", "spec", "volumes") or []
    if not any(
        dig(volume, "persistentVolumeClaim", "claimName") == "test-openobserve-data"
        for volume in volumes
    ):
        fail("OpenObserve must use its persistent data claim")

    store_env = dig(store_sts, "spec", "template", "spec", "containers", 0, "env") or []
    server_env = (
        dig(server_dep, "spec", "template", "spec", "containers", 0, "env") or []
    )
    secret_reference = {"name": "telemetry", "key": "ZORVA_O2_PASSWORD"}
    store_password = next(
        (entry for entry in store_env if entry.get("name") == "ZO_ROOT_USER_PASSWORD"),
        None,
    )
    server_password = next(
        (entry for entry in server_env if entry.get("name") == "ZORVA_O2_PASSWORD"),
        None,
    )
    if (
        dig(store_password, "valueFrom", "secretKeyRef") != secret_reference
        or dig(server_password, "valueFrom", "secretKeyRef") != secret_reference
    ):
        fail("Server and store must use the same telemetry password Secret")

    if not any(
        entry.get("name") == "ZORVA_O2_URL"
        and entry.get("value") == "http://test-openobserve:5080"
        for entry in server_env
    ):
        fail("Server must use the private store Service")

    if any(
        item.get("kind") == "Ingress" and "test-openobserve" in json.dumps(item)
        for item in resources
    ):
        fail("OpenObserve must not have an Ingress")

    policy = find_resource(resources, "NetworkPolicy", "test-openobserve")
    expected_target = {
        "app.kubernetes.io/instance": "test",
        "app.kubernetes.io/component": "openobserve",
    }
    if (
        dig(policy, "spec", "podSelector", "matchLabels") != expected_target
        or dig(policy, "spec", "policyTypes") != ["Ingress"]
    ):
        fail("OpenObserve policy must select only its store pods")

    expected_peer = {
        "podSelector": {
            "matchLabels": {
                "app.kubernetes.io/instance": "test",
                "app.kubernetes.io/component": "server",
            }
        }
    }
    expected_ingress = [
        {
            "from": [expected_peer],
            "ports": [{"protocol": "TCP", "port": 5080}],
        }
    ]
    if dig(policy, "spec", "ingress") != expected_ingress:
        fail("OpenObserve ingress must allow only the release server pods")

    disabled_result = run_helm(
        "template", "test", chart, *options, "--set", "telemetry.enabled=false"
    )
    if disabled_result.returncode != 0:
        fail(f"Helm template with telemetry disabled failed: {disabled_result.stderr}")
    disabled_resources = load_yaml_stream(disabled_result.stdout)
    if any(
        dig(item, "metadata", "name") in {"test-openobserve", "test-openobserve-data"}
        for item in disabled_resources
    ):
        fail("Disabled telemetry must not deploy OpenObserve resources")
    disabled_server = find_resource(disabled_resources, "Deployment", "test-server")
    if disabled_server is None:
        fail("Disabled telemetry must still deploy the server Deployment")
    disabled_server_env = (
        dig(disabled_server, "spec", "template", "spec", "containers", 0, "env") or []
    )
    if any(entry.get("name") == "ZORVA_O2_URL" for entry in disabled_server_env):
        fail("Disabled telemetry must not configure the store URL")

    missing_result = run_helm(
        "template", "test", chart, *options, "--set", "telemetry.existingSecret="
    )
    if missing_result.returncode == 0:
        fail("Enabled telemetry must require a password Secret")

    long_release = "a" * 53
    long_result = run_helm("template", long_release, chart, *options)
    if long_result.returncode != 0:
        fail(f"Helm template with a long release name failed: {long_result.stderr}")
    long_resources = load_yaml_stream(long_result.stdout)
    long_store = find_resource(long_resources, "StatefulSet")
    store_name = dig(long_store, "metadata", "name")
    if (
        not store_name
        or len(f"{store_name}-0") > 63
        or dig(long_store, "spec", "serviceName") != store_name
    ):
        fail("OpenObserve pod name must fit in 63 characters")
    if find_resource(long_resources, "Service", store_name) is None:
        fail("OpenObserve Service name must match its StatefulSet")

    other_release = ("a" * 52) + "b"
    other_result = run_helm("template", other_release, chart, *options)
    if other_result.returncode != 0:
        fail(
            f"Helm template with a second long release name failed: {other_result.stderr}"
        )
    other_store = find_resource(load_yaml_stream(other_result.stdout), "StatefulSet")
    if dig(other_store, "metadata", "name") == store_name:
        fail("Long release names must not share an OpenObserve store name")

    invalid_result = run_helm(
        "template", "test", chart, *options, "--set", "telemetry.retentionDays=2"
    )
    if invalid_result.returncode == 0:
        fail("Helm must reject retention values that the server cannot use")

    zero_result = run_helm(
        "template", "test", chart, *options, "--set", "telemetry.retentionDays=0"
    )
    if zero_result.returncode == 0:
        fail("Helm must reject a zero retention period for OpenObserve")

    print("OpenObserve has no published host port.")


if __name__ == "__main__":
    main()
