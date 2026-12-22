#!/usr/bin/env python3
"""Check minimum versions between the unified crates before publication."""

import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
RELEASE_CRATES = {
    "zorva",
    "zorva-agent",
    "zorva-cli",
    "zorva-core",
    "zorva-ipc",
    "zorva-mesh",
    "zorva-protect",
    "zorva-relay",
    "zorva-script",
    "zorva-server",
}


def metadata(workspace):
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1",
         "--manifest-path", str(ROOT / workspace / "Cargo.toml")],
        cwd=ROOT,
        text=True,
    ))


def main():
    packages = [package for workspace in ("client", "server")
                for package in metadata(workspace)["packages"]
                if package["name"] in RELEASE_CRATES]
    by_name = {package["name"]: package for package in packages}
    if len(packages) != len(RELEASE_CRATES) or set(by_name) != RELEASE_CRATES:
        sys.exit("The unified release crate list does not match the workspaces")

    errors = []
    for package in packages:
        for dependency in package["dependencies"]:
            target = by_name.get(dependency["name"])
            if target is None:
                continue
            if dependency["path"] is None:
                errors.append(f'{package["name"]}: {dependency["name"]} is not a local dependency')
                continue
            expected_path = Path(target["manifest_path"]).parent.resolve()
            if Path(dependency["path"]).resolve() != expected_path:
                errors.append(f'{package["name"]}: unexpected path for {dependency["name"]}')
                continue
            version = target["version"]
            if dependency["req"] not in (f"^{version}", f"={version}"):
                errors.append(
                    f'{package["name"]}: {dependency["name"]} requires {dependency["req"]}; '
                    f'the local release version is {version}'
                )
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print("Unified release dependencies use the local package versions")


if __name__ == "__main__":
    main()
