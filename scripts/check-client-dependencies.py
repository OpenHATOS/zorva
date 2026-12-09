"""Reject server packages in the client workspace's Cargo dependency graph."""

import json
from pathlib import Path
import sys


metadata = json.load(sys.stdin)
server_root = (Path(metadata["workspace_root"]).parent / "server").resolve()

# Full cargo metadata includes workspace members and resolved dependencies,
# including build, dev and transitive packages.
server_packages = sorted(
    package["manifest_path"]
    for package in metadata["packages"]
    if package["source"] is None
    and Path(package["manifest_path"]).resolve().is_relative_to(server_root)
)

if server_packages:
    sys.exit("Client dependency graph contains server packages:\n" + "\n".join(server_packages))
