#!/usr/bin/env python3
"""Write a CycloneDX SBOM for the Rust agent workspace from cargo metadata."""

from __future__ import annotations

import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="rust/Cargo.toml")
    parser.add_argument("--output", required=True)
    parser.add_argument("--cargo", default="cargo")
    args = parser.parse_args()

    metadata = json.loads(
        subprocess.run(
            [
                args.cargo,
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--manifest-path",
                args.manifest,
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    workspace = set(metadata.get("workspace_members") or [])
    components = []
    for package in sorted(metadata["packages"], key=lambda item: (item["name"], item["version"])):
        if package["id"] in workspace:
            continue
        components.append(
            {
                "type": "library",
                "name": package["name"],
                "version": package["version"],
                "purl": f"pkg:cargo/{package['name']}@{package['version']}",
                "licenses": [
                    {"license": {"id": package["license"]}}
                ]
                if package.get("license")
                else [],
            }
        )
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {
                "type": "application",
                "name": "tethergate-agent",
                "version": next(
                    package["version"]
                    for package in metadata["packages"]
                    if package["name"] == "tethergate-agent"
                ),
            },
            "tools": [{"name": "gen_sbom.py"}],
        },
        "components": components,
    }
    Path(args.output).write_text(json.dumps(document, indent=2) + "\n")
    print(f"[sbom] {args.output} ({len(components)} components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
