#!/usr/bin/env python3
"""Pin the exact archives staged by the release workflow, before upload."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="GitHub owner/repository")
    parser.add_argument("tag", help="release tag, e.g. v0.5.4")
    parser.add_argument("directory", type=Path, help="directory of release archives")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", args.repository):
        parser.error("expected owner/repository")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag):
        parser.error("expected vMAJOR.MINOR.PATCH")

    manifest = Path("nix/release.json")
    release = json.loads(manifest.read_text())
    release["repository"] = args.repository
    release["version"] = args.tag[1:]
    for artifact in release["artifacts"].values():
        archive = args.directory / f"vaultwarden-cli-{artifact['target']}.tar.gz"
        if not archive.is_file() or not archive.stat().st_size:
            parser.error(f"missing or empty archive: {archive}")
        digest = hashlib.sha256(archive.read_bytes()).digest()
        artifact["hash"] = "sha256-" + base64.b64encode(digest).decode("ascii")

    # Leave existing pins intact if any platform is missing.
    manifest.write_text(json.dumps(release, indent=2) + "\n")


if __name__ == "__main__":
    main()
