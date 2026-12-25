#!/usr/bin/env python3
"""Generate an integrity manifest; revision must name the commit holding code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy

parser = argparse.ArgumentParser()
parser.add_argument("revision", nargs="?", help="40-character source commit, or WORKTREE for CI")
parser.add_argument("--check", action="store_true", help="Verify the production manifest against this checkout")
args = parser.parse_args()
root = Path(__file__).resolve().parent
version = runpy.run_path(str(root / "panel/__init__.py"))["__version__"]
files = ["install.sh", "gremgr.sh", "legacy-restore.sh", "pair.py", "gremgr-worker.service", "gremgr-web.service", "gremgr-pair@.service", "gremgr-docker-sync.service", "gremgr-docker-sync.timer"]
files += ["gremgr-certificate.service", "gremgr-certificate.timer", "gremgr-nord-pilot.service", "prepare-xray-bundle.sh", "install-web-release.sh"]
files += [str(p.relative_to(root)) for p in root.glob("panel/**/*.py")]
files += [str(p.relative_to(root)) for p in (root / "panel/static").iterdir() if p.is_file()]
if args.check:
    saved = json.loads((root / "release.json").read_text())
    if saved.get("version") != version:
        raise SystemExit("Manifest version differs from the application version.")
    if not re.fullmatch(r"[0-9a-f]{40}", saved.get("revision", "")) or set(saved["files"]) != set(files):
        raise SystemExit("A complete production source revision is required.")
    for name in files:
        if hashlib.sha256((root/name).read_bytes()).hexdigest() != saved["files"][name]:
            raise SystemExit("Manifest mismatch: " + name)
    print("Verified production manifest: " + saved["revision"])
    raise SystemExit(0)
if not re.fullmatch(r"[0-9a-f]{40}|WORKTREE", args.revision or ""):
    raise SystemExit("Invalid revision.")
manifest = {"schema": 1, "version": version, "revision": args.revision,
            "files": {name: hashlib.sha256((root/name).read_bytes()).hexdigest() for name in sorted(files)}}
(root / "release.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(f"Release manifest: {len(files)} files, source {args.revision}")
