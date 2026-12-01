"""Regenerate requirements.lock: the pinned runtime set for the production image (DOCKER-003).

Resolves ``.[observability]`` for linux CPython 3.12 on amd64 and arm64 with pip's resolver
(no install), fails if the two architectures disagree, and writes ``name==version`` pins.

    python scripts/lock_requirements.py            # rewrite requirements.lock
    python scripts/lock_requirements.py --check    # exit 1 if the lock is stale
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements.lock"
EXTRAS = ".[observability]"
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
HEADER = [
    "# Pinned runtime dependency set for the production image (linux, CPython 3.12, amd64 + arm64).",
    "# Resolved from pyproject.toml with extras [observability]. Regenerate: scripts/lock_requirements.py",
    "# The Dockerfile installs with: pip install -c requirements.lock '.[observability]'",
    "",
]


def resolve(machine: str, workdir: Path) -> dict[str, str]:
    report = workdir / f"{machine}.json"
    platforms = [f"manylinux_2_28_{machine}", f"manylinux_2_17_{machine}", f"manylinux2014_{machine}"]
    cmd = [sys.executable, "-m", "pip", "install", "--dry-run", "--quiet", "--ignore-installed",
           "--target", str(workdir / "t"), "--implementation", "cp", "--python-version", "3.12",
           "--abi", "cp312", "--only-binary=:all:", "--report", str(report)]
    for p in platforms:
        cmd += ["--platform", p]
    subprocess.run([*cmd, EXTRAS], cwd=ROOT, check=True)
    data = json.loads(report.read_text(encoding="utf-8"))
    return {i["metadata"]["name"].lower(): i["metadata"]["version"]
            for i in data["install"] if i["metadata"]["name"].lower() != "attestra"}


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        sets = {arch: resolve(machine, Path(tmp)) for arch, machine in ARCHES.items()}
    first, *rest = sets.values()
    for other in rest:
        if other != first:
            print("amd64 and arm64 resolve differently; pin the differing packages in pyproject.toml", file=sys.stderr)
            return 1
    text = "\n".join(HEADER + [f"{k}=={v}" for k, v in sorted(first.items())]) + "\n"
    if "--check" in sys.argv:
        if LOCK.read_text(encoding="utf-8") != text:
            print("requirements.lock is stale; run scripts/lock_requirements.py", file=sys.stderr)
            return 1
        return 0
    LOCK.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {LOCK} ({len(first)} packages)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
