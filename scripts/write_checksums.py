"""Write SHA-256 checksums for the PyInstaller bundle in dist/."""

from __future__ import annotations

import hashlib
from pathlib import Path


def main() -> int:
    dist = Path("dist")
    candidates = (dist / "InterceptX", dist / "InterceptX.app")
    bundle = next((path for path in candidates if path.is_dir()), None)
    if bundle is None:
        raise SystemExit("No PyInstaller bundle found in dist/")

    entries: list[str] = []
    for path in sorted(bundle.rglob("*")):
        if path.is_file():
            hasher = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(chunk)
            entries.append(f"{hasher.hexdigest()}  {path.relative_to(dist).as_posix()}")

    if not entries:
        raise SystemExit("The PyInstaller bundle contains no files")
    (dist / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")
    print(f"Wrote checksums for {len(entries)} files to dist/SHA256SUMS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
