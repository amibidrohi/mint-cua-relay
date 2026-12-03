#!/usr/bin/env python3
"""Build the deterministic Windows source payload used by install.ps1."""
from __future__ import annotations

import os
import sys
import tomllib
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = (
    "README.md",
    "pyproject.toml",
    "requirements.lock",
    "release-public-key.pem",
    "src",
    "hermes-plugin",
    "windows",
)
FIXED_TIME = (2020, 1, 1, 0, 0, 0)


def files() -> list[tuple[Path, PurePosixPath]]:
    result: list[tuple[Path, PurePosixPath]] = []
    for name in INCLUDE:
        source = ROOT / name
        candidates = [source] if source.is_file() else source.rglob("*")
        for candidate in candidates:
            if not candidate.is_file() or candidate.is_symlink():
                continue
            relative = PurePosixPath(candidate.relative_to(ROOT).as_posix())
            if (
                "__pycache__" in relative.parts
                or any(part.endswith(".egg-info") for part in relative.parts)
                or relative.suffix in {".pyc", ".pyo"}
            ):
                continue
            result.append((candidate, relative))
    return sorted(result, key=lambda item: str(item[1]))


def entry(name: str, mode: int = 0o644) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, FIXED_TIME)
    info.create_system = 3
    info.external_attr = (mode & 0xFFFF) << 16
    info.compress_type = zipfile.ZIP_STORED
    return info


def main() -> int:
    with (ROOT / "pyproject.toml").open("rb") as source:
        version = tomllib.load(source)["project"]["version"]
    if len(sys.argv) > 2:
        raise SystemExit(f"usage: {sys.argv[0]} [OUTPUT_DIRECTORY]")
    output = Path(sys.argv[1] if len(sys.argv) == 2 else ROOT / "dist").resolve()
    output.mkdir(parents=True, exist_ok=True)
    asset = output / f"mint-cua-relay-{version}-windows.zip"
    prefix = f"mint-cua-relay-{version}"
    temporary = asset.with_suffix(".zip.tmp")
    temporary.unlink(missing_ok=True)
    with zipfile.ZipFile(temporary, "w", allowZip64=False) as archive:
        archive.writestr(entry(f"{prefix}/VERSION"), f"{version}\n".encode())
        for source, relative in files():
            mode = 0o755 if relative.suffix == ".ps1" else 0o644
            archive.writestr(entry(f"{prefix}/{relative}", mode), source.read_bytes())
    os.replace(temporary, asset)
    print(asset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
