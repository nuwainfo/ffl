#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Build the FileShare wheel in an isolated workspace."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def buildWheel(sourceRoot: Path, outputDir: Path):
    sourceRoot = sourceRoot.resolve()
    outputDir = outputDir.resolve()
    outputDir.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", ".git", ".env", ".env.*")

    with tempfile.TemporaryDirectory(prefix="ffl-wheel-") as tempDir:
        stage = Path(tempDir)
        package = stage / "FileShare"
        package.mkdir()

        # Preserve the existing entry point regardless of the checkout directory name.
        for source in sourceRoot.glob("*.py"):
            if source.name.lower() != "setup.py":
                shutil.copy2(source, package / source.name)
        (package / "__init__.py").touch(exist_ok=True)

        for name in ("bases", "addons", "static", "locales"):
            shutil.copytree(sourceRoot / name, package / name, ignore=ignore)

        shutil.copy2(sourceRoot / "dist" / "CLI" / "Setup.py", stage / "Setup.py")
        subprocess.run(
            [sys.executable, "Setup.py", "bdist_wheel", "--dist-dir", str(outputDir)],
            cwd=stage, check=True, env={**os.environ, "FFL_PUBLIC_WHEEL": "1"},
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    buildWheel(args.source_root, args.output_dir)


if __name__ == "__main__":
    main()
