#!/usr/bin/env python
# SPDX-License-Identifier: Apache-2.0
"""Resolve the requirements filename for both full-source and public builds."""

from pathlib import Path
import sys


def resolveRequirements(sourceRoot: Path) -> Path:
    # Compare actual directory entries, even on a case-insensitive filesystem.
    names = {entry.name for entry in sourceRoot.iterdir() if entry.is_file()}
    for name in ("REQUIREMENTS.txt", "requirements.txt"):
        if name in names:
            return sourceRoot / name
    raise FileNotFoundError(
        f"Neither REQUIREMENTS.txt nor requirements.txt found in {sourceRoot}"
    )


if __name__ == "__main__":
    try:
        # Emit only the ASCII filename; callers retain their own checkout path.
        print(resolveRequirements(Path(sys.argv[1])).name)
    except OSError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
