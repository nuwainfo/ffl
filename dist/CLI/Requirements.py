#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
#
# FastFileLink CLI - Fast, no-fuss file sharing
# Copyright (C) 2025-2026 FastFileLink contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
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
