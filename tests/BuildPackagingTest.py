#!/usr/bin/env python
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import shutil
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]


class BuildPackagingTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ffl-build-test-")
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.checkout = self.workspace / "arbitrary checkout"
        files = {
            "FFL.py": "def main(): pass\n",
            "bases/__init__.py": "",
            "bases/Kernel.py": "PUBLIC_VERSION = '1.2.3'\n",
            "addons/__init__.py": "addons = []\n",
            "static/js/example.js": "/* example */\n",
            "locales/en/LC_MESSAGES/messages.po": "# example\n",
        }
        for name, content in files.items():
            path = self.checkout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        for name in ("CLI/Setup.py", "CLI/BuildWheel.py", "CLI/Requirements.py", "DistUtils.py"):
            path = self.checkout / "dist" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "dist" / name, path)

    def runPython(self, *args, check=True):
        return subprocess.run(
            [sys.executable, *map(str, args)], cwd=self.workspace,
            check=check, capture_output=True, text=True,
        )

    def testRequirementsFilenameVariants(self):
        resolver = self.checkout / "dist/CLI/Requirements.py"
        for name in ("requirements.txt", "REQUIREMENTS.txt"):
            with self.subTest(name=name):
                path = self.checkout / name
                path.write_text("example-dependency\n", encoding="utf-8")
                try:
                    result = self.runPython(resolver, self.checkout)
                    self.assertEqual(result.stdout.strip(), name)
                finally:
                    path.unlink()

    def testRequirementsMissing(self):
        result = self.runPython(self.checkout / "dist/CLI/Requirements.py",
                                self.checkout, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Neither REQUIREMENTS.txt nor requirements.txt", result.stderr)
        self.assertEqual(result.stdout, "")

    def testRequirementsPrecedenceOnCaseSensitiveFilesystem(self):
        lower = self.checkout / "requirements.txt"
        upper = self.checkout / "REQUIREMENTS.txt"
        lower.write_text("public\n", encoding="utf-8")
        if upper.exists():
            self.skipTest("Case-insensitive filesystem")
        upper.write_text("full-source\n", encoding="utf-8")
        result = self.runPython(self.checkout / "dist/CLI/Requirements.py", self.checkout)
        self.assertEqual(result.stdout.strip(), "REQUIREMENTS.txt")
        self.assertEqual(lower.read_text(encoding="utf-8"), "public\n")
        self.assertEqual(upper.read_text(encoding="utf-8"), "full-source\n")

    def testShellPublicDispatchAndArguments(self):
        if sys.platform == "win32" or shutil.which("bash") is None:
            self.skipTest("Bash required")
        dist = self.checkout / "dist"
        shutil.copy2(ROOT / "dist/BuildCLI.sh", dist / "BuildCLI.sh")
        # Probe dispatch without starting Conda, downloading or compiling.
        (dist / "BuildPublicCLI.sh").write_text(
            '#!/bin/bash\nprintf "%s\\n" "$@"\nexit 23\n', encoding="utf-8"
        )
        result = subprocess.run(
            ["bash", str(dist / "BuildCLI.sh"), "linux", "manyLinux"],
            cwd=self.workspace, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 23)
        self.assertEqual(result.stdout.splitlines(), ["linux", "manyLinux"])

    def testShellFullSourceDispatch(self):
        if sys.platform == "win32" or shutil.which("bash") is None:
            self.skipTest("Bash required")
        dist = self.checkout / "dist"
        shutil.copy2(ROOT / "dist/BuildCLI.sh", dist / "BuildCLI.sh")
        (self.checkout / "addons/Features.py").touch()
        (dist / "BuildPublicCLI.sh").write_text("exit 23\n", encoding="utf-8")
        tools = self.workspace / "tools"
        tools.mkdir()
        curl = tools / "curl"
        curl.write_text("#!/bin/bash\necho original-download-step\nexit 37\n",
                        encoding="utf-8")
        curl.chmod(0o755)
        env = {**os.environ, "HOME": str(self.workspace),
               "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
        result = subprocess.run(
            ["bash", str(dist / "BuildCLI.sh"), "linux", "manyLinux"],
            cwd=dist, capture_output=True, text=True, env=env,
        )
        self.assertEqual(result.returncode, 37)
        self.assertIn("original-download-step", result.stdout)

    def testWindowsPublicDispatchAndArguments(self):
        if sys.platform != "win32":
            self.skipTest("Windows CMD required")
        dist = self.checkout / "dist"
        shutil.copy2(ROOT / "dist/BuildCLI.bat", dist / "BuildCLI.bat")
        (dist / "BuildPublicCLI.bat").write_text(
            '@echo off\necho %~1\nexit /b 23\n', encoding="utf-8"
        )
        result = subprocess.run(
            [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c",
             'call "' + str(dist / "BuildCLI.bat") + '" ffl_build'],
            cwd=self.workspace, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 23)
        self.assertEqual(result.stdout.strip(), "ffl_build")

    def testWindowsFullSourceDispatch(self):
        if sys.platform != "win32":
            self.skipTest("Windows CMD required")
        dist = self.checkout / "dist"
        shutil.copy2(ROOT / "dist/BuildCLI.bat", dist / "BuildCLI.bat")
        (self.checkout / "addons/Features.py").touch()
        (dist / "BuildPublicCLI.bat").write_text("exit /b 23\n", encoding="utf-8")
        tools = self.workspace / "tools"
        tools.mkdir()
        (tools / "conda.bat").write_text(
            "@echo off\necho original-conda %*\nexit 37\n", encoding="utf-8"
        )
        env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
        result = subprocess.run(
            [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c",
             'call "' + str(dist / "BuildCLI.bat") + '" ffl_build'],
            cwd=dist, capture_output=True, text=True, env=env,
        )
        self.assertEqual(result.returncode, 37)
        self.assertIn("original-conda activate ffl_build", result.stdout)

    def testPublicWheelFromArbitraryCheckout(self):
        unrelated = self.workspace / "dist" / "keep.txt"
        unrelated.parent.mkdir()
        unrelated.write_text("keep", encoding="utf-8")
        privateAsset = self.workspace / "FileShareServer/static/js/private.js"
        privateAsset.parent.mkdir(parents=True)
        privateAsset.write_text("private asset", encoding="utf-8")
        output = self.workspace / "wheels"
        self.runPython(self.checkout / "dist/CLI/BuildWheel.py", "--output-dir", output)
        wheels = list(output.glob("ffl*.whl"))
        self.assertEqual(len(wheels), 1)
        with zipfile.ZipFile(wheels[0]) as archive:
            names = set(archive.namelist())
            self.assertTrue({
                "FileShare/__init__.py", "FileShare/FFL.py",
                "FileShare/bases/Kernel.py", "FileShare/addons/__init__.py",
                "FileShare/static/js/example.js",
                "FileShare/locales/en/LC_MESSAGES/messages.po",
            }.issubset(names))
            self.assertNotIn("FileShare/static/js/private.js", names)
            entry = next(name for name in names if name.endswith("/entry_points.txt"))
            self.assertIn(b"ffl = FileShare.FFL:main", archive.read(entry))
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "keep")
        self.assertFalse((self.checkout / "__init__.py").exists())
        self.assertFalse((self.workspace / "Setup.py").exists())

    def testPublicRuntimeCommandsWithoutFeaturesAddon(self):
        runtime = self.workspace / "runtime"
        # Windows normally copies an entire Conda environment. Test this path
        # with a small mock environment rather than copying the test interpreter.
        code = (
            "import runpy, sys; "
            "sys.prefix = sys.argv[1]; "
            "sys.argv = sys.argv[2:]; "
            "runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        source = self.workspace / "environment"
        source.mkdir()
        if sys.platform == "win32":
            (source / "keep.txt").write_text("keep", encoding="utf-8")
        else:
            runtime.mkdir()
            (runtime / "keep.txt").write_text("keep", encoding="utf-8")
        self.runPython("-c", code, source, self.checkout / "dist/DistUtils.py",
                       "pyapp", "clean", "--target-dir", runtime, "--keep-runtime")
        self.assertEqual((runtime / "keep.txt").read_text(encoding="utf-8"), "keep")
        self.runPython(self.checkout / "dist/DistUtils.py", "pyapp", "compress", runtime)
        with zipfile.ZipFile(self.workspace / "ffl_python.zip") as archive:
            self.assertEqual(archive.read("keep.txt"), b"keep")
        self.assertFalse(runtime.exists())


if __name__ == "__main__":
    unittest.main()
