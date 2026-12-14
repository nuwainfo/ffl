# Build native executables

Build FastFileLink from the public source checkout using Conda (Python 3.12), Rust/Cargo (rustup), and PyApp. The scripts download PyApp and the platform-specific Python dependencies, build a wheel, and bundle it with the Python runtime. They produce native CLI executables using the existing `FileShare.FFL:main` entry point.

Use a dedicated build environment and keep network access to GitHub, Conda, PyPI, and crates.io available during the build.

The existing `BuildCLI.sh` and `BuildCLI.bat` entry points select the public build when the Features addon is absent. Public builds use a separate workspace and the checked-in public assets. The full-source release workflow continues to use the original build steps and environment.

Both public build scripts accept `REQUIREMENTS.txt` and `requirements.txt`, including on WSL. The uppercase filename takes precedence. The full-source Bash build also accepts either filename; the full-source Windows build continues to use the caller's prepared Conda environment.

## Linux (x86_64)

Install Conda, Rust, a C compiler, musl development tools (including `musl-gcc`), curl, and tar. Initialize Conda for Bash or set `CONDA_BASE` to its installation directory.

```bash
git clone https://github.com/nuwainfo/ffl.git
cd ffl
bash dist/BuildCLI.sh linux
./dist/CLI/linux/ffl --help
```

The output is `dist/CLI/linux/ffl`. The bundled Python and transport wheels require a compatible glibc-based target system.

## macOS (Apple Silicon)

Install Conda, Rust, Xcode Command Line Tools, and Rosetta for the Intel Python environment. The script builds both Apple Silicon and Intel executables.

```bash
git clone https://github.com/nuwainfo/ffl.git
cd ffl
bash dist/BuildCLI.sh darwin
./dist/CLI/darwin/ffl_aarch64 --help
```

Outputs: `dist/CLI/darwin/ffl_aarch64` and `dist/CLI/darwin/ffl_x86_64`.

## Windows (x64)

Install Conda, Rust with the MSVC toolchain, and Visual Studio C++ Build Tools. Run these commands in a Conda-enabled Command Prompt:

```bat
git clone https://github.com/nuwainfo/ffl.git
cd ffl
conda create -n ffl_build python=3.12 -y
dist\BuildCLI.bat ffl_build
dist\CLI\windows\ffl.exe --help
```

The output is `dist/CLI/windows/ffl.exe`. The script installs dependencies into the named build environment.

## Build tests

With Python, setuptools and wheel installed:

```bash
python -m unittest tests.BuildPackagingTest
```

The regression tests exercise requirements filename selection, public/full-source build dispatch, wheel packaging from an arbitrary checkout directory, isolation from neighboring files, and runtime preparation without commercial addons. For each native target, run the generated executable's `--help` and `--version`, then perform a LAN share/download and verify the downloaded bytes.

The APE executable (`ffl.com` / `fflo.com`) uses a separate Cosmopolitan build toolchain.
