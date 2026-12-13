#!/bin/bash
set -e
set -o pipefail

OS=${1:-}
TARGET=${2:-}
currentDir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
rootDir="$(dirname "$currentDir")"
export PATH="$HOME/.cargo/bin:$PATH"
export PYTHONIOENCODING=utf-8

case "$OS" in
    linux)
        [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || {
            echo "The Linux build requires an x86_64 Linux host." >&2
            exit 1
        }
        ;;
    darwin)
        [ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || {
            echo "The macOS build requires an Apple Silicon host with Rosetta." >&2
            exit 1
        }
        ;;
    *)
        echo "Usage: BuildCLI.sh linux [manyLinux] | BuildCLI.sh darwin" >&2
        exit 1
        ;;
esac
if [ -n "$TARGET" ] && { [ "$OS" != linux ] || [ "$TARGET" != manyLinux ]; }; then
    echo "Unsupported build target: $TARGET" >&2
    exit 1
fi

if ! command -v conda >/dev/null 2>&1; then
    source "${CONDA_BASE:-$HOME/miniconda3}/etc/profile.d/conda.sh"
fi
eval "$(conda shell.bash hook)"
command -v rustup >/dev/null
command -v cargo >/dev/null

workDir="$(mktemp -d "${TMPDIR:-/tmp}/ffl-build.XXXXXXXX")"
pyappDir="$workDir/pyapp"
envPrefix=""
cleanup() {
    if [ -n "$envPrefix" ] && [ "${CONDA_PREFIX:-}" = "$envPrefix" ]; then
        conda deactivate || true
    fi
    rm -rf -- "$workDir"
}
trap cleanup EXIT

# Keep the release build's existing optimized runtime for full-source builds.
# Public builds retain the complete runtime and do not depend on private addons.
legacyTrim=0
if [ -f "$rootDir/addons/Features.py" ]; then
    legacyTrim=1
fi

echo "Download PyApp"
curl -fL https://github.com/ofek/pyapp/releases/latest/download/source.tar.gz -o "$workDir/pyapp.tar.gz"
mkdir -p "$pyappDir"
tar -xzf "$workDir/pyapp.tar.gz" --strip-components=1 -C "$pyappDir"

buildTarget() {
    local arch="$1" subdir="$2" rustTarget="$3" output="$4"
    local wheelDir="$workDir/wheels-$arch" runtime="$workDir/runtime-$arch"
    local archive="$workDir/runtime-$arch.tar.gz"
    local requirementsFile="$rootDir/requirements.txt"

    # Also accept the full-source tree's historical requirements filename.
    if [ ! -f "$requirementsFile" ]; then
        requirementsFile="$rootDir/REQUIREMENTS.txt"
    fi
    if [ "$OS" = linux ]; then
        local filtered="$workDir/requirements-linux.txt"
        awk 'tolower($0) !~ /pyinstaller|wxpython/' "$requirementsFile" > "$filtered"
        requirementsFile="$filtered"
    fi

    echo "Create Python environment ($arch)"
    envPrefix="$workDir/env-$arch"
    CONDA_SUBDIR="$subdir" conda create -p "$envPrefix" python=3.12 -y -c defaults --override-channels
    conda activate "$envPrefix"
    cd "$rootDir"
    python -m pip install -r "$requirementsFile"
    python -m pip install conda-pack 'setuptools<81' wheel

    echo "Build and install wheel ($arch)"
    mkdir -p "$wheelDir"
    python "$currentDir/CLI/BuildWheel.py" --output-dir "$wheelDir"
    local wheels=("$wheelDir"/ffl*.whl)
    if [ "${#wheels[@]}" -ne 1 ] || [ ! -f "${wheels[0]}" ]; then
        echo "Expected exactly one FFL wheel." >&2
        exit 1
    fi
    local wheelFile="$(basename "${wheels[0]}")"
    python -m pip install --no-deps --force-reinstall --no-warn-script-location "${wheels[0]}"
    cp "${wheels[0]}" "$pyappDir/$wheelFile"

    echo "Pack Python runtime ($arch)"
    conda-pack -p "$envPrefix" -o "$archive" --ignore-missing-files
    mkdir -p "$runtime"
    tar -xzf "$archive" -C "$runtime"

    if [ "$TARGET" = manyLinux ]; then
        python "$currentDir/CLI/linux/RemoveSym.py" "$runtime"
    fi
    if [ "$legacyTrim" = 1 ]; then
        python "$currentDir/DistUtils.py" pyapp clean --target-dir "$runtime"
        python -m compileall --invalidation-mode=unchecked-hash -b -q "$runtime/lib"
        find "$runtime" -type f -name "*.py" -delete
        mv "$runtime/bin/python3.12" "$runtime/bin/ffl"
    else
        # Retain the original interpreter and its symlinks for the public build.
        rm -f "$runtime/bin/ffl"
        cp -p "$runtime/bin/python3.12" "$runtime/bin/ffl"
    fi
    tar -czf "$pyappDir/ffl_python.tar.gz" -C "$runtime" .

    conda deactivate
    echo "Build PyApp ($rustTarget)"
    cd "$pyappDir"
    export PYAPP_PROJECT_PATH="./$wheelFile"
    export PYAPP_SKIP_INSTALL=1
    export PYAPP_DISTRIBUTION_SITE_PACKAGES_PATH='./lib/python3.12/site-packages'
    export PYAPP_DISTRIBUTION_PATH='./ffl_python.tar.gz'
    export PYAPP_DISTRIBUTION_PYTHON_PATH='./bin/ffl'
    export PYAPP_DISTRIBUTION_EMBED=1
    export PYAPP_FULL_ISOLATION=1
    export PYAPP_PROJECT_NAME=ffl
    export PYAPP_EXEC_SPEC='FileShare.FFL:main'
    export PYAPP_PASS_LOCATION=1
    rustup target add "$rustTarget"
    cargo clean
    cargo build --target="$rustTarget" --release
    cp "target/$rustTarget/release/pyapp" "$output"
    chmod +x "$output"
    echo "Build complete: $output"
}

if [ "$OS" = darwin ]; then
    buildTarget arm64 osx-arm64 aarch64-apple-darwin "$currentDir/CLI/darwin/ffl_aarch64"
    buildTarget x86_64 osx-64 x86_64-apple-darwin "$currentDir/CLI/darwin/ffl_x86_64"
else
    buildTarget x86_64 linux-64 x86_64-unknown-linux-musl "$currentDir/CLI/linux/ffl"
fi
