#!/bin/bash
OS=$1
TARGET=$2
set -e
set -x
set -o pipefail

currentStep="INIT"

step() {
    currentStep="$1"
    echo
    echo "=============================="
    echo "▶ STEP: $currentStep"
    echo "=============================="
}

currentDir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
parentDir="$(dirname "$currentDir")"
cd "$currentDir"

publicBuild=1
if [ -f "$parentDir/addons/Features.py" ] || [ -f "$parentDir/addons/Features/__init__.py" ]; then
    publicBuild=0
fi

case "$OS" in
    darwin) platforms="aarch64 x86_64" ;;
    linux) platforms="x86_64" ;;
    *) echo "Usage: BuildCLI.sh darwin | linux [manyLinux]" >&2; exit 1 ;;
esac

pyappDir="$parentDir/pyapp_$OS"
if [ "$publicBuild" = 1 ]; then
    workDir="$(mktemp -d "${TMPDIR:-/tmp}/ffl-build.XXXXXXXX")"
    pyappDir="$workDir/pyapp_$OS"
    envPrefix=""
    cleanupPublic() {
        if [ -n "$envPrefix" ] && [ "${CONDA_PREFIX:-}" = "$envPrefix" ]; then
            conda deactivate || true
        fi
        rm -rf -- "$workDir"
    }
    trap cleanupPublic EXIT
fi
export PATH="$HOME/.cargo/bin:$PATH"

# Sets the per-platform names shared by the runtime and app build steps.
configurePlatform() {
    local platform="$1"

    envName="ffl_python_temp"
    runtimeArchive="ffl_python.tar.gz"
    condaSubdir=""

    case "$OS/$platform" in
        darwin/x86_64)
            envName="ffl_python_temp_x86_64"
            runtimeArchive="ffl_python_x86_64.tar.gz"
            condaSubdir="osx-64"
            rustTarget="x86_64-apple-darwin"
            outputName="ffl_x86_64"
            ;;
        darwin/aarch64)
            rustTarget="aarch64-apple-darwin"
            outputName="ffl_aarch64"
            ;;
        linux/x86_64)
            rustTarget="x86_64-unknown-linux-musl"
            outputName="ffl"
            ;;
    esac
}

downloadPyapp() {
    echo "Download, unzip and rename pyapp folder"

    local archive="$currentDir/pyapp-source.tar.gz"
    if [ "$publicBuild" = 1 ]; then archive="$workDir/pyapp-source.tar.gz"; fi
    curl -fL https://github.com/ofek/pyapp/releases/latest/download/source.tar.gz -o "$archive"

    rm -rf -- "$pyappDir"
    mkdir -p "$pyappDir"
    tar -xzf "$archive" --strip-components=1 -C "$pyappDir"
    rm -f "$archive"
}

createWheel() {
    local wheelDir
    if [ "$publicBuild" = 1 ]; then
        wheelDir="$workDir/wheels"
        rm -rf -- "$wheelDir"
        mkdir -p "$wheelDir"
        python3 "$currentDir/CLI/BuildWheel.py" --output-dir "$wheelDir"
    else
        cleanSetupFiles
        cp "$currentDir/CLI/Setup.py" "$parentDir/../"
        cd "$parentDir/.."
        python3 Setup.py bdist_wheel
        wheelDir="$(pwd)/dist"
    fi

    cd "$wheelDir"
    wheelFile=""
    for f in ffl*.whl; do
        if [ -f "$f" ]; then wheelFile="$f"; break; fi
    done
    if [ -z "$wheelFile" ]; then
        echo "No wheel file found!" >&2
        exit 1
    fi
    python3 -m pip install "$wheelFile" --force-reinstall --no-warn-script-location
    cp "$wheelFile" "$pyappDir/"
    export wheelFile

    if [ "$publicBuild" = 0 ]; then cleanSetupFiles; fi
    cd "$parentDir"
}

cleanSetupFiles() {
    local setupRoot="$parentDir/.."
    rm -rf "$setupRoot/dist" "$setupRoot/build" "$setupRoot/ffl.egg-info"
    rm -f "$setupRoot/Setup.py"
}

installRequirements() {
    local requirementsFile="$parentDir/REQUIREMENTS.txt"
    if [ ! -f "$requirementsFile" ]; then
        requirementsFile="$parentDir/requirements.txt"
    fi

    # GUI and PyInstaller packages are not part of the Linux CLI runtime.
    if [ "$OS" = "linux" ]; then
        local filtered
        filtered="$(mktemp)"
        awk 'tolower($0) !~ /pyinstaller|wxpython/' "$requirementsFile" > "$filtered"
        python3 -m pip install -r "$filtered"
        rm -f "$filtered"
    else
        python3 -m pip install -r "$requirementsFile"
    fi

    # Used only for DistUtils.py, not bundled in the final executable.
    if [ "$publicBuild" = 1 ]; then
        python3 -m pip install conda-pack 'setuptools<81' wheel
    else
        python3 -m pip install conda-pack setuptools wheel pip
    fi
}

createPythonTarGz() {
    local platform="$1"
    configurePlatform "$platform"

    unset CONDA_SUBDIR
    if [ -n "$condaSubdir" ]; then export CONDA_SUBDIR="$condaSubdir"; fi

    # Needed when building over ssh on the remote Linux host.
    if [ "$OS" = "linux" ] && { [ "$publicBuild" = 0 ] || ! command -v conda >/dev/null 2>&1; }; then
        source "${CONDA_BASE:-$HOME/miniconda3}/etc/profile.d/conda.sh"
    fi
    eval "$(conda shell.bash hook)"

    local envArgs envActivation
    if [ "$publicBuild" = 1 ]; then
        envPrefix="$workDir/env-$platform"
        envArgs=(-p "$envPrefix")
        envActivation="$envPrefix"
    else
        rm -rf "$envName"
        envArgs=(-n "$envName")
        envActivation="$envName"
    fi
    echo "Activating conda environment: $envActivation"
    # defaults only: conda-forge made the remote container's Linux CLI larger than the local WSL one.
    conda create "${envArgs[@]}" python=3.12 -y -c defaults --override-channels
    conda activate "$envActivation"
    export PYTHONIOENCODING=utf-8

    installRequirements
    createWheel # FileShare

    if [ "$publicBuild" = 1 ]; then cd "$workDir"; fi
    rm -f "$envName.tar.gz"
    conda-pack "${envArgs[@]}" -o "$envName.tar.gz" --ignore-missing-files
    mkdir -p "$envName"
    tar -xzf "$envName.tar.gz" -C "$envName"

    if [ "$publicBuild" = 0 ]; then
        echo "Clean python environment"
        python ./dist/DistUtils.py pyapp clean --target-dir "$envName"
    fi
    if [ "$TARGET" = "manyLinux" ]; then
        python "$currentDir/CLI/linux/RemoveSym.py" "$envName"
    fi

    cd "$envName"
    if [ "$publicBuild" = 1 ]; then
        rm -f bin/ffl
        cp -p bin/python3.12 bin/ffl
    else
        # Only macOS keeps going when a bundled module fails to byte-compile.
        python3 -m compileall --invalidation-mode=unchecked-hash -b -q lib || [ "$OS" = "darwin" ]
        find . -type f -name "*.py" -exec rm -f {} +
        mv bin/python3.12 bin/ffl
    fi

    tar -czf "../$runtimeArchive" .
    cd ..
    cp "$runtimeArchive" "$pyappDir/"

    cd "$parentDir"
    if [ "$publicBuild" = 1 ]; then conda deactivate; fi
    unset CONDA_SUBDIR
}

copyServerStatic() {
    if [ "$publicBuild" = 1 ]; then return; fi

    echo "Copy server static folders (js, client, css, locales) to FileShare/static"
    serverStaticDir="$parentDir/../FileShareServer/static"
    targetStaticDir="$parentDir/static"
    if [ ! -d "$serverStaticDir" ]; then
        echo "Warning: Server static directory not found: $serverStaticDir"
        return
    fi

    for folder in js client css locales; do
        if [ -d "$serverStaticDir/$folder" ]; then
            echo "Copying server static folder: $folder"
            cp -r "$serverStaticDir/$folder" "$targetStaticDir/"
        else
            echo "Warning: Server static folder not found: $serverStaticDir/$folder"
        fi
    done
}

createApp() {
    local platform="$1"
    configurePlatform "$platform"

    cd "$pyappDir"
    cargo clean
    echo "$wheelFile"

    export PYAPP_EXEC_SPEC='FileShare.FFL:main'
    export PYAPP_PROJECT_NAME='ffl'
    export PYAPP_PROJECT_PATH="./$wheelFile"
    export PYAPP_DISTRIBUTION_PATH="./$runtimeArchive"
    export PYAPP_DISTRIBUTION_EMBED='1'
    export PYAPP_DISTRIBUTION_PYTHON_PATH='./bin/ffl'
    export PYAPP_DISTRIBUTION_SITE_PACKAGES_PATH='./lib/python3.12/site-packages'
    export PYAPP_FULL_ISOLATION='1'
    export PYAPP_SKIP_INSTALL='1'
    export PYAPP_PASS_LOCATION='1'

    rustup target add "$rustTarget"
    cargo build --target="$rustTarget" --release
    cp "target/$rustTarget/release/pyapp" "$currentDir/CLI/$OS/$outputName"
    chmod +x "$currentDir/CLI/$OS/$outputName"

    cd "$parentDir"
}

cleanEnvironment() {
    if [ "$publicBuild" = 0 ]; then
        rm -rf ffl_python_temp ffl_python_temp_x86_64 "$pyappDir"
        rm -f ffl_python_temp.tar.gz ffl_python_temp_x86_64.tar.gz ffl_python.tar.gz ffl_python_x86_64.tar.gz
        conda deactivate
    fi

    echo "✅ Build complete: dist/CLI/$OS/ffl"
}


step "START build OS=$OS TARGET=${TARGET:-none}"

step "Download pyapp"
downloadPyapp

step "Copy server static"
copyServerStatic

for platform in $platforms; do
    step "Create Python env ($OS $platform${TARGET:+ / $TARGET})"
    createPythonTarGz "$platform"

    step "Build app ($OS $platform)"
    createApp "$platform"
done

step "Cleanup"
cleanEnvironment
