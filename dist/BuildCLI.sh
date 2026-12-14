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
case "$OS" in linux|darwin) ;; *) echo "Usage: BuildCLI.sh darwin | linux [manyLinux]" >&2; exit 1 ;; esac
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
        echo "Copy Setup.py"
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

    if [ "$publicBuild" = 0 ]; then
        cd "$parentDir/.."
        rm -rf dist
        rm -rf build
        rm -rf ffl.egg-info
        rm -f Setup.py
    fi
    cd "$parentDir"
}

createPythonTarGz() {
    local platform="${1:-native}"

    unset CONDA_SUBDIR
    envName="ffl_python_temp"

    if [ "$OS" = "darwin" ] && [ "$platform" = "x86_64" ]; then
        export CONDA_SUBDIR=osx-64
        envName="ffl_python_temp_x86_64"
    fi
    
    #在遠端主機ssh連線時用的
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
    conda create "${envArgs[@]}" python=3.12 -y -c defaults --override-channels  # 解決遠端容器打包 linux cli 比 本地 wsl 大的問題
    conda activate "$envActivation"

    export PYTHONIOENCODING=utf-8

    requirementsFile="$parentDir/REQUIREMENTS.txt"
    if [ ! -f "$requirementsFile" ]; then
        requirementsFile="$parentDir/requirements.txt"
    fi

    if [ "$publicBuild" = 1 ] && [ "$OS" = "linux" ]; then
        local filtered="$workDir/requirements-linux.txt"
        awk 'tolower($0) !~ /pyinstaller|wxpython/' "$requirementsFile" > "$filtered"
        requirementsFile="$filtered"
    elif [ "$OS" = "linux" ]; then
        cp "$requirementsFile" "$requirementsFile.bak"
        grep -vi -e "pyinstaller" "$requirementsFile" > "$requirementsFile.tmp"
        sed -ie "s/wxPython.*//g" "$requirementsFile.tmp"
        mv "$requirementsFile.tmp" "$requirementsFile"
    fi

    python3 -m pip install -r "$requirementsFile"
    # Used only for DistUtil.py not bundled in final executable.
    if [ "$publicBuild" = 1 ]; then
        python3 -m pip install conda-pack 'setuptools<81' wheel
    else
        python3 -m pip install conda-pack setuptools wheel pip
    fi

    if [ "$OS" = "linux" ] && [ "$publicBuild" = 0 ]; then
        mv "$requirementsFile.bak" "$requirementsFile"
    fi

    createWheel # FileShare

    if [ "$publicBuild" = 1 ]; then cd "$workDir"; fi
    rm -f "$envName.tar.gz"
    conda-pack "${envArgs[@]}" -o "$envName.tar.gz" --ignore-missing-files

    mkdir -p "$envName"
    tar -xzf "$envName.tar.gz" -C "$envName"

    if [ "$publicBuild" = 1 ]; then
        if [ "$TARGET" = "manyLinux" ]; then
            python "$currentDir/CLI/linux/RemoveSym.py" "$envName"
        fi
        cd "$envName"
        rm -f bin/ffl
        cp -p bin/python3.12 bin/ffl
    else
        echo "Clean python environment"
        python ./dist/DistUtils.py pyapp clean --target-dir "$envName"
        cd "$envName"
        if [ "$OS" = "darwin" ]; then
            python3 -m compileall --invalidation-mode=unchecked-hash -b -q lib || true
        elif [ "$TARGET" = "manyLinux" ]; then
            cd ..
            cp "$currentDir/CLI/linux/RemoveSym.py" "$parentDir/"
            python RemoveSym.py "$envName"
            cd "$envName"
            python3 -m compileall --invalidation-mode=unchecked-hash -b -q lib
        else
            python3 -m compileall --invalidation-mode=unchecked-hash -b -q lib
        fi
        find . -type f -name "*.py" -exec rm -f {} +
        mv bin/python3.12 bin/ffl
    fi

    if [ "$OS" = "darwin" ] && [ "$platform" = "x86_64" ]; then
        tarGzName="ffl_python_x86_64.tar.gz"
    else
        tarGzName="ffl_python.tar.gz"
    fi

    tar -czf "../$tarGzName" . 

    cd ..
    cp "$tarGzName" "$pyappDir/"
    cd "$parentDir"
    if [ "$publicBuild" = 1 ]; then conda deactivate; fi

    unset CONDA_SUBDIR
}

copyServerStatic() {
    if [ "$publicBuild" = 1 ]; then return; fi

    echo "Copy server static folders (js, client, css, locales) to FileShare/static"
    serverStaticDir="$parentDir/../FileShareServer/static"
    targetStaticDir="$parentDir/static"

    if [ -d "$serverStaticDir" ]; then
        for folder in js client css locales; do
            if [ -d "$serverStaticDir/$folder" ]; then
                echo "Copying server static folder: $folder"
                cp -r "$serverStaticDir/$folder" "$targetStaticDir/"
            else
                echo "Warning: Server static folder not found: $serverStaticDir/$folder"
            fi
        done
    else
        echo "Warning: Server static directory not found: $serverStaticDir"
    fi

}

createApp() {
    local platform="${1:-native}"
    cd "$pyappDir"

    cargo clean
    echo "$wheelFile"

    export PYAPP_PROJECT_PATH="./$wheelFile"
    export PYAPP_SKIP_INSTALL='1'
    export PYAPP_DISTRIBUTION_SITE_PACKAGES_PATH='./lib/python3.12/site-packages'
    export PYAPP_DISTRIBUTION_PATH='./ffl_python.tar.gz'
    export PYAPP_DISTRIBUTION_PYTHON_PATH='./bin/ffl'
    export PYAPP_DISTRIBUTION_EMBED='1'
    export PYAPP_FULL_ISOLATION='1'
    export PYAPP_PROJECT_NAME='ffl'
    export PYAPP_EXEC_SPEC='FileShare.FFL:main'
    export PYAPP_PASS_LOCATION='1'

    if [ "$OS" = "darwin" ] && [ "$platform" = "x86_64" ]; then
        export PYAPP_DISTRIBUTION_PATH='./ffl_python_x86_64.tar.gz'
        rustup target add x86_64-apple-darwin
        cargo build --target=x86_64-apple-darwin --release
        cp "target/x86_64-apple-darwin/release/pyapp" \
        "$currentDir/CLI/$OS/ffl_x86_64"
        chmod +x "$currentDir/CLI/$OS/ffl_x86_64"
    else
        export PYAPP_DISTRIBUTION_PATH='./ffl_python.tar.gz'
        if [ "$OS" = "darwin" ]; then
            rustup target add aarch64-apple-darwin
            cargo build --target=aarch64-apple-darwin --release
            cp "target/aarch64-apple-darwin/release/pyapp" \
            "$currentDir/CLI/$OS/ffl_aarch64"
            chmod +x "$currentDir/CLI/$OS/ffl_aarch64"
        else
            rustup target add x86_64-unknown-linux-musl
            cargo build --target=x86_64-unknown-linux-musl --release
            cp "target/x86_64-unknown-linux-musl/release/pyapp" "$currentDir/CLI/$OS/ffl"
        fi
    fi

    cd "$parentDir"
}

cleanEnvironment() {
    if [ "$publicBuild" = 0 ]; then
    rm -rf ffl_python_temp
    rm -rf pyapp_$OS
    rm -f ffl_python_temp.tar.gz
    rm -f ffl_python_temp_x86_64.tar.gz
    rm -f ffl_python.tar.gz
    rm -f ffl_python_x86_64.tar.gz
    conda deactivate
    fi

    echo "✅ Build complete: dist/CLI/$OS/ffl"
}


step "START build OS=$OS TARGET=${TARGET:-none}"

step "Download pyapp"
downloadPyapp

if [ "$OS" = "darwin" ]; then

    step "Copy server static"
    copyServerStatic

    step "Create Python env (darwin arm64)"
    createPythonTarGz "aarch"

    step "Build app (darwin arm64)"
    createApp "aarch"

    step "Create Python env (darwin x86_64)"
    createPythonTarGz "x86_64"

    step "Build app (darwin x86_64)"
    createApp "x86_64"

    step "Cleanup"
    cleanEnvironment

elif [ "$OS" = "linux" ]; then

    step "Copy server static"
    copyServerStatic

    step "Create Conda env (linux${TARGET:+ / $TARGET})"
    createPythonTarGz "x86_64"

    step "Build app (linux)"
    createApp "x86_64"

    step "Cleanup"
    cleanEnvironment

else
    echo "❌ Unknown OS: $OS"
    echo "Usage:"
    echo "  BuildCLI.sh darwin"
    echo "  BuildCLI.sh linux"
    echo "  BuildCLI.sh linux manyLinux"
    exit 1
fi





