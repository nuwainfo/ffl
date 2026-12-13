@echo off
setlocal EnableExtensions DisableDelayedExpansion

if "%~1"=="" (
    echo Usage: BuildCLI.bat CONDA_ENV
    exit /b 1
)
set "distDir=%~dp0"
for %%I in ("%distDir%..") do set "rootDir=%%~fI"
set "PYTHONIOENCODING=utf-8"
call conda activate "%~1" || exit /b 1
python -c "import sys, platform; assert sys.version_info[:2] == (3,12) and platform.machine().upper() == 'AMD64', 'Python 3.12 x64 required'" || exit /b 1
where cargo >nul 2>&1 || exit /b 1

set "workDir=%TEMP%\ffl-build-%RANDOM%-%RANDOM%"
if exist "%workDir%" exit /b 1
mkdir "%workDir%" || exit /b 1
pushd "%rootDir%" || exit /b 1

set "pyappDir=%workDir%\pyapp"
set "runtime=%workDir%\runtime"
set "wheelDir=%workDir%\wheels"
set "trimArg=--keep-runtime"
if exist "%rootDir%\addons\Features.py" set "trimArg="

echo Install dependencies
set "requirementsName="
for /f "delims=" %%I in ('python "%distDir%CLI\Requirements.py" "%rootDir%"') do set "requirementsName=%%I"
if not defined requirementsName goto :failed
echo Using %requirementsName%
python -m pip install -r "%rootDir%\%requirementsName%" || goto :failed
python -m pip install "setuptools<81" wheel || goto :failed

echo Download PyApp
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; Invoke-WebRequest https://github.com/ofek/pyapp/releases/latest/download/source.zip -OutFile (Join-Path $env:workDir 'source.zip'); Expand-Archive (Join-Path $env:workDir 'source.zip') (Join-Path $env:workDir 'source'); $source = @(Get-ChildItem (Join-Path $env:workDir 'source') -Directory); if ($source.Count -ne 1) { throw 'Unexpected PyApp archive layout' }; Move-Item $source[0].FullName $env:pyappDir" || goto :failed

echo Build and install wheel
mkdir "%wheelDir%" || goto :failed
python "%distDir%CLI\BuildWheel.py" --output-dir "%wheelDir%" || goto :failed
set "wheelFile="
for %%F in ("%wheelDir%\ffl*.whl") do set "wheelFile=%%~nxF"
if not defined wheelFile goto :failed
if not exist "%wheelDir%\%wheelFile%" goto :failed
python -m pip install --no-deps --force-reinstall --no-warn-script-location "%wheelDir%\%wheelFile%" || goto :failed
copy /Y "%wheelDir%\%wheelFile%" "%pyappDir%\" >nul || goto :failed

echo Prepare Python runtime
python "%distDir%DistUtils.py" pyapp clean --target-dir "%runtime%" %trimArg% || goto :failed
if not defined trimArg (
    python -m compileall --invalidation-mode=unchecked-hash -b -q "%runtime%\Lib" || goto :failed
    powershell -NoProfile -Command "$ErrorActionPreference='Stop'; Get-ChildItem -Path (Join-Path $env:runtime 'Lib') -Recurse -Filter *.py | Remove-Item -Force; Get-ChildItem -Path (Join-Path $env:runtime 'Lib') -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force" || goto :failed
    ren "%runtime%\python.exe" "ffl.exe" || goto :failed
) else (
    copy /Y "%runtime%\python.exe" "%runtime%\ffl.exe" >nul || goto :failed
)
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $editor=Join-Path $env:workDir 'rcedit.exe'; Invoke-WebRequest https://github.com/electron/rcedit/releases/download/v2.0.0/rcedit-x64.exe -OutFile $editor; & $editor (Join-Path $env:runtime 'ffl.exe') --set-version-string FileDescription 'FastFileLink CLI'; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }" || goto :failed

python "%distDir%DistUtils.py" pyapp compress "%runtime%" || goto :failed
move /Y "%workDir%\ffl_python.zip" "%pyappDir%\ffl_python.zip" >nul || goto :failed

echo Build PyApp
cd /d "%pyappDir%" || goto :failed
set "PYAPP_EXEC_SPEC=FileShare.FFL:main"
set "PYAPP_DISTRIBUTION_PATH=.\ffl_python.zip"
set "PYAPP_PROJECT_NAME=ffl"
set "PYAPP_FULL_ISOLATION=1"
set "PYAPP_DISTRIBUTION_EMBED=1"
set "PYAPP_DISTRIBUTION_PYTHON_PATH=.\ffl.exe"
set "PYAPP_DISTRIBUTION_SITE_PACKAGES_PATH=Lib\site-packages"
set "PYAPP_SKIP_INSTALL=1"
set "PYAPP_PROJECT_PATH=.\%wheelFile%"
set "PYAPP_PASS_LOCATION=1"
cargo build --release || goto :failed
copy /Y "target\release\pyapp.exe" "%distDir%CLI\windows\ffl.exe" >nul || goto :failed

popd
rd /s /q "%workDir%"
echo Build complete: %distDir%CLI\windows\ffl.exe
exit /b 0

:failed
popd
rd /s /q "%workDir%"
echo Build failed. 1>&2
exit /b 1
