@echo off

set "publicBuild=1"
if exist "%~dp0..\addons\Features.py" set "publicBuild=0"
if exist "%~dp0..\addons\Features\__init__.py" set "publicBuild=0"
if "%publicBuild%"=="1" setlocal EnableExtensions DisableDelayedExpansion

if "%~1"=="" (
    echo Usage: BuildCLI.bat CONDA_ENV
    exit /b 1
)
cd /d "%~dp0" || exit /b 1
call conda activate %1 || exit /b 1
set PYTHONIOENCODING=utf-8

set currentDir=%CD%\..
set parentDir=%CD%\..\..
set "pyappDir=%currentDir%\pyapp"
if "%publicBuild%"=="0" goto :downloadPyapp

python -c "import sys, platform; assert sys.version_info[:2] == (3,12) and platform.machine().upper() == 'AMD64', 'Python 3.12 x64 required'" || exit /b 1
set "workDir=%TEMP%\ffl-build-%RANDOM%-%RANDOM%"
if exist "%workDir%" exit /b 1
mkdir "%workDir%" || exit /b 1
set "pyappDir=%workDir%\pyapp"
set "requirementsName="
for /f "delims=" %%I in ('python "%currentDir%\dist\CLI\Requirements.py" "%currentDir%"') do set "requirementsName=%%I"
if not defined requirementsName goto :failed
python -m pip install -r "%currentDir%\%requirementsName%" || goto :failed
python -m pip install "setuptools<81" wheel || goto :failed
cd /d "%workDir%" || goto :failed

:downloadPyapp
echo "Download, unzip and rename pyapp folder"

powershell -Command ^
"Invoke-WebRequest https://github.com/ofek/pyapp/releases/latest/download/source.zip -OutFile pyapp-source.zip; ^
7z x pyapp-source.zip; ^
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; ^
mv pyapp-v* $env:pyappDir;" || goto :failed

echo "Delete pyapp.zip"
del pyapp-source.zip
if "%publicBuild%"=="1" goto :publicWheel

echo "Copy server static folders (js, client, css, locales) to FileShare\static"
set serverStaticDir=%parentDir%\FileShareServer\static
set targetStaticDir=%currentDir%\static

if exist "%serverStaticDir%" (
    for %%f in (js client css locales) do (
        if exist "%serverStaticDir%\%%f" (
            echo Copying server static folder: %%f
            xcopy "%serverStaticDir%\%%f" "%targetStaticDir%\%%f\" /E /I /Y >nul
        ) else (
            echo Warning: Server static folder not found: %serverStaticDir%\%%f
        )
    )
) else (
    echo Warning: Server static directory not found: %serverStaticDir%
)

echo "Copy Setup.py"
copy "%currentDir%\dist\CLI\Setup.py" "%parentDir%" /Y

cd ..\..

echo "Build wheel"
python -m pip install --upgrade --force-reinstall wheel setuptools
python Setup.py bdist_wheel

set "wheelDir=%parentDir%\dist"
goto :installWheel

:publicWheel
cd /d "%currentDir%" || goto :failed
set "wheelDir=%workDir%\wheels"
mkdir "%wheelDir%" || goto :failed
python ".\dist\CLI\BuildWheel.py" --output-dir "%wheelDir%" || goto :failed

:installWheel
cd /d "%wheelDir%" || goto :failed
echo "Get wheel filename"
set "wheelFile="
for %%f in (ffl*.whl) do (
    set "wheelFile=%%f"
    goto :doneGet
)
:doneGet
if not defined wheelFile goto :failed
if not exist "%wheelFile%" goto :failed
echo "Installing wheel: %wheelFile%"
python -m pip install "%wheelFile%" --force-reinstall --no-warn-script-location || goto :failed
copy "%wheelFile%" "%pyappDir%" /Y || goto :failed

if "%publicBuild%"=="1" goto :prepareRuntime
cd /d "%parentDir%"
echo "Delete unused files"
rd /s /q dist
rd /s /q build
rd /s /q ffl.egg-info
del Setup.py

:prepareRuntime
cd /d "%currentDir%" || goto :failed
echo "Clean python environment"
set "copyEnv=%1_copy"
set "runtimeZip=%currentDir%\ffl_python.zip"
if "%publicBuild%"=="1" (
    set "copyEnv=%workDir%\runtime"
    set "runtimeZip=%workDir%\ffl_python.zip"
    python .\dist\DistUtils.py pyapp clean --target-dir "%workDir%\runtime" --keep-runtime || goto :failed
) else (
    python .\dist\DistUtils.py pyapp clean || goto :failed
)

cd /d "%copyEnv%" || goto :failed

echo "%copyEnv%"

call conda deactivate

if "%publicBuild%"=="1" goto :keepPython
powershell -Command ".\python.exe -m compileall --invalidation-mode=unchecked-hash -b -q Lib"
powershell -Command "Get-ChildItem -Path 'Lib' -Recurse -Filter *.py | Remove-Item -Force"
powershell -Command "Get-ChildItem -Path 'Lib' -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force"
powershell -Command "Rename-Item 'python.exe' 'ffl.exe'"
goto :editResource

:keepPython
copy /Y python.exe ffl.exe >nul || goto :failed

:editResource
powershell -Command ^
"Invoke-WebRequest https://github.com/electron/rcedit/releases/download/v2.0.0/rcedit-x64.exe -OutFile rcedit.exe; ^
.\rcedit.exe 'ffl.exe' --set-version-string 'FileDescription' 'FastFileLink CLI'"

del rcedit.exe

cd /d "%currentDir%" || goto :failed
call conda activate %1 || goto :failed

echo "Compress python environment"
python .\dist\DistUtils.py pyapp compress "%copyEnv%" || goto :failed
echo "Copy python.zip to pyapp"
copy "%runtimeZip%" "%pyappDir%" /Y || goto :failed
del "%runtimeZip%"

cd /d "%pyappDir%" || goto :failed
echo "Wrap exe"

powershell -Command ^
"$env:PYAPP_EXEC_SPEC = 'FileShare.FFL:main'; ^
$env:PYAPP_DISTRIBUTION_PATH = '.\ffl_python.zip'; ^
$env:PYAPP_PROJECT_NAME = 'ffl'; ^
$env:PYAPP_FULL_ISOLATION = '1'; ^
$env:PYAPP_DISTRIBUTION_EMBED = '1'; ^
$env:PYAPP_DISTRIBUTION_PYTHON_PATH = '.\ffl.exe'; ^
$env:PYAPP_DISTRIBUTION_SITE_PACKAGES_PATH = 'Lib\site-packages'; ^
$env:PYAPP_SKIP_INSTALL = '1'; ^
$env:PYAPP_PROJECT_PATH = '.\%wheelFile%'; ^
$env:PYAPP_PASS_LOCATION = '1'; ^
cargo clean;cargo build --release; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }" || goto :failed

cd /d "%currentDir%" || goto :failed

echo "Wait for pyapp.exe to be released..."
:waitExe
if exist "%pyappDir%\target\release\pyapp.exe" (
    copy "%pyappDir%\target\release\pyapp.exe" "%currentDir%\dist\CLI\windows\ffl_tmp.exe" /Y 2>nul
    if errorlevel 1 (
        timeout /t 1 >nul
        goto waitExe
    )
) else (
    echo "pyapp.exe not found, abort"
    goto :failed
)

if exist "%currentDir%\dist\CLI\windows\ffl.exe" del /f /q "%currentDir%\dist\CLI\windows\ffl.exe"
ren "%currentDir%\dist\CLI\windows\ffl_tmp.exe" "ffl.exe"

echo "Delete pyapp folder"
rd /s /q "%pyappDir%"
if "%publicBuild%"=="1" rd /s /q "%workDir%"
exit /b 0

:failed
cd /d "%currentDir%"
if "%publicBuild%"=="1" if defined workDir rd /s /q "%workDir%"
echo Build failed. 1>&2
exit /b 1

