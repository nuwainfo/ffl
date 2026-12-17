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
set "outputDir=%currentDir%\dist\CLI\windows"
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
rem A pyapp tree left by an earlier failed build would otherwise be wrapped again with its old wheel.
if exist "%pyappDir%\" rd /s /q "%pyappDir%"
if exist "%pyappDir%" del /f /q "%pyappDir%"
for /d %%D in (pyapp-v*) do rd /s /q "%%D"

call :download https://github.com/ofek/pyapp/releases/latest/download/source.zip pyapp-source.zip || goto :failed
7z x pyapp-source.zip || goto :failed
del pyapp-source.zip
for /d %%D in (pyapp-v*) do move "%%D" "%pyappDir%" >nul
if not exist "%pyappDir%\Cargo.toml" goto :failed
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

echo "Build wheel"
call :cleanSetupFiles
copy "%currentDir%\dist\CLI\Setup.py" "%parentDir%" /Y || goto :failed
cd /d "%parentDir%" || goto :failed
python -m pip install --upgrade --force-reinstall wheel setuptools || goto :failed
python Setup.py bdist_wheel || goto :failed
set "wheelDir=%parentDir%\dist"
goto :installWheel

:publicWheel
cd /d "%currentDir%" || goto :failed
set "wheelDir=%workDir%\wheels"
mkdir "%wheelDir%" || goto :failed
python ".\dist\CLI\BuildWheel.py" --output-dir "%wheelDir%" || goto :failed

:installWheel
cd /d "%wheelDir%" || goto :failed
set "wheelFile="
for %%f in (ffl*.whl) do set "wheelFile=%%f"
if not defined wheelFile goto :failed
echo "Installing wheel: %wheelFile%"
python -m pip install "%wheelFile%" --force-reinstall --no-warn-script-location || goto :failed
copy "%wheelFile%" "%pyappDir%" /Y || goto :failed
cd /d "%currentDir%" || goto :failed
if "%publicBuild%"=="0" call :cleanSetupFiles

echo "Clean python environment"
if "%publicBuild%"=="1" (
    set "copyEnv=%workDir%\runtime"
    set "runtimeZip=%workDir%\ffl_python.zip"
    python .\dist\DistUtils.py pyapp clean --target-dir "%workDir%\runtime" --keep-runtime || goto :failed
) else (
    set "copyEnv=%currentDir%\%1_copy"
    set "runtimeZip=%currentDir%\ffl_python.zip"
    python .\dist\DistUtils.py pyapp clean || goto :failed
)

cd /d "%copyEnv%" || goto :failed
call conda deactivate
if "%publicBuild%"=="1" (
    copy /Y python.exe ffl.exe >nul || goto :failed
) else (
    .\python.exe -m compileall --invalidation-mode=unchecked-hash -b -q Lib
    del /s /q Lib\*.py >nul
    for /d /r Lib %%D in (__pycache__) do if exist "%%D" rd /s /q "%%D"
    ren python.exe ffl.exe || goto :failed
)

call :download https://github.com/electron/rcedit/releases/download/v2.0.0/rcedit-x64.exe rcedit.exe || goto :failed
.\rcedit.exe ffl.exe --set-version-string FileDescription "FastFileLink CLI" || goto :failed
del rcedit.exe

echo "Compress python environment"
cd /d "%currentDir%" || goto :failed
call conda activate %1 || goto :failed
python .\dist\DistUtils.py pyapp compress "%copyEnv%" || goto :failed
copy "%runtimeZip%" "%pyappDir%" /Y || goto :failed
del "%runtimeZip%"

echo "Wrap exe"
call :buildPyapp || goto :failed

echo "Wait for pyapp.exe to be released..."
if not exist "%pyappDir%\target\release\pyapp.exe" goto :failed
:waitExe
copy "%pyappDir%\target\release\pyapp.exe" "%outputDir%\ffl_tmp.exe" /Y 2>nul
if errorlevel 1 (
    timeout /t 1 >nul
    goto :waitExe
)

if exist "%outputDir%\ffl.exe" del /f /q "%outputDir%\ffl.exe"
ren "%outputDir%\ffl_tmp.exe" "ffl.exe"

echo "Delete pyapp folder"
cd /d "%currentDir%"
rd /s /q "%pyappDir%"
if "%publicBuild%"=="1" rd /s /q "%workDir%"
exit /b 0

:failed
cd /d "%currentDir%"
if "%publicBuild%"=="1" if defined workDir rd /s /q "%workDir%"
echo Build failed. 1>&2
exit /b 1

:download
powershell -NoProfile -Command "Invoke-WebRequest '%~1' -OutFile '%~2'"
exit /b

:cleanSetupFiles
for %%D in (dist build ffl.egg-info) do if exist "%parentDir%\%%D" rd /s /q "%parentDir%\%%D"
if exist "%parentDir%\Setup.py" del "%parentDir%\Setup.py"
exit /b 0

:buildPyapp
setlocal
cd /d "%pyappDir%" || exit /b 1
set "PYAPP_EXEC_SPEC=FileShare.FFL:main"
set "PYAPP_PROJECT_NAME=ffl"
set "PYAPP_PROJECT_PATH=.\%wheelFile%"
set "PYAPP_DISTRIBUTION_PATH=.\ffl_python.zip"
set "PYAPP_DISTRIBUTION_EMBED=1"
set "PYAPP_DISTRIBUTION_PYTHON_PATH=.\ffl.exe"
set "PYAPP_DISTRIBUTION_SITE_PACKAGES_PATH=Lib\site-packages"
set "PYAPP_FULL_ISOLATION=1"
set "PYAPP_SKIP_INSTALL=1"
set "PYAPP_PASS_LOCATION=1"
cargo clean && cargo build --release
exit /b
