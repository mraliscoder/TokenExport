@echo off
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VCVARS (
    if exist "%VSWHERE%" (
        for /f "usebackq delims=" %%i in (`powershell.exe -NoProfile -Command "& $env:VSWHERE -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Auxiliary\Build\vcvars32.bat'"`) do set "VCVARS=%%i"
    )
)
if not defined VCVARS set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS%" (
    echo Visual C++ Build Tools were not found. 1>&2
    exit /b 1
)
call "%VCVARS%" >nul
if errorlevel 1 exit /b 1
if not exist build mkdir build

rc.exe /nologo /fo "build\resources.res" "resources.rc"
if errorlevel 1 exit /b 1

set SOURCES=src\common.cpp src\certificate.cpp src\token_reader.cpp src\jacarta_reader.cpp src\container.cpp
set FLAGS=/nologo /std:c++17 /EHsc /W4 /O2 /MT /utf-8 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000000 /Isrc
set LIBS=winscard.lib crypt32.lib bcrypt.lib comctl32.lib user32.lib gdi32.lib shell32.lib ole32.lib
set OUTPUT=%~2
if "%OUTPUT%"=="" set OUTPUT=TokenExport.exe

cl.exe %FLAGS% %SOURCES% src\main.cpp build\resources.res /Fo:build\ /Fe:"%OUTPUT%" /link /SUBSYSTEM:WINDOWS /MANIFEST:NO /DYNAMICBASE /NXCOMPAT %LIBS%
if errorlevel 1 exit /b 1

if /i "%~1"=="test" (
    cl.exe %FLAGS% %SOURCES% tests\core_tests.cpp build\resources.res /Fo:build\ /Fe:build\TokenExportTests.exe /link /SUBSYSTEM:CONSOLE /MANIFEST:NO %LIBS%
    if errorlevel 1 exit /b 1
    echo Tests built: build\TokenExportTests.exe
    cl.exe %FLAGS% %SOURCES% tests\jacarta_tests.cpp build\resources.res /Fo:build\ /Fe:build\JaCartaTests.exe /link /SUBSYSTEM:CONSOLE /MANIFEST:NO %LIBS%
    if errorlevel 1 exit /b 1
    echo Tests built: build\JaCartaTests.exe
)
echo Built: %CD%\%OUTPUT%
