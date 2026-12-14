@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Compile only. Never launches GUI, pairing, or Bluetooth worker.
set "ARCH=%~1"
if /i "%ARCH%"=="x86" goto archok
if /i "%ARCH%"=="x64" goto archok
if /i "%ARCH%"=="amd64_arm64" goto archok
exit /b 2
:archok
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" exit /b 3
set "VSROOT="
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%I"
if not defined VSROOT exit /b 4
if not exist "%VSROOT%\VC\Auxiliary\Build\vcvarsall.bat" exit /b 4
rem Deliberate SDK pin; fail rather than silently compile against older SDK.
call "%VSROOT%\VC\Auxiliary\Build\vcvarsall.bat" %ARCH% 10.0.26100.0
if errorlevel 1 exit /b 5
if /i not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 5
where cl.exe >nul 2>&1
if errorlevel 1 exit /b 5
where dumpbin.exe >nul 2>&1
if errorlevel 1 exit /b 5
set "DEST=%ROOT%\qualification\native-v098-%ARCH%"
if exist "%DEST%" exit /b 6
mkdir "%DEST%" || exit /b 6
pushd "%DEST%" || exit /b 6
>Toolchain.txt echo VisualStudio=%VSROOT%
>>Toolchain.txt echo SDK=%WindowsSDKVersion%
>>Toolchain.txt echo Target=%ARCH%
where cl.exe >>Toolchain.txt
cl /nologo /Bv /std:c11 /W4 /c "%ROOT%\tests\tur008_sdk_abi.c" /Fo:X5SdkAbi.obj || goto failed
cl /nologo /std:c11 /W4 /O2 /DUNICODE /D_UNICODE "%ROOT%\native\tur016\sdk_gui.c" "%ROOT%\native\tur015\worker.c" /Fe:X5Supervised-v098.exe /link /SUBSYSTEM:WINDOWS bthprops.lib user32.lib shell32.lib || goto failed
cl /nologo /std:c11 /W4 /O2 /DUNICODE /D_UNICODE /DX5_OFFLINE_SMOKE "%ROOT%\native\tur016\sdk_gui.c" /Fe:X5InertRuntime-v098.exe /link /SUBSYSTEM:WINDOWS || goto failed
dumpbin /imports X5InertRuntime-v098.exe > X5InertImports.txt || goto failed
for %%I in (X5InertImports.txt) do if %%~zI LSS 1 goto failed
findstr /i /c:"bthprops" /c:"Bluetooth" /c:"ws2_32" X5InertImports.txt >nul
if not errorlevel 1 goto failed
if errorlevel 2 goto failed
popd
exit /b 0
:failed
popd
exit /b 7
