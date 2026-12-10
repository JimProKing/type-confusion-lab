@echo off
rem  type_lab.c -> type_lab.exe        (x86, ASLR off: the lab target)
rem                type_lab_fixed.exe  (same, with the type check: /DPATCHED)
rem                type_lab_aslr.exe   (vulnerable, ASLR on: bonus stage)
rem  Double-click, or run from any command prompt.
setlocal
cd /d "%~dp0"

where cl >nul 2>nul
if not errorlevel 1 goto build

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto novs
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR goto novs
call "%VSDIR%\VC\Auxiliary\Build\vcvars32.bat" >nul
where cl >nul 2>nul
if errorlevel 1 goto novs

:build
echo [build] type_lab.exe        /DYNAMICBASE:NO
cl /nologo /utf-8 /Zi /Od type_lab.c /Fe:type_lab.exe /link /INCREMENTAL:NO /DYNAMICBASE:NO /MAP:type_lab.map
if errorlevel 1 goto fail
echo [build] type_lab_fixed.exe  /DPATCHED /DYNAMICBASE:NO
cl /nologo /utf-8 /Zi /Od /DPATCHED type_lab.c /Fe:type_lab_fixed.exe /link /INCREMENTAL:NO /DYNAMICBASE:NO /MAP:type_lab_fixed.map
if errorlevel 1 goto fail
echo [build] type_lab_aslr.exe   /DYNAMICBASE
cl /nologo /utf-8 /Zi /Od type_lab.c /Fe:type_lab_aslr.exe /link /INCREMENTAL:NO /DYNAMICBASE /MAP:type_lab_aslr.map
if errorlevel 1 goto fail
echo.
python lab.py check
goto end

:novs
echo [!] cl.exe not found.
echo     Open "x86 Native Tools Command Prompt for VS", cd to this folder, run build.bat again.
goto end

:fail
echo [!] build failed.

:end
echo.
if not defined NOPAUSE pause
