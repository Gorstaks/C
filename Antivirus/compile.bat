@echo off
setlocal enabledelayedexpansion

:: Antivirus C# Compiler Script
:: Compiles Antivirus.cs with app.manifest and Autorun.ico

echo ============================================
echo    Antivirus Compiler Script
echo ============================================
echo.

:: Find the latest .NET Framework csc.exe
set "CSC="
set "FRAMEWORK_PATH=%WINDIR%\Microsoft.NET\Framework"
set "FRAMEWORK64_PATH=%WINDIR%\Microsoft.NET\Framework64"

:: Try to find csc.exe in order of preference (newest first)
:: Check 64-bit frameworks first
for %%v in (v4.0.30319 v3.5 v3.0 v2.0.50727) do (
    if exist "%FRAMEWORK64_PATH%\%%v\csc.exe" (
        set "CSC=%FRAMEWORK64_PATH%\%%v\csc.exe"
        set "FRAMEWORK_VER=%%v (64-bit)"
        goto :found_csc
    )
)

:: Check 32-bit frameworks
for %%v in (v4.0.30319 v3.5 v3.0 v2.0.50727) do (
    if exist "%FRAMEWORK_PATH%\%%v\csc.exe" (
        set "CSC=%FRAMEWORK_PATH%\%%v\csc.exe"
        set "FRAMEWORK_VER=%%v (32-bit)"
        goto :found_csc
    )
)

echo ERROR: Could not find csc.exe
echo Please ensure .NET Framework is installed.
pause
exit /b 1

:found_csc
echo Found C# Compiler: %CSC%
echo Framework Version: %FRAMEWORK_VER%
echo.

:: Check for required files
if not exist "Antivirus.cs" (
    echo ERROR: Antivirus.cs not found in current directory!
    pause
    exit /b 1
)

if not exist "app.manifest" (
    echo WARNING: app.manifest not found. Compiling without manifest.
    set "MANIFEST_ARG="
) else (
    echo Found: app.manifest
    set "MANIFEST_ARG=/win32manifest:app.manifest"
)

if not exist "Autorun.ico" (
    echo WARNING: Autorun.ico not found. Compiling without icon.
    set "ICON_ARG="
) else (
    echo Found: Autorun.ico
    set "ICON_ARG=/win32icon:Autorun.ico"
)

echo.
echo ============================================
echo    Compiling Antivirus.exe
echo ============================================
echo.

:: Compile the application
:: /target:winexe = Windows application (no console window)
:: /target:exe    = Console application (shows console window)
:: /optimize+     = Enable optimizations
:: /platform:anycpu = Run on both x86 and x64

echo Compiling as Windows Application (no console)...
echo.

"%CSC%" /target:winexe /out:Antivirus.exe /optimize+ /platform:anycpu %MANIFEST_ARG% %ICON_ARG% /nologo Antivirus.cs

if %ERRORLEVEL% neq 0 (
    echo.
    echo ============================================
    echo    COMPILATION FAILED!
    echo ============================================
    echo.
    echo Error code: %ERRORLEVEL%
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo ============================================
echo    COMPILATION SUCCESSFUL!
echo ============================================
echo.
echo Output: Antivirus.exe
echo.

:: Show file info
if exist "Antivirus.exe" (
    for %%A in (Antivirus.exe) do (
        echo File Size: %%~zA bytes
        echo Modified:  %%~tA
    )
)

echo.
echo ============================================
echo    Optional: Compile as Console App
echo ============================================
echo.
echo To compile with console window (for debugging), run:
echo   %CSC% /target:exe /out:AntivirusConsole.exe /optimize+ /platform:anycpu %MANIFEST_ARG% %ICON_ARG% Antivirus.cs
echo.

pause
