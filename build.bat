@echo off
setlocal
echo ========================================================
echo         Building agy-switch (Antigravity Switcher)
echo ========================================================
echo.

go version >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Go compiler not found! Please install Go from https://golang.org
    exit /b 1
)

echo [1/2] Compiling agy-switch.exe...
go build -ldflags="-s -w" -o agy-switch.exe .
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Build failed!
    exit /b 1
)
echo [OK] Compiled successfully: agy-switch.exe

echo.
echo [2/2] Checking Antigravity CLI bin path...
set "TARGET_DIR=%LOCALAPPDATA%\agy\bin"
if exist "%TARGET_DIR%" (
    copy /Y agy-switch.exe "%TARGET_DIR%\agy-switch.exe" >nul
    echo [OK] Copied agy-switch.exe to %TARGET_DIR% - Available in system PATH!
) else (
    echo [INFO] Destination %TARGET_DIR% not found.
    echo        You can manually copy agy-switch.exe to any folder in your PATH.
)

echo.
echo ========================================================
echo   Done! You can now run 'agy-switch' from any terminal.
echo ========================================================
echo.
