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
set "GOARCH=amd64"
go build -trimpath -o agy-switch.exe .
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Build failed!
    exit /b 1
)
echo [OK] Compiled successfully: agy-switch.exe

echo.
echo [2/2] Checking Antigravity CLI bin path...
set "TARGET_DIR=%LOCALAPPDATA%\agy\bin"
if exist "%TARGET_DIR%" (
    if exist "%TARGET_DIR%\agy-switch.exe.old" del /F /Q "%TARGET_DIR%\agy-switch.exe.old" >nul 2>&1
    move /Y "%TARGET_DIR%\agy-switch.exe" "%TARGET_DIR%\agy-switch.exe.old" >nul 2>&1
    copy /Y agy-switch.exe "%TARGET_DIR%\agy-switch.exe" >nul
    echo [OK] Copied agy-switch.exe to %TARGET_DIR% - Available in system PATH!
) else (
    echo [INFO] Destination %TARGET_DIR% not found.
    echo        You can manually copy agy-switch.exe to any folder in your PATH.
)

echo.
echo [3/3] Syncing Antigravity IDE Extension (agy-ide-switch)...
set "IDE_EXT_DIR=%USERPROFILE%\.antigravity-ide\extensions\agy-ide-switch"
if not exist "%IDE_EXT_DIR%" mkdir "%IDE_EXT_DIR%"
xcopy /E /I /Y agy-ide-switch "%IDE_EXT_DIR%" >nul 2>&1
echo [OK] Deployed agy-ide-switch to %IDE_EXT_DIR%

echo.
echo ========================================================
echo   Done! CLI and IDE Extension deployed to device!
echo   Run 'Developer: Reload Window' in IDE to activate.
echo ========================================================
echo.
