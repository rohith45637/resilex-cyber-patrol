@echo off
setlocal enabledelayedexpansion

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
cd /d "%ROOT_DIR%"

echo ============================================================
echo   RESILEX - Local Cyber Patrolling System (Windows)
echo ============================================================

if not exist ".env" (
    if exist ".env.example" (
        echo [setup] Copying .env.example to .env ...
        copy /y ".env.example" ".env" >nul
    ) else (
        echo [warn] .env.example not found; continuing without .env
    )
)

set "APP_PORT=8001"
if exist ".env" (
    for /f "usebackq tokens=1,* delims==" %%A in (".env") do (
        if /i "%%A"=="APP_PORT" (
            if not "%%B"=="" set "APP_PORT=%%B"
        )
    )
)
set "APP_PORT=%APP_PORT: =%"
set "VITE_API_PROXY_TARGET=http://127.0.0.1:%APP_PORT%"

set "VENV_DIR=%ROOT_DIR%\backend\.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"

if not exist "%VENV_PY%" (
    echo [setup] Creating Python virtual environment in backend\.venv ...
    where py >nul 2>&1
    if %errorlevel%==0 (
        py -3.13 -m venv "%VENV_DIR%" 2>nul
        if not exist "%VENV_PY%" (
            py -m venv "%VENV_DIR%"
        )
    ) else (
        python -m venv "%VENV_DIR%"
    )
    if not exist "%VENV_PY%" (
        echo [error] Failed to create backend\.venv. Ensure Python 3.11+ is installed.
        exit /b 1
    )
    echo [setup] Installing backend dependencies ...
    "%VENV_PY%" -m pip install --upgrade pip
    "%VENV_PY%" -m pip install -r "%ROOT_DIR%\backend\requirements.txt"
    if %errorlevel% neq 0 (
        echo [error] Failed to install backend dependencies.
        exit /b 1
    )
)

if not exist "%ROOT_DIR%\frontend\node_modules" (
    echo [setup] Installing frontend dependencies ...
    pushd "%ROOT_DIR%\frontend"
    call npm install
    if %errorlevel% neq 0 (
        popd
        echo [error] Failed to install frontend dependencies. Ensure Node.js 20 LTS is installed.
        exit /b 1
    )
    popd
)

echo [start] Launching FastAPI backend in a new window ...
start "RESILEX Backend (127.0.0.1:%APP_PORT%)" /D "%ROOT_DIR%\backend" cmd /k ".venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port %APP_PORT%"

echo [start] Launching Vite frontend in a new window ...
start "RESILEX Frontend (127.0.0.1:5173)" /D "%ROOT_DIR%\frontend" cmd /k "npm run dev -- --host 127.0.0.1 --port 5173"

echo.
echo ============================================================
echo   RESILEX is starting in two separate terminal windows:
echo   - Frontend UI : http://127.0.0.1:5173
echo   - Backend API : http://127.0.0.1:%APP_PORT%
echo   - Health Check: http://127.0.0.1:%APP_PORT%/health
echo.
echo   To stop: close the Backend and Frontend terminal windows,
echo   or press Ctrl+C inside each window.
echo ============================================================
echo.
endlocal
