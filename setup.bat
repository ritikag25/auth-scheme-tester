@echo off
setlocal enabledelayedexpansion

echo ============================================================
echo  Auth Scheme Test Automation — Windows Setup
echo ============================================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3.10+ is required. Install from https://python.org
    exit /b 1
)

:: Check Java
java -version >nul 2>&1
if errorlevel 1 (
    echo [WARNING] Java not found. Set JAVA_HOME in .env or install JDK 11+.
) else (
    echo [OK] Java found.
)

:: Check 1Password CLI
op --version >nul 2>&1
if errorlevel 1 (
    echo [INFO] 1Password CLI (op) not found. Credentials override file will be used instead.
    echo         Install from: https://developer.1password.com/docs/cli/get-started/
) else (
    echo [OK] 1Password CLI found.
)

:: Create virtual environment
echo.
echo [1/4] Creating Python virtual environment...
if not exist ".venv" (
    python -m venv .venv
)

:: Activate and install dependencies
echo [2/4] Installing dependencies...
call .venv\Scripts\activate.bat
pip install -r requirements.txt --quiet

:: Create directories
echo [3/4] Creating required directories...
if not exist "jars"    mkdir jars
if not exist "results" mkdir results
if not exist "config"  mkdir config

:: Create .env from example if not present
echo [4/4] Setting up environment file...
if not exist ".env" (
    copy .env.example .env
    echo [ACTION] Edit .env and set your JAVA_HOME before running.
) else (
    echo [OK] .env already exists.
)

echo.
echo ============================================================
echo  Setup complete!
echo.
echo  Next steps:
echo    1. Edit .env  — set JAVA_HOME
echo    2. Copy your CData JDBC JAR into the jars/ folder
echo    3. Run the API server:
echo         .venv\Scripts\activate && uvicorn src.api:app --reload
echo    4. Open http://localhost:8000 in your browser
echo.
echo  For VS Code MCP integration:
echo    - Open this folder in VS Code
echo    - .vscode/mcp.json is already configured
echo    - Reload the window — the MCP server will appear in Claude
echo ============================================================
pause
