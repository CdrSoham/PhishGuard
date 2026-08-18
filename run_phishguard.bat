@echo off
echo ===================================================
echo     Launching PhishGuard - Phishing Email Analyzer
echo ===================================================
echo.
echo Starting Streamlit server...
echo URL: http://localhost:8501
echo.
"%~dp0.venv\Scripts\streamlit.exe" run "%~dp0app.py"
pause
