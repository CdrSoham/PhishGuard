@echo off
echo ===================================================
echo     Running PhishGuard Unit Tests
echo ===================================================
echo.
"%~dp0.venv\Scripts\python.exe" -m unittest discover -s tests -p "test_*.py" -v
echo.
pause
