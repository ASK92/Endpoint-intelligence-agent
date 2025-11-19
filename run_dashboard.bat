@echo off
echo [*] Starting Endpoint Intelligence Dashboard...
call .venv\Scripts\activate
streamlit run src/dashboard/app.py
pause
