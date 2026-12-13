@echo off
chcp 65001 >nul
py -m venv .venv
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pyinstaller --noconfirm --clean --onefile --windowed --name PyRemoteDesktop app.py
echo.
echo äÆê¨: dist\PyRemoteDesktop.exe
pause
