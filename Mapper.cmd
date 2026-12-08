@echo off
rem MapperCB - projeto de Velobounce.
cd /d "%~dp0"
set "PYTHONUTF8=1"
if exist "%~dp0runtime\python.exe" (
    "%~dp0runtime\python.exe" "%~dp0mappercb.py" %*
) else (
    python "%~dp0mappercb.py" %*
)
echo.
pause

