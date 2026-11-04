@echo off
title Panel - Agente de Inventario de Datos
cd /d "%~dp0"
set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=%~dp0..\Auditoria\.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
echo.
echo  Abriendo el panel en http://127.0.0.1:8766 ...
echo  No cierres esta ventana mientras uses el panel.
echo.
"%PY%" -X utf8 dashboard.py
pause
