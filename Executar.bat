@echo off
title Win11 Extreme ISO Debloater v27
cd /d "%~dp0"
python Win11_Extreme_Debloater_v27.py
if errorlevel 1 (
    echo.
    echo [ERRO] Nao foi possivel iniciar o script. Verifique se o Python 3.10+ esta instalado e no PATH.
    pause
)
