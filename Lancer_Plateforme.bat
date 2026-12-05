@echo off
title Plateforme de Cryptanalyse Classique
cd /d "%~dp0"
echo Demarrage de la Plateforme de Cryptanalyse Classique...
echo Ouverture automatique dans votre navigateur (http://127.0.0.1:8050)
echo Pour arreter la plateforme, fermez cette fenetre ou appuyez sur Ctrl+C.
echo.
py run_web.py
pause
