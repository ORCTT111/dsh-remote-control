@echo off
chcp 65001 >nul
title CF-DSHM
mode con: cols=150 lines=2000 >nul 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0cf-dshm.ps1" %*