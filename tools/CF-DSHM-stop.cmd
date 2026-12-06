@echo off
title CF-DSHM 停止
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0cf-dshm.ps1" -Stop %*