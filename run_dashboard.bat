@echo off
title Egyptian National Cyber Defense System - Dashboard
echo ============================================
echo  Egyptian National Cyber Defense System
echo  Starting Dashboard...
echo ============================================
echo.
py -m streamlit run dashboard/app.py --server.port 8501
pause
