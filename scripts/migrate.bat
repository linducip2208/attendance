@echo off
REM migrate on Windows (Laragon MySQL)
mysql -u root < migrations\001_init.sql
echo migration done
