@echo off
REM Applies versioned migrations in order. Never drops tables.
mysql -u root < migrations\001_init.sql
mysql -u root < migrations\002_additions.sql
mysql -u root < migrations\003_datetime_utc.sql
mysql -u root < migrations\004_pending_correction.sql
echo migrations 001-004 applied
