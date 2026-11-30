#!/bin/sh
# Applies versioned migrations in order. Never drops tables.
set -e
MH="${MYSQL_HOST:-127.0.0.1}"
MU="${MYSQL_USER:-root}"
if [ -z "${MYSQL_PASSWORD:-}" ]; then
  mysql -h "$MH" -u "$MU" < migrations/001_init.sql
  mysql -h "$MH" -u "$MU" < migrations/002_additions.sql
  mysql -h "$MH" -u "$MU" < migrations/003_datetime_utc.sql
  mysql -h "$MH" -u "$MU" < migrations/004_pending_correction.sql
else
  mysql -h "$MH" -u "$MU" -p"$MYSQL_PASSWORD" < migrations/001_init.sql
  mysql -h "$MH" -u "$MU" -p"$MYSQL_PASSWORD" < migrations/002_additions.sql
  mysql -h "$MH" -u "$MU" -p"$MYSQL_PASSWORD" < migrations/003_datetime_utc.sql
  mysql -h "$MH" -u "$MU" -p"$MYSQL_PASSWORD" < migrations/004_pending_correction.sql
fi
echo "migrations 001-004 applied"
