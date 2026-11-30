#!/bin/sh
set -e
mysql -h "${MYSQL_HOST:-127.0.0.1}" -u "${MYSQL_USER:-root}" -p"${MYSQL_PASSWORD:-}" < migrations/001_init.sql
echo "migration done"
