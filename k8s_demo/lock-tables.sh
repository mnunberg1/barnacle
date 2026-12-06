#!/bin/sh
# Holds a write lock on one table for HOLD seconds, releases it for PAUSE
# seconds, and repeats. Every query that touches the table waits while it is held.
#
# Usage: lock-tables.sh TABLE [HOLD] [PAUSE]
# Connection: DB_HOST, DB_USER, DB_NAME and MYSQL_PWD from the environment.

table=${1:?usage: lock-tables.sh TABLE [HOLD] [PAUSE]}
hold=${2:-5}
pause=${3:-10}

while true; do
    echo "$(date +%T) lock $table for ${hold}s"
    mysql -h "$DB_HOST" -u "$DB_USER" "$DB_NAME" \
        -e "LOCK TABLES $table WRITE; SELECT SLEEP($hold); UNLOCK TABLES;" >/dev/null
    echo "$(date +%T) unlocked, next lock in ${pause}s"
    sleep "$pause"
done
