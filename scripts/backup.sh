#!/bin/sh
# From the center's Compose directory. Defaults: ./data/sb-easy.db,
# ./backups and 14 snapshots. See docs/database-backup.md for recovery.
# Cron: 30 3 * * * cd /opt/sb-easy && ./scripts/backup.sh
set -eu
exec python3 "$(dirname "$0")/backup.py" "$@"
