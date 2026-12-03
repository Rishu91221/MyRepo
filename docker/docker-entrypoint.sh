#!/bin/sh
set -e

DATA_DIR="/app/backend/data"

if [ -d "$DATA_DIR" ]; then
  chown -R app:app "$DATA_DIR"
fi

if [ -n "$DATABASE_URL" ]; then
  echo "Pushing Drizzle schema to database..."
  (cd /app/backend && ./node_modules/.bin/drizzle-kit push --force)
fi

exec gosu app "$@"
