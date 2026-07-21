#!/bin/sh
set -e

# Run migrations
npx prisma migrate deploy

# Execute the container's main command (CMD)
exec "$@"
