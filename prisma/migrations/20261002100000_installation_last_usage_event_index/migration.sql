-- Index first, column last: ADD COLUMN takes an ACCESS EXCLUSIVE lock on "installations" until commit, so it should not
-- also wait out the index build. On a large production "license_events", create this index CONCURRENTLY out-of-band
-- before deploying (IF NOT EXISTS then makes this statement a no-op).

-- CreateIndex
CREATE INDEX IF NOT EXISTS "license_events_createdAt_id_idx" ON "license_events"("createdAt", "id");

-- AlterTable
ALTER TABLE "installations" ADD COLUMN IF NOT EXISTS "lastUsage" JSONB;
