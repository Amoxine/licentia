-- CreateTable (guarded: restore.sh also creates this table inline when restoring a backup taken before
-- this migration existed, so IF NOT EXISTS keeps both paths idempotent against each other)
CREATE TABLE IF NOT EXISTS "authority_state" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "recoveryMode" BOOLEAN NOT NULL DEFAULT false,
    "recoveryModeSetAt" TIMESTAMP(3),

    CONSTRAINT "authority_state_pkey" PRIMARY KEY ("id")
);
