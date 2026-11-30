-- CreateEnum (guarded: Postgres has no CREATE TYPE IF NOT EXISTS)
DO $$ BEGIN
  CREATE TYPE "EnforcementLevel" AS ENUM ('report', 'readonly', 'full');
EXCEPTION
  WHEN duplicate_object THEN null;
END $$;

-- AlterTable
ALTER TABLE "licenses" ADD COLUMN IF NOT EXISTS "enforcementLevel" "EnforcementLevel" NOT NULL DEFAULT 'report';
