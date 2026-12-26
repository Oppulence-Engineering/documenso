-- AlterTable
ALTER TABLE "OrganisationGlobalSettings" ADD COLUMN "embedAllowedOrigins" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
