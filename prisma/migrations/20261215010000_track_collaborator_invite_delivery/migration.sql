CREATE TYPE "CollaboratorInviteDeliveryStatus" AS ENUM ('NOT_SENT', 'SENDING', 'SENT', 'UNCONFIRMED');

ALTER TABLE "CollaboratorInvite"
ADD COLUMN "deliveryStatus" "CollaboratorInviteDeliveryStatus" NOT NULL DEFAULT 'NOT_SENT',
ADD COLUMN "lastDeliveryAttemptAt" TIMESTAMP(3);

CREATE INDEX "CollaboratorInvite_doctorId_email_status_idx" ON "CollaboratorInvite"("doctorId", "email", "status");
