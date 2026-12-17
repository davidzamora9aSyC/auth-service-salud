import { Prisma } from '@prisma/client';

export async function lockCollaboratorInviteRecipient(tx: Prisma.TransactionClient, doctorId: string, email: string) {
  const key = `collaborator-invite:${doctorId}:${email}`;
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${key}, 0))`;
}
