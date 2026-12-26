import { prisma } from '@documenso/prisma';

export type TransferTeamEnvelopesOptions = {
  sourceTeamId: number;
  targetTeamId: number;
};

export const transferTeamEnvelopes = async ({ sourceTeamId, targetTeamId }: TransferTeamEnvelopesOptions) => {
  await prisma.$transaction(async (tx) => {
    await tx.envelope.updateMany({
      where: {
        teamId: sourceTeamId,
      },
      data: {
        teamId: targetTeamId,
      },
    });

    await tx.shredCertificate.updateMany({
      where: {
        teamId: sourceTeamId,
      },
      data: {
        teamId: targetTeamId,
      },
    });
  });
};
