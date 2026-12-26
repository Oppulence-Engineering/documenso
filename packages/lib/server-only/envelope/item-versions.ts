import crypto from 'node:crypto';

import type { Prisma } from '@documenso/prisma';
import { RevisionCommentStatus } from '@prisma/client';

export type VersionSnapshotLike = {
  id: string;
  envelopeItemId: string;
  versionNumber: number;
  documentDataId: string;
  sha256: string;
  pageCount: number;
  changeSummary: string | null;
  createdByUserId: number | null;
  createdAt: Date;
};

export type RevisionCommentStatusRecord = {
  id: string;
  envelopeItemId: string | null;
  status: RevisionCommentStatus;
  resolvedInVersion: number | null;
};

export type VersionDiffSummary = {
  envelopeItemId: string;
  fromVersionNumber: number;
  toVersionNumber: number;
  sha256Changed: boolean;
  fromSha256: string;
  toSha256: string;
  fromPageCount: number;
  toPageCount: number;
  pageCountDelta: number;
  resolvedCommentIds: string[];
  rejectedCommentIds: string[];
  openCommentCount: number;
};

export const computeSha256Hex = (data: Buffer | Uint8Array | string): string => {
  return crypto.createHash('sha256').update(data).digest('hex');
};

export const computeVersionDiffSummary = ({
  fromVersion,
  toVersion,
  comments,
}: {
  fromVersion: Pick<VersionSnapshotLike, 'envelopeItemId' | 'versionNumber' | 'sha256' | 'pageCount'>;
  toVersion: Pick<VersionSnapshotLike, 'envelopeItemId' | 'versionNumber' | 'sha256' | 'pageCount'>;
  comments: ReadonlyArray<RevisionCommentStatusRecord>;
}): VersionDiffSummary => {
  const relevantComments = comments.filter(
    (comment) => comment.envelopeItemId === null || comment.envelopeItemId === toVersion.envelopeItemId,
  );

  const minVersion = Math.min(fromVersion.versionNumber, toVersion.versionNumber);
  const maxVersion = Math.max(fromVersion.versionNumber, toVersion.versionNumber);

  const inRange = (resolvedInVersion: number | null): boolean => {
    if (resolvedInVersion === null) {
      return false;
    }

    if (minVersion === maxVersion) {
      return resolvedInVersion === maxVersion;
    }

    return resolvedInVersion > minVersion && resolvedInVersion <= maxVersion;
  };

  const resolvedCommentIds: string[] = [];
  const rejectedCommentIds: string[] = [];
  let openCommentCount = 0;

  for (const comment of relevantComments) {
    if (comment.status === RevisionCommentStatus.OPEN) {
      openCommentCount += 1;
      continue;
    }

    if (comment.status === RevisionCommentStatus.RESOLVED && inRange(comment.resolvedInVersion)) {
      resolvedCommentIds.push(comment.id);
    } else if (comment.status === RevisionCommentStatus.REJECTED && inRange(comment.resolvedInVersion)) {
      rejectedCommentIds.push(comment.id);
    }
  }

  return {
    envelopeItemId: toVersion.envelopeItemId,
    fromVersionNumber: fromVersion.versionNumber,
    toVersionNumber: toVersion.versionNumber,
    sha256Changed: fromVersion.sha256 !== toVersion.sha256,
    fromSha256: fromVersion.sha256,
    toSha256: toVersion.sha256,
    fromPageCount: fromVersion.pageCount,
    toPageCount: toVersion.pageCount,
    pageCountDelta: toVersion.pageCount - fromVersion.pageCount,
    resolvedCommentIds,
    rejectedCommentIds,
    openCommentCount,
  };
};

export type RecordEnvelopeItemVersionSnapshotOptions = {
  tx: Prisma.TransactionClient;
  envelopeId: string;
  envelopeItemId: string;
  oldDocumentDataId: string;
  oldSha256: string;
  oldPageCount: number;
  newDocumentDataId: string;
  newSha256: string;
  newPageCount: number;
  changeSummary?: string | null;
  createdByUserId?: number | null;
};

export const recordEnvelopeItemVersionSnapshot = async ({
  tx,
  envelopeId,
  envelopeItemId,
  oldDocumentDataId,
  oldSha256,
  oldPageCount,
  newDocumentDataId,
  newSha256,
  newPageCount,
  changeSummary,
  createdByUserId,
}: RecordEnvelopeItemVersionSnapshotOptions): Promise<{
  versionNumber: number;
}> => {
  const latestVersion = await tx.envelopeItemVersion.findFirst({
    where: {
      envelopeItemId,
    },
    orderBy: {
      versionNumber: 'desc',
    },
    select: {
      versionNumber: true,
    },
  });

  if (!latestVersion) {
    await tx.envelopeItemVersion.create({
      data: {
        envelopeId,
        envelopeItemId,
        versionNumber: 1,
        documentDataId: oldDocumentDataId,
        sha256: oldSha256,
        pageCount: Math.max(1, oldPageCount),
        changeSummary: 'Initial version',
        createdByUserId: createdByUserId ?? null,
      },
    });
  }

  const nextVersionNumber = latestVersion ? latestVersion.versionNumber + 1 : 2;

  await tx.envelopeItemVersion.create({
    data: {
      envelopeId,
      envelopeItemId,
      versionNumber: nextVersionNumber,
      documentDataId: newDocumentDataId,
      sha256: newSha256,
      pageCount: Math.max(1, newPageCount),
      changeSummary: changeSummary ?? null,
      createdByUserId: createdByUserId ?? null,
    },
  });

  return {
    versionNumber: nextVersionNumber,
  };
};
