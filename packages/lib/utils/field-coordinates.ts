import { z } from 'zod';

import { AppError, AppErrorCode } from '../errors/app-error';

export const ZFieldCoordinateSpaceSchema = z.enum(['percent', 'normalized_0_1']);

export type TFieldCoordinateSpace = z.infer<typeof ZFieldCoordinateSpaceSchema>;

export type NormalizeFieldCoordinatesInput = {
  page: number;
  positionX: number;
  positionY: number;
  width: number;
  height: number;
  coordinateSpace?: TFieldCoordinateSpace;
  pageCount?: number;
};

export type NormalizedPercentCoordinates = {
  page: number;
  positionX: number;
  positionY: number;
  width: number;
  height: number;
};

const BOUNDS_EPSILON = 1e-6;

const clampPercent = (value: number): number => {
  if (value < 0 && value > -BOUNDS_EPSILON) {
    return 0;
  }

  if (value > 100 && value < 100 + BOUNDS_EPSILON) {
    return 100;
  }

  return Number(value.toFixed(6));
};

/**
 * Validates and converts field bounding boxes from either Documenso percentage
 * space (`[0..100]`) or external OCR/PDF-inspector normalized space (`[0..1]`)
 * into canonical top-left `[0..100]` percentages.
 */
export const normalizeFieldCoordinates = ({
  page,
  positionX,
  positionY,
  width,
  height,
  coordinateSpace = 'percent',
  pageCount,
}: NormalizeFieldCoordinatesInput): NormalizedPercentCoordinates => {
  if (!Number.isInteger(page) || page < 1) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Field page must be a positive 1-indexed integer (received ${page})`,
      statusCode: 400,
    });
  }

  if (pageCount !== undefined && page > pageCount) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Field page ${page} exceeds PDF page count (${pageCount})`,
      statusCode: 400,
    });
  }

  const maxCoord = coordinateSpace === 'normalized_0_1' ? 1 : 100;
  const scale = coordinateSpace === 'normalized_0_1' ? 100 : 1;

  if (
    !Number.isFinite(positionX) ||
    !Number.isFinite(positionY) ||
    !Number.isFinite(width) ||
    !Number.isFinite(height)
  ) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Field coordinates must be finite numbers',
      statusCode: 400,
    });
  }

  if (width <= 0 || height <= 0) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Field width and height must be strictly greater than 0 in ${coordinateSpace} space`,
      statusCode: 400,
    });
  }

  if (
    positionX < 0 ||
    positionY < 0 ||
    positionX > maxCoord ||
    positionY > maxCoord ||
    width > maxCoord ||
    height > maxCoord
  ) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Field coordinates must be within [0, ${maxCoord}] for coordinateSpace="${coordinateSpace}"`,
      statusCode: 400,
    });
  }

  if (positionX + width > maxCoord + BOUNDS_EPSILON || positionY + height > maxCoord + BOUNDS_EPSILON) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Field bounding box exceeds page bounds [0, ${maxCoord}] for coordinateSpace="${coordinateSpace}"`,
      statusCode: 400,
    });
  }

  const normalizedWidth = clampPercent(width * scale);
  const normalizedHeight = clampPercent(height * scale);

  if (normalizedWidth <= 0 || normalizedHeight <= 0) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Field width and height must remain strictly greater than 0 after normalization`,
      statusCode: 400,
    });
  }

  return {
    page,
    positionX: clampPercent(positionX * scale),
    positionY: clampPercent(positionY * scale),
    width: normalizedWidth,
    height: normalizedHeight,
  };
};
