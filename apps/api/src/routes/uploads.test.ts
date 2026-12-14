import { describe, expect, it } from 'vitest';
import { AppError } from '@bastion/shared';
import {
  enforceExtractionLimits,
  MAX_ARCHIVE_DECOMPRESSED_BYTES,
  MAX_ARCHIVE_ENTRIES,
} from './uploads.js';

function expectUploadRejection(run: () => void, message: RegExp) {
  try {
    run();
    throw new Error('Expected extraction limit rejection');
  } catch (err) {
    expect(err).toBeInstanceOf(AppError);
    expect((err as AppError).code).toBe('upload_rejected');
    expect((err as Error).message).toMatch(message);
  }
}

describe('archive extraction limits', () => {
  it('rejects archives over the entry-count cap', () => {
    expectUploadRejection(
      () => enforceExtractionLimits(MAX_ARCHIVE_ENTRIES + 1, 0, 0),
      /too many entries/i,
    );
  });

  it('rejects reads that exceed the cumulative decompressed-byte budget', () => {
    expectUploadRejection(
      () => enforceExtractionLimits(10, MAX_ARCHIVE_DECOMPRESSED_BYTES - 5, 6),
      /total extraction size/i,
    );
  });
});
