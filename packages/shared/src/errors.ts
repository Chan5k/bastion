/**
 * Error taxonomy shared by API, worker and CLI.
 *
 * Every failure surfaced to a user carries: a stable machine code, a human
 * sentence, and — where we know one — a concrete suggested action. Generic
 * "something went wrong" responses are considered a bug.
 */
export type ErrorCode =
  | 'unauthenticated'
  | 'forbidden'
  | 'not_found'
  | 'conflict'
  | 'validation_failed'
  | 'rate_limited'
  | 'plan_limit_exceeded'
  | 'upload_rejected'
  | 'unsupported_artifact'
  | 'analysis_failed'
  | 'build_failed'
  | 'validation_stage_failed'
  | 'license_invalid'
  | 'license_expired'
  | 'license_revoked'
  | 'license_suspended'
  | 'activation_limit_reached'
  | 'storage_error'
  | 'internal_error';

const STATUS: Record<ErrorCode, number> = {
  unauthenticated: 401,
  forbidden: 403,
  not_found: 404,
  conflict: 409,
  validation_failed: 422,
  rate_limited: 429,
  plan_limit_exceeded: 402,
  upload_rejected: 422,
  unsupported_artifact: 422,
  analysis_failed: 422,
  build_failed: 500,
  validation_stage_failed: 500,
  license_invalid: 403,
  license_expired: 403,
  license_revoked: 403,
  license_suspended: 403,
  activation_limit_reached: 409,
  storage_error: 502,
  internal_error: 500,
};

export interface AppErrorOptions {
  /** What the user should do about it. Shown verbatim in the UI. */
  suggestion?: string;
  /** Safe, non-sensitive structured context (module name, dependency, limit…). */
  details?: Record<string, unknown>;
  cause?: unknown;
}

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly suggestion?: string;
  readonly details?: Record<string, unknown>;

  constructor(code: ErrorCode, message: string, options: AppErrorOptions = {}) {
    super(message, { cause: options.cause });
    this.name = 'AppError';
    this.code = code;
    this.status = STATUS[code];
    this.suggestion = options.suggestion;
    this.details = options.details;
  }

  toJSON() {
    return {
      error: {
        code: this.code,
        message: this.message,
        suggestion: this.suggestion,
        details: this.details,
      },
    };
  }
}

export const isAppError = (e: unknown): e is AppError => e instanceof AppError;

export const notFound = (what: string) =>
  new AppError('not_found', `${what} not found.`, {
    suggestion: 'Check the identifier, or that it belongs to the selected organization.',
  });

export const forbidden = (action: string) =>
  new AppError('forbidden', `You do not have permission to ${action}.`, {
    suggestion: 'Ask an organization owner or admin to grant you a role with this permission.',
  });
