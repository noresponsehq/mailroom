export type Ok<T> = { readonly ok: true; readonly value: T };
export type Err<E> = { readonly ok: false; readonly error: E };
export type Result<T, E> = Ok<T> | Err<E>;

export const ok = <T>(value: T): Ok<T> => ({ ok: true, value });
export const err = <E>(error: E): Err<E> => ({ ok: false, error });

export interface AppError {
  readonly code:
    | "UNAUTHORIZED"
    | "FORBIDDEN"
    | "NOT_FOUND"
    | "CONFLICT"
    | "STALE_CLAIM_EPOCH"
    | "LEASE_CONFLICT"
    | "BAD_REQUEST"
    | "HEADER_MISMATCH"
    | "RATE_LIMITED"
    | "SSRF_BLOCKED"
    | "CALLBACK_ENDPOINT_ERROR"
    | "IDENTITY_NOT_BOUND"
    | "INTERNAL";
  readonly status: number;
  readonly message: string;
  readonly details?: Record<string, unknown>;
}

export function appError(
  code: AppError["code"],
  status: number,
  message: string,
  details?: Record<string, unknown>,
): AppError {
  return details ? { code, status, message, details } : { code, status, message };
}
