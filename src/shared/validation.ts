import { z } from 'zod';

// Bounded text Postgres can store: its TEXT and JSONB reject NUL anywhere in a string, and Prisma rejects a lone
// UTF-16 surrogate (not valid Unicode), both as 500s if they get that far.
export const text = (max: number, min = 1) =>
  z.string().min(min).max(max)
    .refine((s) => !s.includes('\u0000'), 'Must not contain NUL characters.')
    .refine((s) => s.isWellFormed(), 'Must not contain unpaired surrogates.');

// Printable ASCII only (0x20-0x7E, so no NUL, control characters or newlines): for every field that enters a signed
// payload, whose fields are joined with '\n' (src/shared/signing-payloads.ts).
export const asciiText = (max: number, min = 1) =>
  z.string().min(min).max(max).regex(/^[\x20-\x7E]*$/, 'Must be printable ASCII.');

export const int = (min: number, max: number) => z.number().int().min(min).max(max);
