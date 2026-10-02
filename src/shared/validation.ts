import { z } from 'zod';

// Bounded text Postgres can store: its TEXT and JSONB reject NUL anywhere in a string, and Prisma rejects a lone
// UTF-16 surrogate (not valid Unicode), both as 500s if they get that far.
export const text = (max: number, min = 1) =>
  z.string().min(min).max(max)
    .refine((s) => !s.includes('\u0000'), 'Must not contain NUL characters.')
    .refine((s) => s.isWellFormed(), 'Must not contain unpaired surrogates.');

export const int = (min: number, max: number) => z.number().int().min(min).max(max);
