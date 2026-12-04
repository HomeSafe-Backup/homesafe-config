// Shared numbers. The SQL functions in supabase/schema.sql use the same values.
export const CODE_TTL_MS = 10 * 60000;   // an emailed code works for 10 minutes
export const MAX_TRIES = 5;              // wrong guesses before a code is burnt
export const CODE_GAP_MS = 60000;        // one email per address per minute
export const NONCE_TTL_MS = 5 * 60000;   // Android device-check nonce life
