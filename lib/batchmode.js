// Whether model calls that can wait go through the Batches API (half price, answered within a day,
// collected by lib/jobs.js on the watch tick): LLM_BATCH is not 0 and the llm_jobs table exists
// (supabase/migrations/0007_llm_jobs.sql). The table is probed once every five minutes, so a deploy
// ahead of the migration makes the same calls live and switches over on its own once it is applied.

import { GRAMMAR_TOO_LARGE } from './llm.js';

const PROBE_MS = 300_000;
let probe = { at: 0, ok: false };

export async function batchMode(store) {
  if (process.env.LLM_BATCH === '0') return false;
  if (Date.now() - probe.at < PROBE_MS) return probe.ok;
  let ok = false;
  try { await store.listJobs({ limit: 1 }); ok = true; } catch { ok = false; }
  probe = { at: Date.now(), ok };
  return ok;
}

// The live call answers "the compiled grammar is too large" by asking again without the grammar; a batch
// cannot, and says so only when it is collected. So the jobs table is the memory: a schema whose last
// finished job failed on the grammar, or was itself submitted without it, is submitted without it.
// (It stays that way: the answers are validated by the caller's schema either way.)
/** Whether a batched call with this schema name goes without the compiled grammar. One short read; false when it cannot be read. */
export async function batchGrammarless(store, schemaName) {
  try {
    const last = await store.lastFinishedJob(schemaName);
    return !!last && (last.grammarless === true || GRAMMAR_TOO_LARGE.test(last.outcome || ''));
  } catch { return false; }
}

/** Tests: forget the probe (a store swapped under the module). */
export function _resetBatchMode() { probe = { at: 0, ok: false }; }
