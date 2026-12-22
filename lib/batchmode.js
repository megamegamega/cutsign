// Whether model calls that can wait go through the Batches API (half price, answered within a day,
// collected by lib/jobs.js on the watch tick): LLM_BATCH is not 0 and the llm_jobs table exists
// (supabase/migrations/0007_llm_jobs.sql). The table is probed once every five minutes, so a deploy
// ahead of the migration makes the same calls live and switches over on its own once it is applied.

import { GRAMMAR_TOO_LARGE, MODELS } from './llm.js';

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
// And when the batch answers a schema with an API error the grammar does not explain (or one on a
// submission that already went without it), the batch is not answering that schema: for RETRY_BATCH_MS its
// drafts are written live wherever a sweep has the room, then the batch is tried again. No job row is
// written by a live draft, so the failed one stays the newest until the retry.
export const RETRY_BATCH_MS = 24 * 3600_000;
/**
 * How a batched call with this schema name should go, from its newest finished job:
 * { grammarless, live }. One short read; the plain batch when there is no job, it cannot be read, or it ran on
 * another model than the one `tier` (the tier these calls use: the card drafts' is deep) names today.
 */
export async function batchPlan(store, schemaName, now = Date.now(), tier = 'deep') {
  try {
    const last = await store.lastFinishedJob(schemaName);
    if (!last) return { grammarless: false, live: false };
    // what that job learned, it learned about the model it ran on: another model compiles its own grammar (Claude
    // Sonnet 5.6 accepts the card-draft schema that 5.5 refuses) and has its own errors, so it starts plain
    if (last.model && last.model !== MODELS[tier]()) return { grammarless: false, live: false };
    const grammarless = last.grammarless === true || GRAMMAR_TOO_LARGE.test(`${last.batch_error || ''} ${last.outcome || ''}`);
    const broken = !!last.batch_error && (!GRAMMAR_TOO_LARGE.test(last.batch_error) || last.grammarless === true);
    return { grammarless, live: broken && now - Date.parse(last.finished_at || 0) < RETRY_BATCH_MS };
  } catch { return { grammarless: false, live: false }; }
}
/** Whether a batched call with this schema name goes without the compiled grammar. */
export const batchGrammarless = async (store, schemaName) => (await batchPlan(store, schemaName)).grammarless;

/** Tests: forget the probe (a store swapped under the module). */
export function _resetBatchMode() { probe = { at: 0, ok: false }; }
