// One read of the live cards, shared inside a watch tick.
//
// Three steps of the tick each ask for every live AI card in full: the response actions and the
// indicator lookups at its head, and the coverage sweep at its tail, once for each run the card loop
// looks at and once more at the end. On most ticks none of them has anything to do, and each still
// paid the largest read the system makes (2026-12-15: 64 cards, 2.1 MB, at least 56 times a day).
//
// sharedCardRows wraps the tick's store so that read is answered from the copy the tick already has,
// under rules that keep the copy equal to what the database would return:
//   - only that one read is shared: status promoted, not archived, every column. Any other read of the
//     cards (one thread's versions, the drafts, a short read, taken slugs) goes to the database as before;
//   - any card this tick inserts or updates drops the copy, before and after the write, whether or
//     not the write succeeded. Nothing is patched into the copy: the next step reads again;
//   - the copy is dropped after a minute. A function outside the tick (a reader's update arriving by
//     mail, the day's cron) can write a card too, and a step must not work from rows older than a
//     sweep already could before this existed;
//   - each step is handed its own copy, so what one step changes in memory never reaches the next.
// So a quiet tick reads the live cards once at its head and once at its tail, and a tick that writes
// cards reads them as often as it did. SHARED_CARD_READ=0 turns it off: the store is returned as is.

/** How long one read of the live cards is reused. */
export const SHARE_MS = 60_000;

/** The one read that is shared: every live card, in full. Anything narrower or wider is not. */
const shared = ({ storyIds = null, status = null, columns = '*', archived = null, slug = null } = {}) =>
  status === 'promoted' && archived === false && columns === '*' && !storyIds && !slug;

/**
 * @param store  a store (lib/db.js supabaseStore, lib/store-memory.js)
 * @returns the same store with listCardDrafts, insertCardDraft and updateCardDraft wrapped, and
 *   `cardRowReads()`: how many times the live cards were read from the database and how many times
 *   a step was answered from the copy, for the tick's log line.
 */
export function sharedCardRows(store, { ttlMs = SHARE_MS, clock = () => Date.now() } = {}) {
  if (process.env.SHARED_CARD_READ === '0') return store;
  let held = null; // { limit, at, text }: the rows as JSON, so every step parses a copy of its own
  let writes = 0;  // a read that was in flight while a card was written is not kept
  const seen = { read: 0, reused: 0 };
  const drop = () => { held = null; writes++; };
  const writing = (fn) => async (...args) => { drop(); try { return await fn(...args); } finally { drop(); } };
  return {
    ...store,
    async listCardDrafts(opts = {}) {
      if (!shared(opts)) return store.listCardDrafts(opts);
      const limit = opts.limit ?? 20;
      if (held && held.limit === limit && clock() - held.at <= ttlMs) { seen.reused++; return JSON.parse(held.text); }
      const before = writes;
      const rows = await store.listCardDrafts(opts);
      seen.read++;
      if (writes === before) { try { held = { limit, at: clock(), text: JSON.stringify(rows) }; } catch { held = null; } }
      return rows;
    },
    insertCardDraft: writing((row) => store.insertCardDraft(row)),
    updateCardDraft: writing((id, patch) => store.updateCardDraft(id, patch)),
    cardRowReads: () => ({ ...seen }),
  };
}
