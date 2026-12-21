// A brief that arrives after the morning polls, and a weekday with no brief.
//
// The brief is polled for four times in the morning (11:30 to 13:00 UTC, vercel.json) and once more at
// 17:00. One that arrives after 13:00 used to wait for that last poll: on 2026-12-21 the sender's brief
// came at 13:12 UTC and the daily read was four hours late, with nothing said. The watch tick polls the
// inbox too (api/watch.js), every hour from 14:30, but it only recorded such a brief.
//
// This step runs at the end of every watch tick and costs one short read of the open runs:
//   - a run that is recorded and not yet started is started now, through the same endpoint the polls
//     chain to (/api/advance); a run is leased while it is worked on, so two starts never both work it;
//   - Discord is told, and only then: quiet on every tick that finds nothing waiting;
//   - on the day's first tick, Monday to Friday, Discord is told once when no brief for today is on file.
// At the end of the tick and not when the brief is found: the tick's own card work is over by then, so
// the run and the tick do not write at the same time. A tick cut off before its end leaves the run to
// the next tick or the 17:00 poll, as before. LATE_BRIEF_START=0 turns the whole step off.

import { kickAdvance } from './auth.js';
import { postDiscord } from './discord.js';

const hhmm = (t) => new Date(t).toISOString().slice(11, 16);

/**
 * @param store
 * @param {{firstTick?: boolean, now?: number, kick?: () => Promise<boolean>}} opts  `firstTick`: the
 *        day's first watch tick, the one that says when no brief has come
 * @returns {{off?: true, waiting?: number, started?: boolean, no_brief?: string}}
 */
export async function lateBriefStep(store, { firstTick = false, now = Date.now(), kick = kickAdvance } = {}) {
  if (process.env.LATE_BRIEF_START === '0') return { off: true };
  const out = { waiting: 0, started: false };
  // recorded, never worked on, and not being worked on right now (a poll that has just claimed it holds a lease)
  const waiting = (await store.listOpenRuns())
    .filter((r) => r.stage === 'received' && !(r.attempts > 0) && !(r.lease_until && Date.parse(r.lease_until) > now));
  out.waiting = waiting.length;
  if (waiting.length) {
    out.started = await kick() === true;
    let what = 'a brief';
    try { const b = await store.getBriefHead(waiting[0].brief_id); if (b?.brief_date) what = `the brief for ${b.brief_date}${b.received_at ? ` (received ${hhmm(b.received_at)} UTC)` : ''}`; } catch { /* the line is still worth sending */ }
    await postDiscord(out.started
      ? `Cutsign · ${what} arrived after the morning polls. Its run was started from the watch tick at ${hhmm(now)} UTC, so the daily read goes out now and not after the 17:00 UTC poll.`
      : `Cutsign ⚠ ${what} arrived after the morning polls and its run could not be started from the watch tick. The next watch tick tries again; the 17:00 UTC poll runs it in any case.`);
    return out;
  }
  const day = new Date(now).getUTCDay();
  if (firstTick && day >= 1 && day <= 5) {
    const today = new Date(now).toISOString().slice(0, 10);
    if (!await store.acceptedBriefForDate(today)) {
      out.no_brief = today;
      await postDiscord(`Cutsign · no brief for ${today} is on file at ${hhmm(now)} UTC. If the sender skipped today there is nothing to do; if it comes later, the watch tick that finds it starts its run.`);
    }
  }
  return out;
}
