// Which brief a day page shows. The date picker covers the recent sent runs, one pill per brief
// date. A link can ask for an older date (search results, the IoC corpus, an old story's chips):
// that date's own run is then read on demand, so the link lands on the story it names. Before
// this an older date silently showed the newest brief, where the story's anchor does not exist.

export const DAY_WINDOW = 14;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

/**
 * @returns {{ days: {run: object, date: string}[], pick: {run: object, date: string, older?: boolean}|null, missing: string }}
 *   days: the picker, newest first · pick: the day to render (null when there is nothing at all) ·
 *   missing: the date that was asked for when no brief is on file for it (pick is then the newest)
 */
export async function briefDays(store, want = '', { window = DAY_WINDOW } = {}) {
  const runs = (await store.listRecentSentRuns(window)).reverse(); // newest first
  // each brief's date, in one short read: the full rows carry every brief's mail, and a page needs none of it
  let heads = [];
  try { heads = await store.listBriefDates(runs.map((r) => r.brief_id)); } catch { heads = []; }
  const headOf = new Map(heads.map((b) => [b.id, b]));
  const briefs = runs.map((r) => headOf.get(r.brief_id) || null);
  // when a date has several runs keep the newest (runs is newest-first, so the first one seen wins)
  const byDate = new Map();
  runs.forEach((r, i) => {
    const date = briefs[i]?.brief_date || String(briefs[i]?.received_at || r.started_at).slice(0, 10);
    if (!byDate.has(date)) byDate.set(date, { run: r, date });
  });
  const days = [...byDate.values()].sort((a, b) => b.date.localeCompare(a.date));
  const asked = String(want || '').slice(0, 10);
  let pick = days.find((x) => x.date === asked) || null;
  if (!pick && ISO_DAY.test(asked)) {
    let run = null;
    try { run = await store.sentRunForDate(asked); } catch { run = null; }
    if (run) pick = { run, date: asked, older: true };
  }
  return { days, pick: pick || days[0] || null, missing: !pick && ISO_DAY.test(asked) ? asked : '' };
}
