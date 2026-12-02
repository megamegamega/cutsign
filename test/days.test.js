// Which brief a day page shows: the recent picker, and an older brief when a link asks for it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { briefDays, DAY_WINDOW } from '../lib/days.js';

const ago = (days) => new Date(Date.now() - days * 86400000).toISOString();
const day = (days) => ago(days).slice(0, 10);

// a store whose recent-runs read honours the window, as the database does
function seeded() {
  const store = memoryStore();
  const t = store._tables;
  const add = (id, daysAgo, { run = {}, brief = {} } = {}) => {
    t.briefs.push({ id: `b-${id}`, status: 'accepted', brief_date: day(daysAgo), received_at: ago(daysAgo), ...brief });
    t.runs.push({ id: `r-${id}`, brief_id: `b-${id}`, stage: 'sent', dry: false, started_at: ago(daysAgo), ...run });
  };
  add('today', 0); add('recent', 3); add('old', 40);
  add('old-rerun', 40, { run: { started_at: ago(39.9) } });           // a second sent run for the same old date
  add('old-dry', 40, { run: { dry: true, started_at: ago(39.8) } });  // never the page for a date
  add('old-unsent', 41, { run: { stage: 'analyzed' } });
  add('undated', 50, { brief: { brief_date: null } });                // before brief_date existed: dated by receipt
  const all = store.listRecentSentRuns.bind(store);
  store.listRecentSentRuns = async (days) => (await all()).filter((r) => r.started_at >= ago(days)).sort((a, b) => a.started_at.localeCompare(b.started_at));
  return store;
}

test('the picker lists the recent days, and no date or a recent date picks from it without a further read', async () => {
  const store = seeded();
  let lookups = 0; const f = store.sentRunForDate.bind(store); store.sentRunForDate = async (d) => { lookups++; return f(d); };
  const none = await briefDays(store, '');
  assert.deepEqual(none.days.map((x) => x.date), [day(0), day(3)]);
  assert.equal(none.pick.run.id, 'r-today');
  assert.equal(none.missing, '');
  const recent = await briefDays(store, day(3));
  assert.equal(recent.pick.run.id, 'r-recent');
  assert.equal(recent.pick.older, undefined);
  assert.equal(lookups, 0);
  assert.equal(DAY_WINDOW, 14);
});

test('a link to a brief older than the picker shows that brief, not the newest one', async () => {
  const store = seeded();
  const r = await briefDays(store, day(40));
  assert.equal(r.pick.date, day(40));
  assert.equal(r.pick.run.id, 'r-old-rerun', 'the newest sent run for that date; the dry run is never the page');
  assert.equal(r.pick.older, true);
  assert.equal(r.missing, '');
  assert.deepEqual(r.days.map((x) => x.date), [day(0), day(3)], 'the picker itself is unchanged');
  const undated = await briefDays(store, day(50));
  assert.equal(undated.pick.run.id, 'r-undated', 'a brief with no brief_date is found by the day it was received');
});

test('a date with no sent brief falls back to the newest and says so', async () => {
  const store = seeded();
  for (const want of [day(41), day(200)]) {
    const r = await briefDays(store, want);
    assert.equal(r.pick.run.id, 'r-today');
    assert.equal(r.missing, want);
  }
  let lookups = 0; store.sentRunForDate = async () => { lookups++; return null; };
  const junk = await briefDays(store, 'not-a-date');
  assert.equal(junk.pick.run.id, 'r-today');
  assert.equal(junk.missing, '');
  assert.equal(lookups, 0, 'only a well-formed date is looked up');
  store.sentRunForDate = async () => { throw new Error('database unavailable'); };
  assert.equal((await briefDays(store, day(40))).pick.run.id, 'r-today', 'a failed lookup still renders the newest brief');
});

test('an older brief still renders when nothing was sent recently, and an empty site picks nothing', async () => {
  const store = seeded();
  store.listRecentSentRuns = async () => [];
  const r = await briefDays(store, day(40));
  assert.deepEqual(r.days, []);
  assert.equal(r.pick.run.id, 'r-old-rerun');
  assert.equal((await briefDays(memoryStore(), day(40))).pick, null);
});

test('the page picks its day through briefDays, shows an older day in the picker and names a missing one', () => {
  const page = readFileSync(new URL('../api/page.js', import.meta.url), 'utf8');
  assert.ok(page.includes("const { days, pick, missing } = await briefDays(store, String(req.query.d || ''));"));
  assert.ok(!page.includes('|| days[0];'), 'no second, silent fallback in the handler');
  assert.ok(page.includes('pick.older ? `<span'));
  assert.ok(page.includes('No brief is on file for ${esc(missing)}'));
  assert.ok(page.includes('pick.date === days[0]?.date'), 'the since-this-brief strip stays on the newest day only');
});
