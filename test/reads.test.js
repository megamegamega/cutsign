// What a page reads from the store. A page prints a small part of what the tables hold, and every
// byte it reads is paid for, so each read asks for the rows and fields the page uses. These tests
// pin that the short reads give the same page as the long ones they replaced, and that a read which
// can pass a thousand rows (the most one request returns) is read to its end.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { buildDigestData, priorThreads } from '../lib/render.js';
import { briefDays } from '../lib/days.js';
import { threadOf } from '../lib/hype.js';
import { isNovelBehavior } from '../lib/diff.js';
import { publishedRows, cardIndex, CARD_PARTS, SHORT_COLUMNS, PUBLISHED_MAX } from '../lib/cards.js';
import { actionsLookup, actionsReport } from '../lib/actions.js';
import { exposureReport } from '../lib/exposureview.js';
import { allPages, PAGE } from '../lib/db.js';

const ago = (days) => new Date(Date.now() - days * 86400000).toISOString();
const MAIL = 'THE-WHOLE-MAIL '.repeat(400);

// five briefs; today's stories continue chains that run back through the earlier ones
function seeded() {
  const store = memoryStore();
  const t = store._tables;
  const brief = (id, daysAgo) => {
    t.briefs.push({ id: `b-${id}`, message_id: `<${id}@example.test>`, status: 'accepted', subject: `Brief ${id}`, brief_date: ago(daysAgo).slice(0, 10), received_at: ago(daysAgo), raw_mime: MAIL, clean_text: MAIL, urls: ['https://news.example.test/a'] });
    t.runs.push({ id: `r-${id}`, brief_id: `b-${id}`, stage: 'sent', dry: false, started_at: ago(daysAgo) });
  };
  brief('today', 0); brief('d1', 1); brief('d2', 2); brief('d3', 3); brief('old', 100);
  let n = 0;
  const story = (id, run, daysAgo, over = {}) => t.stories.push({ id, run_id: `r-${run}`, ordinal: n++, status: 'extracted', selected: true, priority: 2, title: `Story ${id}`, summary: `About ${id}.`, cves: [], source_urls: [], created_at: ago(daysAgo), updates_story_id: null, ...over });
  // a chain across three earlier briefs, continued twice today (the second through today's own first)
  story('p1', 'd3', 3); story('p2', 'd2', 2, { updates_story_id: 'p1' }); story('p3', 'd1', 1, { updates_story_id: 'p2' });
  story('t1', 'today', 0, { updates_story_id: 'p3' });
  story('t2', 'today', 0, { updates_story_id: 't1' });
  // an earlier row that points back into today's brief, and on from there (a re-linked thread)
  story('q1', 'd3', 3); story('t3', 'today', 0, { updates_story_id: 'q1' }); story('q2', 'd1', 1, { updates_story_id: 't3' }); story('t4', 'today', 0, { updates_story_id: 'q2' });
  // parents the long read never held: past the window, never extracted, gone
  story('x-old', 'old', 100); story('t5', 'today', 0, { updates_story_id: 'x-old' });
  story('f1', 'd2', 2, { status: 'failed' }); story('t6', 'today', 0, { updates_story_id: 'f1' });
  story('t7', 'today', 0, { updates_story_id: 'no-such-row' });
  // two earlier rows that name each other
  story('l1', 'd2', 2, { updates_story_id: 'l2' }); story('l2', 'd3', 3, { updates_story_id: 'l1' }); story('t8', 'today', 0, { updates_story_id: 'l1' });
  story('t9', 'today', 0);                                   // nothing earlier
  story('t10', 'today', 0, { status: 'pending', updates_story_id: 'p1' });
  for (let i = 0; i < 40; i++) story(`n${i}`, i % 2 ? 'd1' : 'd2', 1 + (i % 2));   // the stories no chain touches
  const beh = (story_id, pattern_kind, parent, children, over = {}) => t.behaviors.push({ id: `bh-${t.behaviors.length}`, story_id, pattern_kind, parent, children, attack_technique: 'T1059', log_source: 'process creation', time_window: '5m', vendor_stated: true, source_quote_ref: 'A LONG QUOTE REFERENCE', ...over });
  beh('t1', 'shell_from_server_process', 'w3wp.exe', ['cmd.exe', 'powershell.exe']);     // seen before (n3)
  beh('t1', 'download_cradle', 'powershell.exe', ['certutil.exe']);                       // same parent earlier, another kind: new
  beh('t9', 'discovery_burst', 'cmd.exe', ['whoami.exe', 'net.exe']);                     // only seen past the window: new
  beh('t9', 'persistence_artifact', 'svchost.exe', ['schtasks.exe']);                     // seen before, written differently (n4)
  beh('n3', 'shell_from_server_process', 'W3WP.EXE', ['cmd.exe', 'powershell.exe']);
  beh('n5', 'credential_access', 'powershell.exe', ['certutil.exe']);
  beh('x-old', 'discovery_burst', 'cmd.exe', ['whoami.exe', 'net.exe']);
  beh('n4', 'persistence_artifact', ' svchost.exe ', ['SCHTASKS.EXE']);
  beh('f1', 'download_cradle', 'powershell.exe', ['certutil.exe']);                       // a story that never extracted
  beh('n6', 'exfil_channel', 'rclone.exe', ['cmd.exe']);                                  // a kind today does not carry
  return store;
}
const todayRun = (store) => store._tables.runs.find((r) => r.id === 'r-today');
// every call a store receives, by method name
function counted(store) {
  const calls = [];
  for (const k of Object.keys(store)) {
    if (typeof store[k] !== 'function') continue;
    const f = store[k].bind(store);
    store[k] = (...a) => { calls.push([k, a]); return f(...a); };
  }
  return calls;
}
const names = (calls) => calls.map((c) => c[0]);

test('a day page follows its stories\' update chains a link at a time and holds the rows the ninety-day read held for them', async () => {
  const store = seeded();
  // the long way, as it was: every earlier story of ninety days, and every behavior of theirs
  const everyPrior = await store.listPriorStories('r-today', 90);
  const everyBehavior = await store.listBehaviors(everyPrior.map((p) => p.id));
  const calls = counted(store);
  const d = await buildDigestData(store, todayRun(store));

  const long = new Map(everyPrior.map((p) => [p.id, p]));
  for (const s of d.analyzed) long.set(s.id, d.priorById.get(s.id));
  assert.equal(d.analyzed.length, 9);
  for (const s of d.analyzed) {
    assert.deepEqual(threadOf(s, d.priorById), threadOf(s, long), `the thread of ${s.id}`);
    assert.deepEqual(s.updateOf, s.updates_story_id ? long.get(s.updates_story_id) || null : null, `what ${s.id} updates`);
  }
  const chain = (id) => threadOf(d.analyzed.find((s) => s.id === id), d.priorById).map((r) => r.id);
  assert.deepEqual(chain('t2'), ['p1', 'p2', 'p3', 't1', 't2']);
  assert.deepEqual(chain('t4'), ['q1', 't3', 'q2', 't4'], 'a chain that passes through today\'s own brief');
  assert.deepEqual([chain('t5'), chain('t6'), chain('t7')], [['t5'], ['t6'], ['t7']], 'past the window, never extracted, gone: the chain stops there, as before');
  assert.deepEqual(chain('t8'), ['l2', 'l1', 't8'], 'two rows that name each other end the walk');
  assert.equal(d.priorById.get('p1').brief_date, ago(3).slice(0, 10), 'an earlier row still carries its brief\'s date');
  assert.equal(d.updateCount, 5);
  // and nothing else: the forty stories no chain touches are not read
  assert.deepEqual([...d.priorById.keys()].filter((id) => !d.analyzed.some((s) => s.id === id)).sort(), ['l1', 'l2', 'p1', 'p2', 'p3', 'q1', 'q2']);
  assert.ok(!names(calls).includes('listPriorStories'), 'ninety days of stories are not read');
  const hops = calls.filter((c) => c[0] === 'listPriorStoriesByIds');
  assert.deepEqual(hops.map((c) => [...c[1][2]].sort()), [['f1', 'l1', 'no-such-row', 'p1', 'p3', 'q1', 'q2', 'x-old'], ['l2', 'p2']], 'one request per link of the longest chain, every chain\'s next row in it, no row asked twice');
  assert.deepEqual(hops.map((c) => [c[1][0], c[1][1]]), [['r-today', 90], ['r-today', 90]]);

  // novelty: the same answer as against every earlier behavior
  const flat = d.analyzed.flatMap((s) => s.behaviors);
  assert.equal(flat.length, 4);
  for (const b of flat) assert.equal(b.novel, isNovelBehavior(b, everyBehavior), `${b.pattern_kind} of ${b.story_id}`);
  assert.deepEqual(flat.map((b) => [b.story_id, b.pattern_kind, b.novel]).sort(), [
    ['t1', 'download_cradle', true], ['t1', 'shell_from_server_process', false],
    ['t9', 'discovery_burst', true], ['t9', 'persistence_artifact', false]]);
  assert.equal(d.novelBehaviorCount, 2);
  const asked = calls.filter((c) => c[0] === 'listPriorBehaviors');
  assert.deepEqual(asked.map((c) => [c[1][0], c[1][1], [...c[1][2]].sort()]), [['r-today', 90, ['discovery_burst', 'download_cradle', 'persistence_artifact', 'shell_from_server_process']]]);
  const got = await store.listPriorBehaviors('r-today', 90, ['shell_from_server_process', 'persistence_artifact']);
  assert.deepEqual(got, [{ pattern_kind: 'shell_from_server_process', parent: 'W3WP.EXE', children: ['cmd.exe', 'powershell.exe'] }, { pattern_kind: 'persistence_artifact', parent: ' svchost.exe ', children: ['SCHTASKS.EXE'] }],
    'the three fields the comparison reads, of the kinds asked for, from extracted stories of other runs inside the window');
  assert.equal((await store.listPriorBehaviors('r-today', 90)).length, 4, 'with no kinds named, every kind');
  // today's own behaviors are read once, by story; the earlier ones never by story
  assert.deepEqual(calls.filter((c) => c[0] === 'listBehaviors').map((c) => c[1][0].length), [10]);

  // the brief: its subject and dates, not the mail
  assert.ok(!names(calls).includes('getBrief'));
  assert.deepEqual([d.brief.subject, d.brief.id, d.date], ['Brief today', 'b-today', ago(0).slice(0, 10)]);
  assert.ok(!JSON.stringify(d.brief).includes('THE-WHOLE-MAIL') && !('urls' in d.brief) && !('raw_mime' in d.brief) && !('clean_text' in d.brief));
});

test('a brief with no behaviors asks for no earlier ones, and a store that refuses the joined read is read the long way', async (t) => {
  const quiet = seeded();
  quiet._tables.behaviors = quiet._tables.behaviors.filter((b) => !['t1', 't9'].includes(b.story_id));
  const calls = counted(quiet);
  const none = await buildDigestData(quiet, todayRun(quiet));
  assert.equal(none.novelBehaviorCount, 0);
  assert.ok(!names(calls).includes('listPriorBehaviors') && !names(calls).includes('listPriorStories'));

  const said = []; const warn = console.warn; console.warn = (m) => said.push(String(m)); t.after(() => { console.warn = warn; });
  const want = (await buildDigestData(seeded(), todayRun(seeded()))).analyzed.flatMap((s) => s.behaviors.map((b) => [s.id, b.pattern_kind, b.novel]));
  const old = seeded();
  old.listPriorBehaviors = async () => { throw new Error('db: could not find a relationship'); };
  const d = await buildDigestData(old, todayRun(old));
  assert.deepEqual(d.analyzed.flatMap((s) => s.behaviors.map((b) => [s.id, b.pattern_kind, b.novel])), want);
  assert.equal(said.length, 1); assert.match(said[0], /short read of earlier behaviors not usable \(db: could not find a relationship\): reading them by story/);
});

test('the walk up a chain asks for each row once and stops, however the rows point', async () => {
  const rows = new Map();
  for (let i = 0; i < 60; i++) rows.set(`c${i}`, { id: `c${i}`, updates_story_id: i ? `c${i - 1}` : 'c59' });   // sixty rows in a ring
  const asked = [];
  const store = { listPriorStoriesByIds: async (run, days, ids) => { asked.push(ids); return ids.map((id) => rows.get(id)).filter(Boolean); } };
  const found = await priorThreads(store, 'r', [{ id: 'top', updates_story_id: 'c59' }, { id: 'side', updates_story_id: 'c59' }, { id: 'own', updates_story_id: 'top' }]);
  assert.equal(asked.length, 40, 'a chain longer than forty links is cut there');
  assert.deepEqual(asked.flat(), Array.from({ length: 40 }, (_, i) => `c${59 - i}`), 'one row a request, none twice, and today\'s own rows never asked for');
  assert.equal(found.length, 40);
  const short = [];
  assert.deepEqual(await priorThreads({ listPriorStoriesByIds: async (r, d, ids) => { short.push(ids); return []; } }, 'r', [{ id: 'a' }, { id: 'b', updates_story_id: 'a' }]), []);
  assert.deepEqual(short, [], 'a brief whose stories update nothing earlier reads nothing');
});

test('the day picker reads each brief\'s date in one short read, never the briefs themselves', async () => {
  const store = seeded();
  const calls = counted(store);
  const r = await briefDays(store, '');
  assert.deepEqual(r.days.map((x) => x.date), [0, 1, 2, 3, 100].map((n) => ago(n).slice(0, 10)));
  assert.equal(r.pick.run.id, 'r-today');
  assert.ok(!names(calls).includes('getBrief') && !names(calls).includes('getBriefHead'));
  const reads = calls.filter((c) => c[0] === 'listBriefDates');
  assert.equal(reads.length, 1);
  assert.deepEqual([...reads[0][1][0]].sort(), ['b-d1', 'b-d2', 'b-d3', 'b-old', 'b-today']);
  const rows = await store.listBriefDates(['b-today', 'b-d1', 'nope']);
  assert.deepEqual(rows.map((b) => Object.keys(b).sort()), [['brief_date', 'id', 'received_at'], ['brief_date', 'id', 'received_at']]);
  // a brief with no date in its subject is dated by its receipt; one whose row cannot be read, by its run
  store._tables.briefs.find((b) => b.id === 'b-d2').brief_date = null;
  store._tables.briefs.find((b) => b.id === 'b-d2').received_at = '2026-01-05T09:00:00Z';
  assert.ok((await briefDays(store, '')).days.some((x) => x.date === '2026-01-05' && x.run.id === 'r-d2'));
  store.listBriefDates = async () => { throw new Error('db: down'); };
  const blind = await briefDays(store, '');
  assert.deepEqual(blind.days.map((x) => x.run.id), ['r-today', 'r-d1', 'r-d2', 'r-d3', 'r-old'], 'the picker still lists the days, by when each run started');
});

test('a view reads the parts of the published cards it prints, and prints what the full rows gave', async () => {
  const store = memoryStore();
  const text = 'LONG-CARD-TEXT '.repeat(200);
  const act = (o = {}) => ({ step: 1, text: 'Block the address at the edge', kind: 'block_indicator', when: 'always', asset: 'network', reversible: true, pattern: null, targets: [{ type: 'ipv4', value: '192.0.2.10', role: 'c2' }], ...o });
  const coverage = { checked_at: '2026-11-20T12:00:00Z', lanes: [{ name: 'Qualys', status: 'covered', note: 'COVERAGE-NOTE' }],
    exposure: { note: null, shodan: { status: 'ok' }, trend: [], items: [{ engine: 'shodan', kind: 'cve', for: 'CVE-2026-424242', query: 'vuln:CVE-2026-424242', note: '', url: 'https://www.shodan.io/search?query=vuln%3ACVE-2026-424242', check: 'counted', total: 12 }] } };
  const draft = (over = {}) => ({ lane: 'Patch now', verdict: 'Patch today.', cves: ['CVE-2026-424242'], what_happened: text, detect: [text], coverage,
    contain: ['Block the address at the edge'], actions: { v: 1, for: 'k', at: '2026-11-20T12:00:00Z', items: [act()], indicators: [] }, enrich: { 'ip|192.0.2.10': { at: '2026-11-20T12:00:00Z', asn: 64500, owner: 'EXAMPLE-NET' } }, ...over });
  await store.insertCardDraft({ title: 'Widgetry RCE exploited', thread_ids: ['s-a1'], score: 9, reasons: [], draft: draft(), status: 'promoted', promoted_slug: 'widgetry-rce-2026', version: 2 });
  await store.insertCardDraft({ title: 'No record yet', thread_ids: ['s-n'], score: 8, reasons: [], draft: draft({ coverage: undefined, actions: undefined, enrich: undefined, contain: undefined }), status: 'promoted', promoted_slug: 'no-record-2026' });
  await store.insertCardDraft({ title: 'Old thing', thread_ids: ['s-b'], score: 7, reasons: [], draft: draft({ archived_on: '2026-11-05' }), status: 'promoted', promoted_slug: 'old-thing-2026' });
  const asked = []; const list = store.listCardDrafts.bind(store); store.listCardDrafts = async (o) => { asked.push(o); return list(o); };
  const ai = (rows) => cardIndex([...rows.active, ...rows.archived]).cards.filter((c) => c.source === 'ai');
  const whole = await publishedRows(store);
  const now = Date.parse('2026-11-21T12:00:00Z'); const base = 'https://cutsign.example.test';

  // Exposure: every card's coverage check and none of its text
  const exp = await publishedRows(store, { parts: ['coverage'] });
  assert.deepEqual(asked.at(-2), { status: 'promoted', archived: false, limit: PUBLISHED_MAX, columns: `${SHORT_COLUMNS},draft->coverage` });
  assert.deepEqual(ai(exp), ai(whole), 'the card list a view draws from, coverage included');
  const report = (rows) => exposureReport(ai(rows), { coverageOf: (c) => c.coverage || null, kevOf: () => ({}), base, now });
  assert.deepEqual(report(exp), report(whole));
  assert.ok(JSON.stringify(report(exp)).includes('vuln:CVE-2026-424242'));
  assert.ok(JSON.stringify(exp).includes('COVERAGE-NOTE') && !JSON.stringify(exp).includes('LONG-CARD-TEXT') && !JSON.stringify(exp).includes('EXAMPLE-NET') && !JSON.stringify(exp).includes('Block the address'));

  // Response: the actions, the Contain list they restate and the looked-up facts; no coverage, no text
  const res = await publishedRows(store, { parts: ['actions', 'contain', 'enrich'] });
  assert.deepEqual(asked.at(-2).columns, `${SHORT_COLUMNS},draft->actions,draft->contain,draft->enrich`);
  const acts = (rows) => actionsReport(ai(rows), { actionsOf: actionsLookup(rows.active), base, now });
  assert.deepEqual(acts(res), acts(whole));
  assert.ok(JSON.stringify(acts(res)).includes('192.0.2.10') && JSON.stringify(acts(res)).includes('EXAMPLE-NET'), 'the record and its looked-up owner reach the feed');
  const lookup = actionsLookup(res.active);
  assert.deepEqual(ai(res).map((c) => [c.slug, lookup(c)?.length ?? null]), ai(whole).map((c) => [c.slug, actionsLookup(whole.active)(c)?.length ?? null]));
  assert.ok(!JSON.stringify(res).includes('COVERAGE-NOTE') && !JSON.stringify(res).includes('LONG-CARD-TEXT'));
  // a part read is shaped like a full row: its parts under `draft`, none left beside it, an absent part absent
  const row = res.active.find((r) => r.promoted_slug === 'widgetry-rce-2026');
  assert.deepEqual(Object.keys(row.draft).sort(), ['actions', 'archived_on', 'contain', 'cves', 'enrich', 'lane', 'verdict']);
  assert.ok(!('actions' in row) && !('contain' in row) && !('enrich' in row));
  assert.deepEqual(Object.keys(res.active.find((r) => r.promoted_slug === 'no-record-2026').draft).sort(), ['archived_on', 'cves', 'lane', 'verdict']);

  // the Cards list as JSON: coverage and the action counts, still no card text
  const all = await publishedRows(store, { parts: CARD_PARTS });
  assert.deepEqual([ai(all), acts(all)], [ai(whole), acts(whole)]);
  assert.ok(!JSON.stringify(all).includes('LONG-CARD-TEXT'));
  assert.ok(JSON.stringify(all.active).length * 5 < JSON.stringify(whole.active).length);
  // a part that is not one of the card's is not asked for; the archived rows stay short; no parts named is the full read
  await publishedRows(store, { parts: ['coverage', 'draft', 'title); drop'] });
  assert.equal(asked.at(-2).columns, `${SHORT_COLUMNS},draft->coverage`);
  assert.equal(asked.at(-1).columns, SHORT_COLUMNS);
  assert.deepEqual(CARD_PARTS, ['coverage', 'actions', 'contain', 'enrich']);
  // a store that cannot filter by archive state falls back to the full rows, as before
  const plain = { listCardDrafts: async (o) => { if (o.archived != null) throw new Error('db: no such operator'); return list({ status: 'promoted', limit: 10 }); } };
  const warn = console.warn; console.warn = () => {};
  try { assert.deepEqual(acts(await publishedRows(plain, { parts: ['actions', 'contain', 'enrich'] })), acts(whole)); } finally { console.warn = warn; }

  const page = readFileSync(new URL('../api/page.js', import.meta.url), 'utf8');
  for (const line of ["view === 'exposure' ? { parts: ['coverage'] }", "view === 'actions' ? { parts: ['actions', 'contain', 'enrich'] }", "view === 'cards' && json ? { parts: CARD_PARTS }", ': { full: false });']) assert.ok(page.includes(line), line);
});

test('a read that can pass a thousand rows is read to its end, a page at a time', async () => {
  assert.equal(PAGE, 1000);
  const table = (n) => { const ranges = []; return { ranges, build: () => ({ range: async (from, to) => { ranges.push([from, to]); return { data: Array.from({ length: Math.max(0, Math.min(n, to + 1) - from) }, (_, i) => from + i), error: null }; } }) }; };
  const a = table(2500);
  const rows = await allPages(a.build);
  assert.equal(rows.length, 2500); assert.deepEqual([rows[0], rows[999], rows[1000], rows[2499]], [0, 999, 1000, 2499]);
  assert.deepEqual(a.ranges, [[0, 999], [1000, 1999], [2000, 2999]]);
  const b = table(1000); assert.equal((await allPages(b.build)).length, 1000); assert.deepEqual(b.ranges, [[0, 999], [1000, 1999]], 'a full page is followed by another request');
  const c = table(12); assert.equal((await allPages(c.build)).length, 12); assert.deepEqual(c.ranges, [[0, 999]]);
  const d = table(5000); assert.equal((await allPages(d.build, { max: 2400 })).length, 2400); assert.deepEqual(d.ranges, [[0, 999], [1000, 1999], [2000, 2399]], 'a cap ends the read exactly there');
  const e = table(0); assert.deepEqual(await allPages(e.build), []);
  await assert.rejects(allPages(() => ({ range: async () => ({ data: null, error: { message: 'boom' } }) })), /db: boom/);

  const db = readFileSync(new URL('../lib/db.js', import.meta.url), 'utf8');
  const body = (name) => { const i = db.indexOf(`    async ${name}(`); assert.ok(i > 0, name); return db.slice(i, db.indexOf('\n    },', i)); };
  // the two reads that had passed a thousand rows, and the joined one that will: in pages, each in an order no two rows share
  assert.match(body('listPriorStories'), /allPages\(\(\) => sb\(\)\.from\('stories'\)[\s\S]*\.order\('created_at'\)\.order\('id'\)\)\)/);
  assert.match(body('listIocCorpus'), /allPages\(\(\) => sb\(\)\.from\('iocs'\)[\s\S]*\.order\('first_seen_at', \{ ascending: false \}\)\.order\('id'\), \{ max: limit \}\)/);
  assert.match(body('listPriorBehaviors'), /allPages\(/); assert.match(body('listPriorBehaviors'), /\.order\('id'\)/);
  // the joined read: other runs, extracted, inside the window, as listPriorStories asks of the stories themselves
  for (const f of [".neq('stories.run_id', runId)", ".eq('stories.status', 'extracted')", ".gte('stories.created_at', since)", "select('pattern_kind,parent,children,stories!inner(status)')"]) assert.ok(body('listPriorBehaviors').includes(f), f);
  for (const f of [".in('id', part)", ".neq('run_id', runId)", ".eq('status', 'extracted')", ".gte('created_at', since)"]) assert.ok(body('listPriorStoriesByIds').includes(f), f);
  // the brief without its mail
  assert.match(db, /const BRIEF_HEAD = '([a-z_]+,)+[a-z_]+';/);
  const head = db.match(/const BRIEF_HEAD = '([^']+)'/)[1].split(',');
  assert.ok(head.includes('subject') && head.includes('brief_date') && head.includes('received_at'));
  for (const col of ['raw_mime', 'clean_text', 'urls']) assert.ok(!head.includes(col), col);
  assert.ok(db.includes("select('id,brief_date,received_at').in('id', part)"));
  // nothing a page calls reads a brief whole
  for (const f of ['../lib/days.js', '../lib/render.js', '../api/page.js']) assert.ok(!/\.getBrief\(/.test(readFileSync(new URL(f, import.meta.url), 'utf8')), f);
});
