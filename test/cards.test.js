// Verdict cards: the manifest (lib/cards.js) and the static pages (public/cards/) must agree,
// and every page must keep the hooks the live scripts and site chrome depend on. These are the
// offline halves of api/selfcheck.js, which validates the same contracts against production.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { CARDS, STATUSES, cardByStory, cardForStory, cardByCve, activeCards, archiveCandidates, cardIndex, makeIndex, replacedBy, slugFor, aiCard, publishedRows, PUBLISHED_MAX, ARCHIVED_MAX, SHORT_COLUMNS, reissueDraftFor } from "../lib/cards.js";
import { memoryStore } from '../lib/store-memory.js';
import { ESQL_ALLOW } from '../lib/lint.js';

const dir = new URL('../public/cards/', import.meta.url);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

test('every manifest card has a page, and every page is in the manifest', () => {
  const files = readdirSync(dir).filter((f) => f.endsWith('.html'));
  const slugs = CARDS.map((c) => c.slug);
  assert.deepEqual(new Set(files), new Set(slugs.map((s) => `${s}.html`)));
  assert.equal(new Set(slugs).size, slugs.length, 'duplicate slug');
});

// Every Splunk block on a hand card has an Elastic ES|QL twin in the same switchable block
// (public/cards/qswitch.js). The ES|QL reads FROM logs-* (the twin of index=*), uses read-only
// commands only, and never names a Splunk index; the Splunk side keeps the index=* rule.
test('every hand card prints its hunts in both dialects, switchable, read-only, generic', () => {
  const unescape = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  for (const c of CARDS) {
    const t = readFileSync(new URL(`${c.slug}.html`, dir), 'utf8');
    assert.ok(t.includes('/cards/qswitch.js'), `${c.slug}: missing the dialect switch script`);
    const blocks = [...t.matchAll(/<div class="qs">([\s\S]*?)<\/div>/g)].map((m) => m[1]);
    assert.ok(blocks.length >= 1, `${c.slug}: no switchable query block`);
    // statements: runs of non-comment lines; a Splunk statement is one that reads index=*
    const statements = (text, comment) => unescape(text).split('\n').filter((l) => !comment.test(l)).join('\n').split(/\n\s*\n/).map((s) => s.trim()).filter(Boolean);
    let splunkQueries = 0; let esqlQueries = 0;
    for (const b of blocks) {
      const spl = b.match(/<pre data-q="spl">([\s\S]*?)<\/pre>/); const esql = b.match(/<pre data-q="esql">([\s\S]*?)<\/pre>/);
      assert.ok(spl && esql, `${c.slug}: a block lacks one dialect`);
      assert.ok(!/<pre(?! data-q=)/.test(b), `${c.slug}: an unlabelled <pre> inside a switch block`);
      assert.ok(!/\bindex\s*=/i.test(esql[1]), `${c.slug}: a Splunk index clause inside the ES|QL block`);
      splunkQueries += statements(spl[1], /^\s*#/).filter((s) => /index=\*/.test(s)).length;
      // each ES|QL statement starts FROM logs-* and pipes only allowed commands
      const stmts = statements(esql[1], /^\s*\/\//);
      assert.ok(stmts.length >= 1, `${c.slug}: empty ES|QL block`);
      for (const s of stmts) {
        assert.match(s, /^FROM logs-\*/, `${c.slug}: ES|QL statement must start FROM logs-*: ${s.slice(0, 60)}`);
        const stripped = s.replace(/"(?:[^"\\]|\\.)*"/g, '""');
        for (const seg of stripped.split('|').slice(1)) {
          const cmd = (seg.trim().match(/^([A-Za-z_]+)/) || [])[1]?.toUpperCase();
          assert.ok(cmd && ESQL_ALLOW.has(cmd), `${c.slug}: ES|QL command not allowed: ${cmd || seg.trim().slice(0, 20)}`);
        }
        esqlQueries++;
      }
    }
    assert.equal(esqlQueries, splunkQueries, `${c.slug}: ${splunkQueries} Splunk searches but ${esqlQueries} ES|QL statements`);
  }
});

test('manifest entries are well-formed and story ids are unique UUIDs', () => {
  for (const c of CARDS) {
    assert.ok(c.title && c.lane && c.summary, `${c.slug}: title/lane/summary required`);
    assert.match(c.date, /^\d{4}-\d{2}-\d{2}$/, `${c.slug}: bad date`);
    for (const id of c.story_ids) assert.match(id, UUID, `${c.slug}: bad story id ${id}`);
    for (const v of c.cves) assert.match(v, /^CVE-\d{4}-\d{4,}$/, `${c.slug}: bad CVE ${v}`);
  }
  assert.equal(cardByStory.size, CARDS.flatMap((c) => c.story_ids).length, 'story id mapped to two cards');
});

test('a card is found through a story\'s update chain, not only on the row the manifest names', () => {
  const card = CARDS[0];
  const carded = card.story_ids[0];
  // day 1 row is the one the manifest names; day 2 and day 3 rows each update the previous day
  const day2 = { id: 'd2d2d2d2-0000-4000-8000-000000000002', updates_story_id: carded };
  const day3 = { id: 'd3d3d3d3-0000-4000-8000-000000000003', updates_story_id: day2.id };
  const priors = new Map([[day2.id, day2]]);
  const lookup = (id) => priors.get(id) || null;
  assert.equal(cardForStory({ id: carded }).slug, card.slug, 'the named row itself');
  assert.equal(cardForStory(day2).slug, card.slug, 'one hop back needs no lookup');
  assert.equal(cardForStory(day3, lookup).slug, card.slug, 'two hops back through the lookup');
  assert.equal(cardForStory(day3), null, 'two hops back without a lookup cannot be resolved');
  assert.equal(cardForStory({ id: 'e4e4e4e4-0000-4000-8000-000000000004', updates_story_id: null }), null, 'no chain, no card');
  // a cycle in the chain terminates
  const loopA = { id: 'a0a0a0a0-0000-4000-8000-00000000000a', updates_story_id: 'b0b0b0b0-0000-4000-8000-00000000000b' };
  const loopB = { id: loopA.updates_story_id, updates_story_id: loopA.id };
  assert.equal(cardForStory(loopA, (id) => (id === loopB.id ? loopB : loopA)), null);
});

test('a story whose chain misses the card is still linked when it names a CVE the card names', () => {
  const card = CARDS.find((c) => c.cves.length);
  // the matcher linked today's row to a sibling thread that never reaches the card (what happened
  // to the PHP2Shell KEV story, whose parent was the separate CVE-2026-115560 story)
  const sibling = { id: 'f1f1f1f1-0000-4000-8000-0000000000f1', updates_story_id: null };
  const today = { id: 'f2f2f2f2-0000-4000-8000-0000000000f2', updates_story_id: sibling.id, cves: [card.cves[0], 'CVE-2026-99999'] };
  assert.equal(cardForStory(today, (id) => (id === sibling.id ? sibling : null)).slug, card.slug);
  assert.equal(cardForStory({ id: today.id, updates_story_id: null, cves: ['CVE-2026-99999'] }), null, 'an unrelated CVE links nothing');
  assert.equal(cardByCve(['CVE-2026-99999']), null);
});

test('every card page keeps the blocks the live scripts and format depend on', () => {
  for (const c of CARDS) {
    const t = readFileSync(new URL(`${c.slug}.html`, dir), 'utf8');
    for (const [needle, why] of [
      ['<!doctype html>', 'standalone page'],
      ['id="pubguid"', 'live published-guidance target'],
      ['id="since"', 'live staleness-strip target'],
      [`QUERY = '`, 'live-fetch topic'],
      ['Inferred detections', 'inferred section'],
      ['@media print', 'print CSS'],
      ['print-color-adjust:exact', 'dark PDF'],
      ['Public OSINT only', 'OSINT footer'],
      ['/?view=cards', 'back link to cards index'],
      ['/cards/lifecycle.js', 'lifecycle banner script'],
    ]) assert.ok(t.includes(needle), `${c.slug}: missing ${why} (${needle})`);
    // the live script needs the as-of date to match the manifest date
    assert.ok(t.includes(`AS_OF = '${c.date}'`), `${c.slug}: AS_OF differs from manifest date`);
  }
});

test('lifecycle fields are consistent', () => {
  const slugs = new Set(CARDS.map((c) => c.slug));
  for (const c of CARDS) {
    assert.ok(STATUSES.includes(c.status), `${c.slug}: bad status ${c.status}`);
    if (c.status !== 'active') assert.match(String(c.archived_on), /^\d{4}-\d{2}-\d{2}$/, `${c.slug}: archived cards need archived_on`);
    if (c.superseded_by) { assert.equal(c.status, 'superseded'); assert.ok(slugs.has(c.superseded_by), `${c.slug}: superseded_by unknown slug`); }
  }
  assert.ok(activeCards().length >= 1);
});

test('archive candidates: quiet, watch-expired, 30+ day old cards only', () => {
  const now = Date.parse('2026-12-01T00:00:00Z');
  const cards = [
    { slug: 'old-quiet', status: 'active', date: '2026-10-01', story_ids: ['a'] },
    { slug: 'old-watched', status: 'active', date: '2026-10-01', story_ids: ['b'] },
    { slug: 'old-recent-dev', status: 'active', date: '2026-10-01', story_ids: ['c'] },
    { slug: 'fresh', status: 'active', date: '2026-11-20', story_ids: ['d'] },
    { slug: 'done', status: 'archived', date: '2026-09-01', story_ids: ['e'] },
  ];
  const rows = [
    { story_id: 'a', status: 'expired', last_change_at: '2026-10-05T00:00:00Z' },
    { story_id: 'b', status: 'active', last_change_at: '2026-10-05T00:00:00Z' },
    { story_id: 'c', status: 'expired', last_change_at: '2026-11-25T00:00:00Z' },
  ];
  assert.deepEqual(archiveCandidates(cards, rows, now).map((c) => c.slug), ['old-quiet']);
  assert.match(archiveCandidates(cards, rows, now)[0].reason, /all watches expired/);
});

test('cardIndex: a published AI draft row is a card beside the manifest, found by thread id and by CVE', () => {
  const row = {
    id: 'aaaaaaaa-0000-4000-8000-000000000001', status: 'promoted', promoted_slug: 'widgetry-rce-2026', version: 2, created_at: '2026-10-28T13:00:00Z', title: 'Widgetry RCE exploited',
    thread_ids: ['bbbbbbbb-0000-4000-8000-000000000001', 'bbbbbbbb-0000-4000-8000-000000000002'],
    draft: { lane: 'Patch now', verdict: 'Patch today.', cves: ['CVE-2026-424242'], coverage: { checked_at: '2026-10-28T13:00:00Z', lanes: [] } },
  };
  const idx = cardIndex([row, { ...row, id: 'x', status: 'draft', promoted_slug: null }, { ...row, id: 'y', promoted_slug: CARDS[0].slug }]);
  assert.equal(idx.cards.length, CARDS.length + 1, 'unpublished rows and a slug clashing with the manifest are not cards');
  const ai = idx.cards.at(-1);
  assert.equal(ai.source, 'ai'); assert.equal(ai.url, '/cards/widgetry-rce-2026'); assert.equal(ai.date, '2026-10-28'); assert.equal(ai.lane, 'Patch now'); assert.equal(ai.version, 2);
  assert.equal(idx.cardForStory({ id: 'cccccccc-0000-4000-8000-000000000001', updates_story_id: row.thread_ids[1] }).slug, 'widgetry-rce-2026');
  assert.equal(idx.cardByCve(['CVE-2026-424242']).slug, 'widgetry-rce-2026');
  assert.equal(idx.cardForStory({ id: CARDS[0].story_ids[0] }).slug, CARDS[0].slug, 'the manifest still resolves');
  assert.equal(cardForStory({ id: 'cccccccc-0000-4000-8000-000000000001', updates_story_id: row.thread_ids[1] }), null, 'the manifest-only index knows nothing of AI cards');
});

test('slugFor: title words plus the year, unique against the manifest and the slugs in use', () => {
  assert.equal(slugFor('Widgetry RCE (CVE-2026-424242) exploited in the wild; patch now', '2026'), 'widgetry-rce-exploited-in-the-2026');
  assert.equal(slugFor('Node.js October security releases', '2026', new Set(['node-js-october-security-releases-2026'])), 'node-js-october-security-releases-2026-2');
  assert.notEqual(slugFor(CARDS[0].title, CARDS[0].date.slice(0, 4)), CARDS[0].slug);
  assert.equal(slugFor('', '2026'), 'card-2026');
});

test('AI cards: the archive mark on the row makes the card archived; published rows come split, in short for the archived', async (t) => {
  const row = (id, draft, over = {}) => ({ id, status: 'promoted', promoted_slug: `${id}-2026`, title: id.toUpperCase(), created_at: '2026-10-01T12:00:00Z', thread_ids: [`s-${id}`], version: 2, draft, ...over });
  const a = row('a', { lane: 'Patch now', verdict: 'Patch today.', cves: ['CVE-2026-1'] });
  const b = row('b', { lane: 'Patch', verdict: 'Was urgent.', cves: ['CVE-2026-2'], archived_on: '2026-11-05' });
  assert.equal(aiCard(a).status, 'active'); assert.equal(aiCard(a).archived_on, null);
  assert.equal(aiCard(b).status, 'archived'); assert.equal(aiCard(b).archived_on, '2026-11-05');
  // the database does the split: full rows for the active, a few columns (as top-level keys) for the archived
  const asked = [];
  const db = { listCardDrafts: async (o) => { asked.push(o); return o.archived ? [{ id: 'b', status: 'promoted', promoted_slug: 'b-2026', title: 'B', created_at: b.created_at, thread_ids: ['s-b'], version: 2, archived_on: '2026-11-05', lane: 'Patch', cves: ['CVE-2026-2'], verdict: 'Was urgent.' }] : [a]; } };
  const p = await publishedRows(db);
  assert.deepEqual(asked.map((o) => [o.status, o.archived, o.limit]), [['promoted', false, PUBLISHED_MAX], ['promoted', true, ARCHIVED_MAX]]);
  assert.ok(!/draft(,|$)/.test(asked[1].columns) && asked[1].columns.includes('draft->archived_on'), 'the archived read carries no card text');
  const idx = cardIndex([...p.active, ...p.archived]);
  const old = idx.cards.find((c) => c.slug === 'b-2026');
  assert.deepEqual([old.status, old.archived_on, old.lane, old.summary, old.cves, old.url], ['archived', '2026-11-05', 'Patch', 'Was urgent.', ['CVE-2026-2'], '/cards/b-2026']);
  assert.equal(idx.cardByStory.get('s-b'), old, 'an old story still finds its archived card');
  assert.equal(idx.cardByCve(['CVE-2026-1']).slug, 'a-2026');
  assert.deepEqual((await publishedRows(db, { archived: false })).archived, []);
  // a store that cannot filter: read as before, split here, and said in the log
  const said = []; const warn = console.warn; console.warn = (m) => said.push(String(m)); t.after(() => { console.warn = warn; });
  const plain = { listCardDrafts: async (o) => { if (o.archived != null) throw new Error('db: no such operator'); return [a, b]; } };
  const q = await publishedRows(plain);
  assert.deepEqual([q.active.map((r) => r.id), q.archived.map((r) => r.id)], [['a'], ['b']]);
  assert.equal(said.length, 1); assert.match(said[0], /archive filter not usable \(db: no such operator\)/);
});

test('published rows in short: a page that only links stories to cards reads no card text and links the same cards', async () => {
  const store = memoryStore();
  const text = 'LONG-CARD-TEXT '.repeat(200);
  const draft = (over = {}) => ({ lane: 'Patch now', verdict: 'Patch today.', cves: ['CVE-2026-424242'], sections: text, coverage: { checked_at: '2026-11-20T12:00:00Z', lanes: [{ text }] }, actions: { steps: [{ text }] }, enrich: { k: text }, ...over });
  const A = await store.insertCardDraft({ title: 'Widgetry RCE exploited', thread_ids: ['s-a1', 's-a2'], score: 9, reasons: [], draft: draft(), status: 'promoted', promoted_slug: 'widgetry-rce-2026', version: 3 });
  await store.insertCardDraft({ title: 'Old thing', thread_ids: ['s-b'], score: 7, reasons: [], draft: draft({ cves: ['CVE-2026-424243'], archived_on: '2026-11-05', lane: 'Patch', verdict: 'Was urgent.' }), status: 'promoted', promoted_slug: 'old-thing-2026', version: 1 });
  await store.insertCardDraft({ title: 'Not published', thread_ids: ['s-c'], score: 5, reasons: [], draft: draft(), status: 'draft' });
  const asked = []; const list = store.listCardDrafts.bind(store); store.listCardDrafts = async (o) => { asked.push(o); return list(o); };

  const whole = await publishedRows(store);
  const short = await publishedRows(store, { full: false });
  assert.deepEqual(asked.map((o) => [o.status, o.archived, o.limit, o.columns || '*']), [
    ['promoted', false, PUBLISHED_MAX, '*'], ['promoted', true, ARCHIVED_MAX, SHORT_COLUMNS],
    ['promoted', false, PUBLISHED_MAX, SHORT_COLUMNS], ['promoted', true, ARCHIVED_MAX, SHORT_COLUMNS]]);
  assert.ok(!/(^|,)draft(,|$)/.test(SHORT_COLUMNS), 'the short read never asks for the whole draft');
  assert.ok(JSON.stringify(whole.active).includes('LONG-CARD-TEXT'));
  assert.ok(!JSON.stringify(short).includes('LONG-CARD-TEXT'), 'no card text, coverage, actions or lookups in a short read');
  assert.ok(JSON.stringify(short.active).length * 10 < JSON.stringify(whole.active).length, 'and it is a small fraction of the full read');
  assert.deepEqual([short.active.length, short.archived.length], [1, 1]);

  // what a link needs is the same either way; only the coverage, which no linking view shows, is absent
  const a = cardIndex([...whole.active, ...whole.archived]); const b = cardIndex([...short.active, ...short.archived]);
  const ai = (idx) => idx.cards.filter((c) => c.source === 'ai');
  assert.deepEqual(ai(b).map(({ coverage, ...c }) => c), ai(a).map(({ coverage, ...c }) => c));
  assert.equal(ai(b).find((c) => c.slug === 'widgetry-rce-2026').coverage, null);
  assert.deepEqual(ai(b).find((c) => c.slug === 'widgetry-rce-2026'), { slug: 'widgetry-rce-2026', title: 'Widgetry RCE exploited', date: A.created_at.slice(0, 10), lane: 'Patch now', summary: 'Patch today.',
    cves: ['CVE-2026-424242'], story_ids: ['s-a1', 's-a2'], status: 'active', archived_on: null, superseded_by: null, source: 'ai', url: '/cards/widgetry-rce-2026', draft_id: A.id, version: 3, coverage: null });
  for (const story of [{ id: 's-a2' }, { id: 'later', updates_story_id: 's-a1' }, { id: 'sibling', cves: ['CVE-2026-424242'] }, { id: 's-b' }, { id: 'nothing' }]) {
    assert.deepEqual(b.cardForStory(story)?.url || null, a.cardForStory(story)?.url || null, `story ${story.id}`);
  }
  assert.equal(b.cardForStory({ id: 'later', updates_story_id: 's-a1' }).url, '/cards/widgetry-rce-2026');

  // a store that cannot filter falls back to the full rows, as before
  const plain = { listCardDrafts: async (o) => { if (o.archived != null) throw new Error('db: no such operator'); return list({ status: 'promoted', limit: 10 }); } };
  const warn = console.warn; console.warn = () => {};
  try { assert.deepEqual((await publishedRows(plain, { full: false })).active.map((r) => r.promoted_slug), ['widgetry-rce-2026']); } finally { console.warn = warn; }
});

test('the page handler reads the cards in full only in the views that show card content', () => {
  const page = readFileSync(new URL('../api/page.js', import.meta.url), 'utf8');
  // each of those views asks for the parts of the cards it prints (test/reads.test.js holds what each part read returns)
  assert.ok(page.includes("const cardRead = (view, json) => (view === 'card' ? { full: true }"));
  assert.ok(page.includes("await publishedRows(store, cardRead(String(req.query.view || ''), json))"));
  // every use of the rows or of the card list sits in one of those four branches, which follow each
  // other in the handler; a view added later that shows card content has to join the set
  const at = (x) => { const i = page.indexOf(x); assert.ok(i > 0, x); return i; };
  const from = at("    if (req.query.view === 'card') {"); const to = at("    if (req.query.view === 'actors') {");
  assert.deepEqual([...page.slice(from, to).matchAll(/^    if \(req\.query\.view === '(\w+)'\) \{/gm)].map((m) => m[1]), ['card', 'cards', 'exposure', 'actions']);
  const load = at('IDX = cardIndex([...aiRows, ...oldRows]);');
  const uses = [...page.matchAll(/IDX\.cards\b|\baiRows\b/g)].map((m) => m.index).filter((i) => i > load + 40);
  assert.ok(uses.length >= 5);
  for (const i of uses) assert.ok(i > from && i < to, `card content used outside the full-read views: ${page.slice(i - 40, i + 40).replace(/\s+/g, ' ')}`);
  // a story's chip needs only a card's address and kind, and a draft's id, version and thread
  assert.ok(page.includes("columns: 'id,thread_ids,version,surfaced_at'"));
  const chips = page.slice(at('const verdictChip = '), at('const updateChip = '));
  assert.deepEqual([...new Set([...chips.matchAll(/\b(?:c|x)\.(\w+)/g)].map((m) => m[1]))].sort(), ['id', 'source', 'thread_ids', 'url', 'version']);
});

test('a hand re-issue supersedes older AI re-issue drafts: only a draft written after the card\'s as-of date is folded in', () => {
  const card = { slug: 'widget-2026', date: '2026-11-29' };
  const row = (id, created_at, slug = 'widget-2026') => ({ id, created_at, status: 'draft', reasons: [`re-issue of card ${slug}`] });
  // written earlier the same day the card was re-issued, or before: the card is newer, nothing is shown
  assert.equal(reissueDraftFor(card, [row('same-day', '2026-11-29T13:05:00Z'), row('older', '2026-11-19T08:00:00Z')]), null);
  // written after the card's date: shown, as before
  assert.equal(reissueDraftFor(card, [row('older', '2026-11-19T08:00:00Z'), row('newer', '2026-11-30T09:00:00Z')]).id, 'newer');
  // another card's draft, a row with no reasons and an empty list are never this card's
  assert.equal(reissueDraftFor(card, [row('other', '2026-12-01T00:00:00Z', 'other-2026'), { id: 'bare', created_at: '2026-12-01T00:00:00Z' }]), null);
  assert.equal(reissueDraftFor(card, undefined), null);
  // the page handler takes its re-issue from this rule, not its own match
  const page = readFileSync(new URL('../api/page.js', import.meta.url), 'utf8');
  assert.ok(page.includes('const x = reissueDraftFor(c, drafts);'));
});

test('a story finds a card by CVE only through the CVEs it is about: one it lists beside its own, or a roundup\'s list, shows no card (2026-12-09)', () => {
  const idx = makeIndex([{ slug: 'nemesiis-2026', title: 'NemesIIS', date: '2026-12-09', status: 'active', cves: ['CVE-2026-142748'], story_ids: ['carded'] }]);
  assert.equal(idx.cardForStory({ id: 'a', cves: ['CVE-2026-142748'], title: 'NemesIIS exploitation spreads' })?.slug, 'nemesiis-2026');
  assert.equal(idx.cardForStory({ id: 'b', cves: ['CVE-2026-145705', 'CVE-2026-142748'], title: 'IIS2Bleed: HTTP.sys memory disclosure (CVE-2026-145705)' }), null);
  assert.equal(idx.cardForStory({ id: 'c', cves: ['CVE-2026-139934', 'CVE-2026-20961', 'CVE-2026-142748'], title: 'Patch Tuesday fixes 1,541 flaws' }), null);
  assert.equal(idx.cardForStory({ id: 'd', updates_story_id: 'carded', cves: [], title: 'A follow-up' })?.slug, 'nemesiis-2026', 'the update chain is read as before');
});


test('a hand-written card replaces the pipeline\'s published card on the same story: one card on the pages, the old address redirects (2026-12-09)', () => {
  const hand = CARDS.find((c) => c.slug === 'nemesiis-2026');
  const row = { id: 'ai-1', status: 'promoted', promoted_slug: 'nemesiis-unauthenticated-rce-in-iis-2026', title: 'NemesIIS', created_at: '2026-12-09T18:49:14Z', thread_ids: [hand.story_ids[0]], draft: { cves: ['CVE-2026-142748'] } };
  const other = { ...row, id: 'ai-2', promoted_slug: 'something-else-2026', thread_ids: ['00000000-0000-4000-8000-000000000001'], draft: { cves: ['CVE-2026-999999'] } };
  assert.equal(replacedBy(row).slug, 'nemesiis-2026');
  assert.equal(replacedBy(other), null);
  assert.equal(replacedBy({ ...row, thread_ids: null }), null);
  const idx = cardIndex([row, other]);
  assert.ok(!idx.cards.some((c) => c.slug === row.promoted_slug), 'the replaced AI card is not listed');
  assert.ok(idx.cards.some((c) => c.slug === 'something-else-2026'), 'an AI card on another story stays');
  assert.equal(idx.cardForStory({ id: hand.story_ids[0] }).slug, 'nemesiis-2026', 'the story links the hand card');
  assert.equal(idx.cardForStory({ id: 'tomorrow', updates_story_id: hand.story_ids[0] }).slug, 'nemesiis-2026');
  // the page handler sends the AI card's address to the hand card before rendering the row
  const page = readFileSync(new URL('../api/page.js', import.meta.url), 'utf8');
  const view = page.slice(page.indexOf("if (req.query.view === 'card') {"));
  assert.ok(view.indexOf('replacedBy(row)') > 0 && view.indexOf('replacedBy(row)') < view.indexOf('res.status(200)'), 'redirect comes before the card is rendered');
  assert.match(view.slice(0, view.indexOf('res.status(200)')), /Location', `\/cards\/\$\{hand\.slug\}\.html`/);
});
