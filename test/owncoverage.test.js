// A hand-written card with no brief story (carded on request, or ahead of the pipeline) has no story
// row to carry its automated coverage check: vendor lanes, exposure queries and Shodan counts. It
// keeps the check in a row of its own (card_checks, named COVERAGE_ROW + slug), the daily sweep fills
// it like any other card's, and the card page and the exposure view read it from there.
// (2026-12-21: the Samba card went out with no exposure block; four older cards had none either.)

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { coverageOnlySweep } from '../lib/hype.js';
import { CARDS, activeCards, storylessCard, coverageLookup, COVERAGE_ROW } from '../lib/cards.js';
import { DIGEST_ROW } from '../lib/cardchecks.js';
import { RECHECK_MS } from '../lib/coverage.js';
import { namedProducts, serviceProtocols } from '../lib/exposure.js';
import { captureOutputs } from './helpers.js';

const NOW = Date.parse('2026-12-22T15:00:00Z');
const OWN = activeCards().filter(storylessCard);
const src = (f) => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

// every public source answers "nothing": the KEV catalog is empty and every feed is a 404
function quietNet() {
  const impl = async (url) => {
    impl.calls.push(String(url));
    if (String(url).includes('cisa.gov/sites/default/files/feeds')) return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
    return new Response('nope', { status: 404 });
  };
  impl.calls = [];
  return impl;
}
const ownRows = (store) => store._tables.card_checks.filter((r) => r.slug.startsWith(COVERAGE_ROW));

test('the manifest has such cards, and the rule is: hand-written, active, no story, at least one CVE', () => {
  assert.ok(OWN.length >= 1, 'no story-less card with a CVE is left in the manifest: point this test at a fixture');
  assert.ok(OWN.some((c) => c.slug === 'samba-dec-2026'));
  for (const c of OWN) assert.ok(c.source === 'hand' && !c.story_ids.length && c.cves.length);
  assert.equal(storylessCard({ source: 'hand', story_ids: [], cves: [] }), false, 'no CVE: nothing to ask the vendors about');
  assert.equal(storylessCard({ source: 'hand', story_ids: ['x'], cves: ['CVE-2026-1'] }), false, 'a story row carries it');
  assert.equal(storylessCard({ source: 'ai', story_ids: [], cves: ['CVE-2026-1'] }), false, 'an AI card carries its own');
  assert.equal(storylessCard({ source: 'hand', story_ids: [], cves: ['CVE-2026-1'] }), true);
});

test('a story-less card gets the daily check, for its own CVEs, kept in a row of its own', async () => {
  const out = captureOutputs();
  const store = memoryStore(); const net = quietNet();
  const c1 = await coverageOnlySweep(store, { fetchImpl: net, now: NOW });
  assert.equal(c1.errors, 0, JSON.stringify(c1));
  assert.equal(c1.coverage_checked, OWN.length);
  assert.deepEqual(ownRows(store).map((r) => r.slug).sort(), OWN.map((c) => COVERAGE_ROW + c.slug).sort(), 'one row per story-less card, and none for any other card');
  for (const card of OWN) {
    const cov = ownRows(store).find((r) => r.slug === COVERAGE_ROW + card.slug).state;
    assert.equal(cov.checked_at, new Date(NOW).toISOString());
    assert.ok(cov.cves.length && cov.cves.every((v) => card.cves.includes(v)) && cov.cves[0] === card.cves[0], `${card.slug}: checked for the CVEs it declares`);
    assert.ok(cov.lanes.length > 5, `${card.slug}: the vendor lanes were asked`);
    const shodan = cov.exposure.items.filter((i) => i.engine === 'shodan').map((i) => i.query);
    assert.ok(shodan.includes(`vuln:${card.cves[0]}`), `${card.slug}: the exposure block carries a Shodan query for its lead CVE`);
    // the card's own summary and title reach the block: the software its prose names, and the port of a network service it is about
    if (!cov.exposure.products.length) for (const n of namedProducts({ title: card.title, context: card.summary })) assert.ok(shodan.includes(`product:"${n}"`), `${card.slug}: a product query for ${n}`);
    for (const p of serviceProtocols(card.title)) for (const port of p.ports) assert.ok(shodan.includes(`port:${port}`), `${card.slug}: port ${port} for ${p.name}`);
  }
  // nothing is stale an hour on; a day on, every one is asked again and its last check is handed on
  const before = net.calls.length;
  const c2 = await coverageOnlySweep(store, { fetchImpl: net, now: NOW + 3600_000 });
  assert.equal(c2.coverage_checked, 0); assert.equal(net.calls.length, before, 'a quiet sweep fetches nothing');
  // (the sweep also announces a new card with no story to subscribers, lib/subscribe.js: that line is not about coverage)
  const said = () => out.discord.filter((l) => !l.includes('announced to subscribers'));
  assert.equal(said().length, 0, 'a first check has nothing to compare with and says nothing');
  // the stored check is what the next one is compared with: a lane it calls published, and the sources no longer do, is said
  const moved = ownRows(store).find((r) => r.slug === COVERAGE_ROW + OWN[0].slug);
  const lane = moved.state.lanes.find((l) => l.status === 'nothing found');
  assert.ok(lane, 'a lane that found nothing');
  lane.status = 'published';
  const first = structuredClone(ownRows(store));
  const c3 = await coverageOnlySweep(store, { fetchImpl: net, now: NOW + RECHECK_MS + 1 });
  assert.equal(c3.coverage_checked, OWN.length); assert.equal(c3.coverage_changed, 1, JSON.stringify(c3));
  for (const r of ownRows(store)) assert.ok(r.state.checked_at > first.find((x) => x.slug === r.slug).state.checked_at, `${r.slug} re-checked`);
  assert.equal(moved.state.lanes.find((l) => l.id === lane.id).status, 'nothing found');
  assert.deepEqual(out.discord.filter((l) => l.startsWith('Cutsign ▣ coverage changed for card')).map((l) => l.split('\n')[0]), [`Cutsign ▣ coverage changed for card ${OWN[0].slug}:`]);
  assert.ok(said()[0].endsWith(`/cards/${OWN[0].slug}.html`));
  assert.equal(ownRows(store).length, OWN.length, 'the same rows, rewritten');
});

test('the stale-card checks never see a coverage row, and neither writer touches the other\'s row', async () => {
  const store = memoryStore();
  const slug = OWN[0].slug;
  await store.putCardCheck(slug, { flags: [{ key: 'kev:x' }] });
  await store.putCardCheck(DIGEST_ROW, { day: '2026-12-22' });
  await store.putCardCoverage(slug, { checked_at: 'a', lanes: [] });
  assert.deepEqual((await store.listCardChecks()).map((r) => r.slug).sort(), [DIGEST_ROW, slug].sort());
  assert.deepEqual(await store.listCardCoverage([slug]), [{ slug, coverage: { checked_at: 'a', lanes: [] } }]);
  await store.putCardCheck(slug, { flags: [] });
  await store.putCardCoverage(slug, { checked_at: 'b', lanes: [] });
  assert.deepEqual((await store.listCardChecks()).find((r) => r.slug === slug).state, { flags: [] });
  assert.equal((await store.listCardCoverage([slug]))[0].coverage.checked_at, 'b');
  assert.equal(store._tables.card_checks.length, 3, 'two rows for the card and the digest row');
  // asked by card: another card's row, or no card at all, costs nothing
  assert.deepEqual(await store.listCardCoverage(['some-other-card-2026']), []);
  assert.deepEqual(await store.listCardCoverage([]), []);
  // the name cannot be a card's (slugs are lower case), is not the digest row's, and has nothing the
  // database API reserves in a filter value or LIKE reads as a wildcard
  assert.ok(/^[A-Z]+-$/.test(COVERAGE_ROW) && CARDS.every((c) => /^[a-z0-9-]+$/.test(c.slug)) && !DIGEST_ROW.startsWith(COVERAGE_ROW));
});

test('a stored check that cannot be read is not replaced, and a write that fails is counted', async () => {
  captureOutputs();
  const kept = { checked_at: '2026-12-01T00:00:00.000Z', cves: [], lanes: [], summary: {}, exposure: { items: [], trend: [{ at: '2026-12-01', totals: {} }] } };
  const store = memoryStore();
  for (const c of OWN) await store.putCardCoverage(c.slug, kept);
  const blind = { ...store, listCardCoverage: async () => { throw new Error('db: connection refused'); } };
  const c1 = await coverageOnlySweep(blind, { fetchImpl: quietNet(), now: NOW });
  assert.equal(c1.coverage_checked, 0, JSON.stringify(c1)); assert.ok(c1.errors >= 1);
  assert.ok(ownRows(store).every((r) => r.state.checked_at === kept.checked_at), 'the stored checks and their trends are untouched');
  const readOnly = { ...store, putCardCoverage: async () => { throw new Error('db: read-only'); } };
  const c2 = await coverageOnlySweep(readOnly, { fetchImpl: quietNet(), now: NOW });
  assert.equal(c2.coverage_checked, OWN.length); assert.equal(c2.errors, OWN.length, JSON.stringify(c2));
});

test('the card page and the exposure view find it: a story-less card\'s own row, a story card\'s story row, an AI card\'s own', async () => {
  const store = memoryStore();
  const own = OWN[0];
  const withStory = CARDS.find((c) => c.source === 'hand' && c.story_ids.length);
  assert.equal((await coverageLookup(store))(own), null, 'nothing stored yet');
  await store.putCardCoverage(own.slug, { checked_at: '2026-12-22T15:00:00.000Z', lanes: [{ id: 'kev' }] });
  store._tables.stories.push({ id: withStory.story_ids[0], raw_iocs: { hype: { card_coverage: { checked_at: '2026-12-20T00:00:00.000Z', lanes: [] } } } });
  const of = await coverageLookup(store);
  assert.deepEqual(of(own), { checked_at: '2026-12-22T15:00:00.000Z', lanes: [{ id: 'kev' }] });
  assert.equal(of(withStory).checked_at, '2026-12-20T00:00:00.000Z');
  assert.deepEqual(of({ source: 'ai', slug: 'x-2026', coverage: { checked_at: 'c' } }), { checked_at: 'c' });
  assert.equal(of(CARDS.find((c) => c.source === 'hand' && !c.story_ids.length && !c.cves.length)), null, 'a story-less card with no CVE has none');
  // the own-row read failing costs only the own rows
  const blind = { ...store, listCardCoverage: async () => { throw new Error('db: connection refused'); } };
  const of2 = await coverageLookup(blind);
  assert.equal(of2(own), null); assert.equal(of2(withStory).checked_at, '2026-12-20T00:00:00.000Z');
});

test('wiring: the database reads, the page and the sweep', () => {
  const db = src('lib/db.js');
  assert.ok(db.includes(".select('slug,state,updated_at').not('slug', 'like', `${COVERAGE_ROW}%`)"), 'the check list leaves the coverage rows out');
  assert.ok(db.includes(".select('slug,state').in('slug', slugs.map((s) => COVERAGE_ROW + s))"), 'coverage is asked by card, never as a whole table');
  assert.ok(db.includes("upsert({ slug: COVERAGE_ROW + slug, state: coverage, updated_at: nowIso() }, { onConflict: 'slug' })"));
  const page = src('api/page.js');
  assert.ok(/import \{[^}]*\bcoverageLookup\b[^}]*\} from '\.\.\/lib\/cards\.js'/.test(page) && !/function coverageLookup/.test(page), 'the page uses the shared lookup');
  assert.equal(page.split('await coverageLookup(store)').length - 1, 2, 'the cards view and the exposure view');
  const hype = src('lib/hype.js');
  const loop = hype.slice(hype.indexOf('const storyless = activeCards().filter(storylessCard);'), hype.indexOf('let heads = [];'));
  assert.ok(loop.includes('if (own.failed) continue;') && loop.includes('if (!coverageStale(prev, now)) continue;'));
  assert.ok(loop.includes("coverageFor({ story: { title: card.title, summary: card.summary }, thread: [], card, kev: await kevOf(), fetchImpl, cache, now, prev })"));
  assert.ok(loop.indexOf('if (seenCards.has(card.slug)) continue;') < loop.indexOf('if (storylessCard(card)) {'), 'a card the main loop already covered today is not checked twice');
});
