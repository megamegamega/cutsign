// Hype score + the draft loop: which stories get nominated, when an AI draft is written, revised
// as evidence changes, and surfaced. Offline: memory store, fake LLM, captured mail and Discord,
// KEV served by a fake fetch.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { memoryStore } from '../lib/store-memory.js';
import { pendingVendorAdvisories, UNREAD_DAYS, dayOneCheck, differentSubject } from '../lib/hype.js';
import { hypeScore, threadOf, hypeSweep, coverageOnlySweep, fetchKev, evidenceFingerprint, describeChanges, actionable, cardDevelopments, cardFacts, describeFacts, P1_REASON, DRAFT_RESERVE_MS , KEV_P1_REASON, KEV_P1_DAYS, kevListedLately, publishStrandedDrafts, STRANDED, STRANDED_REASON } from '../lib/hype.js';
import { scrub, DraftSchema, draftBody, buildDraftInput, huntsWithoutEsql, backfillEsql, lintPublicEsql } from '../lib/carddraft.js';
import { CARDS, cardIndex, aiCard, publishedRows, activeCards, storylessCard } from '../lib/cards.js';
import { RECHECK_MS } from '../lib/coverage.js';
// the manifest's hand-written cards with no brief story: each is checked in any sweep that finds its own check stale (test/owncoverage.test.js)
const OWN = activeCards().filter(storylessCard).length;
import { installFakeLLM, installFakeBatch, captureOutputs } from './helpers.js';
import { collectJobs, collectAndSweep } from '../lib/jobs.js';
import { _resetBatchMode, batchGrammarless, batchPlan } from '../lib/batchmode.js';

// The draft-loop tests below predate auto-publishing and read the loop with it off; the
// publishing tests at the end turn it on explicitly.
process.env.CARD_AUTOPUBLISH = '0';
// Response actions add one small call per published card (lib/actions.js). The tests here count the
// loop's own calls with that off; test/actions.test.js reads the sweeps with it on.
process.env.CARD_ACTIONS = '0';

const uuid = (n) => `${String(n).padStart(8, '0')}-0000-4000-8000-000000000000`;
const story = (n, over = {}) => ({
  id: uuid(n), run_id: 'r1', ordinal: n, status: 'extracted', title: `Story ${n}`, summary: 'What happened, in two sentences.',
  priority: 1, selected: true, cves: [], threat_actor: null, raw_iocs: { exposure: null }, source_urls: [], sources: [], guidance: [],
  behaviors: [], samples: [], newIocs: [], repeatIocs: [], updates_story_id: null, ...over,
});

test('score: fresh KEV counts, a months-old listing does not', () => {
  const kev = new Map([['CVE-2026-1', '2026-10-15'], ['CVE-2021-9', '2021-12-10']]);
  const fresh = hypeScore({ story: story(1, { cves: ['CVE-2026-1'] }), kev, day: '2026-10-16' });
  const stale = hypeScore({ story: story(2, { cves: ['CVE-2021-9'] }), kev, day: '2026-10-16' });
  assert.equal(fresh.score - stale.score, 3);
  assert.ok(fresh.reasons.some((r) => r.startsWith('KEV CVE-2026-1')));
});

test('score: thread age, publishers, primary source, exposure, actor and watch signals add up', () => {
  const day1 = story(1, { source_urls: ['https://a.example.test/1', 'https://b.example.test/1'] });
  const day2 = story(2, { updates_story_id: day1.id, source_urls: ['https://c.example.test/2'] });
  const day3 = story(3, {
    updates_story_id: day2.id, threat_actor: 'UNC0000', raw_iocs: { exposure: { only_if: ['management interface exposed to the internet'] } },
    sources: [{ url: 'https://www.cisa.gov/news-events/alerts/x', publisher: 'CISA' }, { url: 'https://d.example.test/3' }],
  });
  const priorById = new Map([[day1.id, day1], [day2.id, day2]]);
  const thread = threadOf(day3, priorById);
  assert.deepEqual(thread.map((r) => r.id), [day1.id, day2.id, day3.id]);
  const now = Date.parse('2026-10-18T12:00:00Z');
  const events = [
    { watch_story_id: day1.id, created_at: '2026-10-17T20:00:00Z', kind: 'page_changed', level: 'HIGH', assessment: { material: true } },
    { watch_story_id: day2.id, created_at: '2026-10-18T01:00:00Z', kind: 'poc_repo', level: 'LOW' },
    { watch_story_id: day2.id, created_at: '2026-10-10T01:00:00Z', kind: 'new_source', level: 'LOW' }, // too old
  ];
  const { score, reasons } = hypeScore({ story: day3, thread, events, day: '2026-10-18', now });
  // P1 2, deep 1, day 3 → +2, 5 publishers → +2, primary 1, exposure 1, actor 1, material 2, PoC 1
  assert.equal(score, 13, reasons.join(' | '));
  assert.ok(reasons.includes('day 3 of the story +2'));
  assert.ok(reasons.includes('public PoC repo +1'));
});

test('score: two items in one brief are one day of the story, not two', () => {
  const a = story(1, { brief_date: '2026-10-29', cves: ['CVE-2026-41709'] });
  const b = story(2, { brief_date: '2026-10-29', cves: ['CVE-2026-41709'], updates_story_id: a.id });
  const { reasons } = hypeScore({ story: b, thread: threadOf(b, new Map([[a.id, a]])), day: '2026-10-29' });
  assert.ok(!reasons.some((r) => r.startsWith('day ')), reasons.join(' | '));
  const c = story(3, { brief_date: '2026-10-30', cves: ['CVE-2026-41709'], updates_story_id: b.id });
  assert.ok(hypeScore({ story: c, thread: threadOf(c, new Map([[a.id, a], [b.id, b]])), day: '2026-10-30' }).reasons.includes('day 2 of the story +1'));
});

test('threadOf stops at a cycle and at an unloaded row', () => {
  const a = story(1, { updates_story_id: uuid(2) }); const b = story(2, { updates_story_id: uuid(1) });
  assert.equal(threadOf(a, new Map([[b.id, b], [a.id, a]])).length, 2);
  assert.equal(threadOf(story(3, { updates_story_id: uuid(9) }), new Map()).length, 1);
});

test('fetchKev returns an empty map on failure', async () => {
  assert.equal((await fetchKev(async () => { throw new Error('down'); })).size, 0);
  assert.equal((await fetchKev(async () => new Response('{}', { status: 500 }))).size, 0);
});

test('fingerprint, actionability and change description', () => {
  const s = story(1);
  const fp0 = evidenceFingerprint({ story: s, thread: [s], day: '2026-10-16' });
  assert.equal(actionable(fp0), false, 'a P1 with nothing to act on waits');
  const s2 = { ...s, guidance: [{ url: 'https://v.example.test/g', raw: 'hunt', publisher_tier: 'A' }], newIocs: [{ type: 'domain', value_norm: 'c2.example-bad.net' }], cves: ['CVE-2026-1'] };
  const fp1 = evidenceFingerprint({ story: s2, thread: [s2], kev: new Map([['CVE-2026-1', '2026-10-16']]), day: '2026-10-16' });
  assert.equal(actionable(fp1), true);
  assert.deepEqual(describeChanges(fp0, fp1), ['1 new published detection guidance item', '1 new IoC', 'CISA KEV listed CVE-2026-1']);
  assert.deepEqual(describeChanges(null, fp1), []);
});

// The dirty strings are assembled at runtime so this file never carries the patterns the hygiene test forbids.
const dirty = (parts) => parts.join('');
test('scrub applies the repo hygiene rules to machine text', () => {
  const spl = dirty(['index', '=prod_main source', 'type="xyz:abc" host=db1.', 'corp.example.com | stats count']);
  const esql = dirty(['FROM logs-prod-web, <entra_signin>, metrics-x | WHERE host.name == "db1.', 'corp.example.com" | STATS c = COUNT(*)']);
  const d = scrub({ title: 'x', verdict: 'v', detect: [{ name: 'h', log_source: 'EDR', spl, esql, hit_means: 'm' }, { name: 'n', log_source: 'x', spl: 'index=*', esql: null, hit_means: 'm' }],
    what_happened: [dirty(['seen on fs01.', 'internal.example.net'])], scope: { affected: [dirty(['srv.', 'lan.example.org'])] } });
  assert.equal(d.detect[0].spl, 'index=* sourcetype=<xyz:abc> host=<host> | stats count');
  assert.equal(d.detect[0].esql, 'FROM logs-*, <entra_signin> | WHERE host.name == "<host>" | STATS c = COUNT(*)', 'concrete data streams become logs-*; placeholders stay; duplicates collapse');
  assert.equal(d.detect[1].esql, null, 'a hunt with no ES|QL twin stays without one');
  assert.equal(d.what_happened[0], 'seen on <host>');
  assert.equal(d.scope.affected[0], '<host>');
});

const DRAFT = {
  title: 'Vendor appliance zero-day exploited; patch and hunt', verdict: 'Patch today; hunt for shells from the appliance process. [S1]', lane: 'Hunt / IR + patch',
  confidence: 'high', confidence_reason: 'Vendor primary source confirms exploitation.',
  what_happened: ['Vendor confirmed exploitation. [S1]', 'CISA added the CVE to KEV. [S2]'],
  timeline: [{ date: '2026-10-15', event: 'Advisory published', source: 'S1' }],
  detect: [{ name: 'Shell from appliance process', log_source: 'appliance syslog', spl: ['index', '=main parent=httpd child=sh | stats count'].join(''),
    esql: 'FROM logs-* | WHERE process.parent.name == "httpd" AND process.name == "sh" | STATS count = COUNT(*)', hit_means: 'post-exploitation' }],
  verify: ['Confirm the child process is not the vendor backup job.'],
  triage: { priority: 'P1', why: 'Exploited in the wild, internet-facing.' },
  scope: { affected: ['Appliance versions before 1.2'], only_if: ['management interface exposed'], not_affected_if: ['1.2 or later'], fixed_in: '1.2', enumerate: ['Every appliance and its version'] },
  contain: ['Patch to 1.2', 'Rotate credentials'], eradicate: ['Remove the SUID binary'], recover: ['Validate from a clean image'],
  reenter_when: ['A second product is named'], debrief: ['Record patch dates'],
  coverage_checks: [{ category: 'vulnerability scanner', check: 'look up the CVE in the vendor KB' }],
  open_questions: [], changes_since_prior: ['something the model claims changed'],
  sources: [{ ref: 'S1', url: 'https://www.cisa.gov/news-events/alerts/x', publisher: 'CISA' }, { ref: 'S9', url: 'https://invented.example.test/', publisher: null }],
};

/** A run with one P1 deep-read story over the nominate bar, plus one quiet story. */
async function world({ carded = false, actionableStory = true } = {}) {
  const out = captureOutputs();
  const store = memoryStore();
  const t = store._tables;
  const brief = await store.insertBrief({ message_id: 'm1', brief_date: '2026-10-16', subject: 'brief', received_at: '2026-10-16T11:00:00Z' });
  const run = await store.insertRun({ brief_id: brief.id, stage: 'sent' });
  const hot = story(1, { run_id: run.id, cves: actionableStory ? ['CVE-2026-1'] : [], threat_actor: 'UNC0000', id: carded ? CARDS[0].story_ids[0] : uuid(1),
    source_urls: ['https://www.cisa.gov/news-events/alerts/x', 'https://a.example.test/1', 'https://b.example.test/2'], raw_iocs: { exposure: { only_if: ['internet-exposed'] } } });
  const quiet = story(2, { run_id: run.id, priority: 3, selected: false });
  t.stories.push(hot, quiet);
  // KEV from the catalog URL; every coverage source is unreachable in this world unless a test routes it
  const kevFetch = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }] });
  const calls = installFakeLLM(() => DRAFT);
  return { out, store, run, kevFetch, calls, hot };
}
/** A fake network: the KEV catalog, optional canned responses by URL substring, 404 for the rest. */
function routed({ kev = [], routes = {} } = {}) {
  const impl = async (url) => {
    const u = String(url); impl.calls.push(u);
    if (u.includes('cisa.gov/sites/default/files/feeds')) return new Response(JSON.stringify({ vulnerabilities: kev }), { status: 200 });
    for (const [k, body] of Object.entries(routes)) if (u.includes(k)) return new Response(typeof body === 'function' ? body() : body, { status: 200 });
    return new Response('nope', { status: 404 });
  };
  impl.calls = [];
  return impl;
}
const CF_FEED = (hit) => `<rss><channel>${hit ? '<item><title>WAF Release - Emergency - CVE-2026-1</title><link>https://developers.cloudflare.com/waf/change-log/x/</link></item>' : '<item><title>routine</title><link>https://developers.cloudflare.com/waf/change-log/y/</link></item>'}</channel></rss>`;

test('sweep: with no time for a story it yields before starting one and writes nothing; run again, it finishes', async () => {
  const { store, run, kevFetch, calls } = await world();
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now, deadline: Date.now() + DRAFT_RESERVE_MS - 1000 });
  assert.equal(c1.yielded, true); assert.equal(c1.scored, 0); assert.equal(c1.drafted, 0);
  assert.equal(calls.length, 0, 'no model call started');
  assert.equal(store._tables.card_drafts?.length || 0, 0);
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now, deadline: Date.now() + 10 * 60_000 });
  assert.ok(!c2.yielded); assert.equal(c2.drafted, 1, JSON.stringify(c2));
});

test('sweep: nominates, writes an AI draft when actionable, emails and posts it, and does not repeat on unchanged evidence', async () => {
  const { out, store, run, kevFetch, calls, hot } = await world();
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  // P1 2, deep 1, KEV 3, 3 publishers 1, primary 1, exposure 1, actor 1 = 10 → nominated and surfaced
  assert.equal(c1.scored, 2); assert.equal(c1.nominated, 1); assert.equal(c1.drafted, 1); assert.equal(c1.surfaced, 1); assert.equal(c1.errors, 0, JSON.stringify(c1));
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▲ card candidate') && l.includes('KEV CVE-2026-1 +3')));
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI draft ready to publish')));
  assert.equal(out.emails.length, 1); assert.match(out.emails[0].subject, /AI draft ready to publish/);
  const drafts = await store.listCardDrafts();
  assert.equal(drafts.length, 1); assert.equal(drafts[0].status, 'draft'); assert.equal(drafts[0].version, 1); assert.ok(drafts[0].surfaced_at);
  assert.deepEqual(drafts[0].thread_ids, [hot.id]);
  assert.equal(drafts[0].draft.detect[0].spl, 'index=* parent=httpd child=sh | stats count', 'scrubbed before storing');
  assert.deepEqual(drafts[0].draft.changes_since_prior, [], 'a first draft has no change list, whatever the model says');
  assert.ok(!drafts[0].draft.sources.some((s) => s.url.includes('invented')), 'invented sources dropped');
  assert.equal(calls.length, 1); assert.equal(calls[0].schemaName, 'card_draft');
  assert.match(calls[0].messages[0].content, /<story date="2026-10-16" today="true">/);
  assert.doesNotMatch(calls[0].messages[0].content, /<prior_draft/);
  assert.equal((await store.getStory(hot.id)).raw_iocs.hype.draft_id, drafts[0].id);
  // the hourly tick an hour later: same evidence, nothing to say or write
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(c2.nominated, 0); assert.equal(c2.drafted, 0); assert.equal(c2.revised, 0); assert.equal(calls.length, 1); assert.equal(out.emails.length, 1);
  const page = draftBody(drafts[0]);
  assert.match(page, /AI-generated draft, unreviewed/); assert.match(page, /index=\*/); assert.match(page, /Re-enter the loop when/); assert.match(page, /dynamicincidentresponse\.com/);
});

test('sweep: the loop revises the draft when the evidence changes, superseding the prior version', async () => {
  const { out, store, run, kevFetch, calls, hot } = await world();
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  // afternoon: published guidance lands on the story
  const row = store._tables.stories.find((s) => s.id === hot.id);
  store._tables.evidence.push({ id: 'e1', story_id: hot.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 });
  assert.equal(c.revised, 1); assert.equal(c.drafted, 0); assert.equal(calls.length, 2);
  assert.equal(calls[1].effort, 'low', 'a revision edits the prior draft against a change list');
  assert.match(calls[1].messages[0].content, /<prior_draft version="1">/);
  assert.match(calls[1].messages[0].content, /<changes>1 new published detection guidance item<\/changes>/);
  const all = (await store.listCardDrafts()).sort((a, b) => a.version - b.version);
  assert.equal(all.length, 2); assert.equal(all[0].status, 'superseded'); assert.equal(all[1].status, 'draft'); assert.equal(all[1].version, 2); assert.equal(all[1].supersedes, all[0].id);
  assert.deepEqual(all[1].draft.changes_since_prior, ['something the model claims changed']);
  assert.ok(out.discord.some((l) => l.includes('AI draft') && l.includes('Changed: 1 new published detection guidance item')));
  assert.equal(row.raw_iocs.hype.draft_id, all[1].id);
  assert.match(draftBody(all[1]), /Changed since version 1/);
});

test('sweep: a nominated story with nothing actionable waits; actionable but under the publish bar it is still not drafted; it is drafted the sweep it crosses', async () => {
  const { store, run, kevFetch, calls, hot } = await world({ actionableStory: false });
  const now = Date.parse('2026-10-16T13:00:00Z');
  // P1 2, deep 1, 3 publishers 1, primary 1, exposure 1, actor 1 = 7 → nominated, not actionable (and not day one: the run started today, but the knob is tested elsewhere)
  process.env.CARD_P1_DAY_ONE = '0';
  try {
    const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now });
    assert.equal(c1.nominated, 1); assert.equal(c1.drafted, 0); assert.equal(c1.waiting, 1); assert.equal(calls.length, 0);
    // guidance lands: actionable now, score still 7 — a draft nobody would see is not written
    store._tables.evidence.push({ id: 'e1', story_id: uuid(1), kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
    const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3600_000 });
    assert.equal(c2.drafted, 0); assert.equal(c2.below_bar, 1, JSON.stringify(c2)); assert.equal(c2.nominated, 0, 'score unchanged, no second nomination'); assert.equal(calls.length, 0);
    // a material development on watch: +2 → 9, over the bar → its first draft, with everything gathered so far
    store._tables.watches.push({ id: 'w1', story_id: hot.id, title: hot.title, status: 'active' });
    store._tables.watch_events.push({ id: 'ev1', watch_id: 'w1', created_at: '2026-10-16T14:30:00Z', kind: 'new_source', level: 'HIGH', summary: 'Exploitation confirmed.', assessment: { material: true, summary: 'Exploitation confirmed.' } });
    const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
    assert.equal(c3.drafted, 1, JSON.stringify(c3)); assert.equal(c3.surfaced, 1); assert.equal(calls.length, 1);
    assert.equal(calls[0].effort, 'medium', 'a first draft composes');
    assert.match(calls[0].messages[0].content, /<published_guidance>/);
  } finally { delete process.env.CARD_P1_DAY_ONE; }
});

test('sweep: a dismissed draft is left alone; a thread with a hand-written card is skipped', async () => {
  const w = await world();
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  const [d] = await w.store.listCardDrafts();
  await w.store.updateCardDraft(d.id, { status: 'dismissed' });
  w.store._tables.evidence.push({ id: 'e1', story_id: w.hot.id, kind: 'guidance', raw: 'Hunt', url: 'https://v.example.test/g', publisher_tier: 'B' });
  const c = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now: now + 3600_000 });
  assert.equal(c.drafted + c.revised, 0); assert.equal(w.calls.length, 1);
  const k = await world({ carded: true });
  const c2 = await hypeSweep(k.store, { run: k.run, fetchImpl: k.kevFetch, now });
  assert.equal(c2.carded, 1); assert.equal(c2.nominated, 0); assert.equal(k.calls.length, 0); assert.equal(k.out.emails.length, 0);
});

test('sweep: a draft that fails validation twice is reported, not stored, and the nomination still posts', async () => {
  const { out, store, run, kevFetch } = await world();
  installFakeLLM(() => ({ title: 'incomplete' }));
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: Date.parse('2026-10-16T13:00:00Z') });
  assert.equal(c.nominated, 1); assert.equal(c.drafted, 0); assert.equal(c.errors, 1);
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ✖ AI draft failed')));
  assert.equal((await store.listCardDrafts()).length, 0);
});

test('sweep: with the drafts table missing, nominations still post and the counts say what to apply', async () => {
  const { out, store, run, kevFetch, calls } = await world();
  store.listCardDrafts = async () => { throw new Error('relation "card_drafts" does not exist'); };
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: Date.parse('2026-10-16T13:00:00Z') });
  assert.equal(c.nominated, 1); assert.equal(c.drafted, 0); assert.equal(calls.length, 0);
  assert.match(c.drafts_disabled, /0004_card_drafts/);
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▲ card candidate')));
});

test('sweep: a carded thread with a KEV listing after the card date is raised once and gets a re-issue draft', async () => {
  const { out, store, run, calls, hot } = await world({ carded: true });
  const card = CARDS[0];
  const now = Date.parse('2026-10-28T13:00:00Z');
  // the catalog lists the thread's CVE the day after the card was written
  const kevLate = async () => new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-102764', dateAdded: '2026-10-24', dueDate: '2026-10-27' }] }), { status: 200 });
  const c1 = await hypeSweep(store, { run, fetchImpl: kevLate, now });
  assert.equal(c1.carded, 1); assert.equal(c1.stale, 1); assert.equal(c1.drafted, 1); assert.equal(c1.nominated, 0); assert.equal(c1.errors, 0, JSON.stringify(c1));
  const nudge = out.discord.find((l) => l.startsWith(`Cutsign ▲ card ${card.slug}`));
  assert.ok(nudge, out.discord.join('\n')); assert.match(nudge, /CISA KEV listed CVE-2026-102764 on 2026-10-24 \(federal due 2026-10-27\)/); assert.match(nudge, /AI re-issue draft follows/);
  assert.ok(out.discord.some((l) => l.includes(`AI re-issue draft for card ${card.slug}`)));
  assert.equal(calls.length, 1);
  assert.match(calls[0].messages[0].content, new RegExp(`<existing_card slug="${card.slug}" as_of="${card.date}">`));
  assert.match(calls[0].messages[0].content, /<changes>CISA KEV listed CVE-2026-102764/);
  const [d] = await store.listCardDrafts();
  assert.ok(d.surfaced_at, 're-issue drafts are always surfaced'); assert.deepEqual(d.draft.changes_since_prior, ['CISA KEV listed CVE-2026-102764 on 2026-10-24 (federal due 2026-10-27)']);
  assert.deepEqual((await store.getStory(hot.id)).raw_iocs.hype.card_devs, ['kev:CVE-2026-102764']);
  // next tick: the same development is not raised or drafted again
  const c2 = await hypeSweep(store, { run, fetchImpl: kevLate, now: now + 3600_000 });
  assert.equal(c2.stale, 0); assert.equal(c2.drafted + c2.revised, 0); assert.equal(calls.length, 1);
  // a HIGH watch development after the card date is a second, separate development: raised and revised
  const w = { id: 'w1', story_id: hot.id, title: hot.title, status: 'active' };
  store._tables.watches.push(w);
  store._tables.watch_events.push({ id: 'ev1', watch_id: w.id, created_at: '2026-10-28T09:00:00Z', kind: 'kev_added', level: 'HIGH', summary: 'A second product is named.', assessment: { material: true, summary: 'A second product is named.' } });
  const c3 = await hypeSweep(store, { run, fetchImpl: kevLate, now: now + 7200_000 });
  assert.equal(c3.stale, 1); assert.equal(c3.revised, 1); assert.equal(calls.length, 2);
  assert.match(calls[1].messages[0].content, /<prior_draft version="1">/);
  assert.deepEqual((await store.getStory(hot.id)).raw_iocs.hype.card_devs, ['kev:CVE-2026-102764', 'event:ev1']);
});

test('a draft takes its Detect section from the thread\'s proposer hunts instead of inventing queries', async () => {
  const { store, run, kevFetch, calls, hot } = await world();
  const hunt = {
    id: 'p1', name: 'sp_token_then_mail_access', shape: 'correlation', confidence: 'derived', hypothesis: 'A listed appId obtains a token and then reads mail.',
    stages: [{ log_source_key: 'entra_signin', predicate: 'x', fields: [] }, { log_source_key: 'm365_ual', predicate: 'y', fields: [] }], join: { on: 'appId', window: '1h' },
    splunk: 'index=<entra_signin> | join appId [ search index=<m365_ual> | fields appId ] | table appId', elastic: 'FROM <entra_signin> | LOOKUP JOIN <m365_ual> ON appId | KEEP appId',
    params: {}, noise_hint: 'the backup job reads mail on a schedule', from: ['behaviors[0]'], tier: 'proposed', model_tier: 'propose', model: 'm', cost_usd: 0.2,
  };
  const row = store._tables.stories.find((s) => s.id === hot.id);
  row.raw_iocs = { ...(row.raw_iocs || {}), proposed_queries: [hunt] };
  // the model writes its own (unlinted) hunt plus a hit_means for the proposer's; only the latter survives
  const draftCalls = installFakeLLM(() => ({ ...DRAFT, detect: [{ name: 'sp_token_then_mail_access', log_source: 'x', spl: 'index=* ignored', esql: null, hit_means: 'a listed app read a mailbox it never touched before' }, { name: 'invented', log_source: 'y', spl: 'index=* parent=x', esql: 'FROM logs-* | WHERE x == 1', hit_means: 'z' }] }));
  assert.equal(calls.length, 0, 'the fixture fake was replaced before any call');
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: Date.parse('2026-10-16T13:00:00Z') });
  assert.equal(c.drafted, 1, JSON.stringify(c));
  const [d] = await store.listCardDrafts();
  assert.equal(d.draft.detect.length, 1);
  assert.equal(d.draft.detect[0].spl, hunt.splunk); assert.equal(d.draft.detect[0].esql, hunt.elastic); assert.equal(d.draft.detect[0].proposal_id, 'p1');
  assert.equal(d.draft.detect[0].log_source, 'entra_signin → m365_ual'); assert.equal(d.draft.detect[0].hit_means, 'a listed app read a mailbox it never touched before');
  const input = draftCalls.at(-1).messages[0].content;
  assert.match(input, /<proposed_hunts>\n- sp_token_then_mail_access \[entra_signin → m365_ual\] derived:/);
  const page = draftBody(d);
  assert.match(page, /proposer hunt, derived/); assert.match(page, /LOOKUP JOIN &lt;m365_ual&gt;/); assert.match(page, /Noise: the backup job/);
  // both dialects sit in one switchable block (public/cards/qswitch.js adds the Splunk | Elastic tabs)
  assert.match(page, /<div class="qs"><pre data-q="spl">index=&lt;entra_signin&gt;[^<]*<\/pre><pre data-q="esql">FROM &lt;entra_signin&gt;[^<]*<\/pre><\/div>/);
});

test('a model-written hunt renders its ES|QL twin beside the Splunk search, and only the Splunk block when it has none', () => {
  const page = draftBody({ id: 'd1', version: 1, status: 'draft', score: 9, reasons: [], created_at: '2026-10-16T13:00:00Z',
    draft: { ...DRAFT, detect: [DRAFT.detect[0], { name: 'splunk only', log_source: 'x', spl: 'index=* a=1', esql: null, hit_means: 'y' }] } });
  // draftBody renders what it is given (scrub runs in the pipeline), so the fixture's raw index name shows here
  assert.match(page, /<div class="qs"><pre data-q="spl">index=\w+ parent=httpd child=sh \| stats count<\/pre><pre data-q="esql">FROM logs-\* \| WHERE process\.parent\.name == &quot;httpd&quot;[^<]*<\/pre><\/div>/);
  assert.match(page, /<div class="qs"><pre data-q="spl">index=\* a=1<\/pre><\/div>/);
  assert.ok(DraftSchema.safeParse(DRAFT).success, 'the fixture draft is a valid answer');
  assert.ok(!DraftSchema.safeParse({ ...DRAFT, detect: [{ name: 'h', log_source: 'x', spl: 'index=*', hit_means: 'm' }] }).success, 'esql is required (nullable), so the model always answers it');
});

test('cardDevelopments: nothing before the card date, KEV and HIGH events after it', () => {
  const card = { slug: 'x', date: '2026-10-23', cves: ['CVE-2026-1'], story_ids: ['s1'] };
  const thread = [{ id: 's1', cves: ['CVE-2026-1'] }];
  const kev = new Map([['CVE-2026-1', { dateAdded: '2026-10-25', dueDate: null }]]);
  const events = [
    { id: 'a', watch_story_id: 's1', level: 'HIGH', created_at: '2026-10-22T00:00:00Z', kind: 'kev_added' },
    { id: 'b', watch_story_id: 's1', level: 'LOW', created_at: '2026-10-26T00:00:00Z', kind: 'poc_repo' },
    { id: 'c', watch_story_id: 's1', level: 'HIGH', created_at: '2026-10-26T00:00:00Z', kind: 'page_change', summary: 'Vendor confirms exploitation.' },
  ];
  assert.deepEqual(cardDevelopments({ card, thread, kev, events }).map((x) => x.key), ['kev:CVE-2026-1', 'event:c']);
});

test('cardDevelopments: other campaigns in the thread do not re-issue the card (Java4Shell v5, 2026-11-25)', () => {
  const card = { slug: 'java4shell-2026', date: '2026-11-22', cves: ['CVE-2026-114938'], story_ids: ['j1'] };
  const thread = [
    { id: 'j1', cves: ['CVE-2026-114938'] },
    { id: 'r2', cves: ['CVE-2026-114938', 'CVE-2026-76466'] }, // a later roundup row that still names the card's CVE
    { id: 'o3', cves: ['CVE-2026-123890'] },                   // another campaign reached through the update chain
  ];
  const kev = new Map([['CVE-2026-76466', '2026-11-20'], ['CVE-2026-123890', '2026-11-23'], ['CVE-2026-114938', '2026-11-24']]);
  const events = [
    { id: 'e1', watch_story_id: 'o3', level: 'HIGH', created_at: '2026-11-24T00:00:00Z', kind: 'new_source', summary: 'Armory Castle chain.' },
    { id: 'e2', watch_story_id: 'r2', level: 'HIGH', created_at: '2026-11-24T00:00:00Z', kind: 'poc_repo', summary: 'PoC for CVE-2026-76466 published' },
    { id: 'e3', watch_story_id: 'r2', level: 'HIGH', created_at: '2026-11-24T00:00:00Z', kind: 'new_source', summary: 'Exploitation of CVE-2026-114938 seen' },
    { id: 'e4', watch_story_id: 'j1', level: 'HIGH', created_at: '2026-11-24T00:00:00Z', kind: 'page_change', summary: 'Red Hat ships Keycloak image fix' },
  ];
  const got = cardDevelopments({ card, thread, kev, events }).map((x) => x.key);
  assert.deepEqual(got, ['kev:CVE-2026-114938', 'event:e3', 'event:e4']);
});

test('cardDevelopments: a card with no declared CVE keeps its own story events and lists no KEV', () => {
  const card = { slug: 'ssrf', date: '2026-11-21', cves: [], story_ids: ['p1'] };
  const thread = [{ id: 'p1', cves: ['CVE-2026-9'] }];
  const kev = new Map([['CVE-2026-9', '2026-11-25']]);
  const events = [{ id: 'z', watch_story_id: 'p1', level: 'HIGH', created_at: '2026-11-25T00:00:00Z', kind: 'page_change', summary: 'CVE-2026-9 note' }];
  assert.deepEqual(cardDevelopments({ card, thread, kev, events }).map((x) => x.key), ['event:z']);
});

test('draft input carries only stored facts; the schema has no slot for a coverage claim', () => {
  const s = story(1, { guidance: [{ url: 'https://vendor.example.test/g', raw: 'Hunt for X', publisher_tier: 'A' }] });
  const { text, sources } = buildDraftInput({ story: s, thread: [s], data: { date: '2026-10-16' }, score: 7, reasons: ['P1 +2'] });
  assert.equal(sources.length, 1); assert.match(text, /<published_guidance>/);
  assert.ok(!DraftSchema.safeParse({ ...DRAFT, coverage_checks: [{ vendor: 'x', status: 'covered' }] }).success);
});

// ---- auto-publishing and the automated coverage check -------------------------------------------

const published = async () => { process.env.CARD_AUTOPUBLISH = '1'; const w = await world(); return w; };
const off = () => { process.env.CARD_AUTOPUBLISH = '0'; };

test('publish: a draft over the surface bar is published as an AI card with its coverage check, and the site indexes it', async (t) => {
  t.after(off);
  const { out, store, run, calls, hot } = await published();
  const net = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }], routes: { 'developers.cloudflare.com': CF_FEED(true) } });
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: net, now });
  assert.equal(c1.published, 1); assert.equal(c1.drafted, 1); assert.equal(c1.coverage_checked, 1 + OWN); assert.equal(c1.errors, 0, JSON.stringify(c1));
  const [row] = await store.listCardDrafts();
  assert.equal(row.status, 'promoted'); assert.equal(row.promoted_slug, 'vendor-appliance-zero-day-exploited-2026'); assert.ok(row.surfaced_at);
  assert.deepEqual(row.draft.cves, ['CVE-2026-1']);
  const cov = row.draft.coverage;
  assert.ok(cov?.lanes?.length, 'coverage stored on the draft');
  assert.equal(cov.lanes.find((l) => l.id === 'kev:CVE-2026-1').status, 'published');
  assert.equal(cov.lanes.find((l) => l.id === 'cloudflare_waf').status, 'published');
  assert.equal(cov.lanes.find((l) => l.id === 'crowdstrike').status, 'check failed');
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI verdict card published') && l.includes('/cards/vendor-appliance-zero-day-exploited-2026') && l.includes('coverage:')), out.discord.join('\n'));
  assert.match(out.emails[0].subject, /AI verdict card published/);
  assert.equal(calls.length, 1, 'coverage is fetches, not model calls');
  // the site: the row is a card, found from the story thread; its page says what it is
  const idx = cardIndex(await store.listCardDrafts({ status: 'promoted' }));
  assert.equal(idx.cardForStory(hot).url, '/cards/vendor-appliance-zero-day-exploited-2026');
  const page = draftBody(row, { published: true });
  assert.match(page, /published automatically by the pipeline/); assert.match(page, /Detection coverage — checked automatically/); assert.match(page, /Cloudflare WAF/);
  assert.doesNotMatch(page, /human edit/);
  // an hour later: nothing new, coverage not yet stale, no second publish
  const c2 = await hypeSweep(store, { run, fetchImpl: net, now: now + 3600_000 });
  assert.equal(c2.published, 0); assert.equal(c2.coverage_checked, 0); assert.equal(calls.length, 1);
});

test('publish: a P1 is drafted and published on day one even with a score far below the bar; the banner says it is an early read; CARD_P1_DAY_ONE=0 reverts', async (t) => {
  t.after(() => { off(); delete process.env.CARD_P1_DAY_ONE; });
  const { out, store, run, hot } = await published();
  // day one of a P1 from two secondary outlets: no deep read, no fresh KEV, no primary source, no actor → score 2
  Object.assign(hot, { selected: false, threat_actor: null, source_urls: ['https://news.example.test/a', 'https://news.example.test/b'], raw_iocs: { exposure: { fixed_in: '2.4.1' } } }); // actionable: a fix version is stated
  const net = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2021-01-01' }] });
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c = await hypeSweep(store, { run, fetchImpl: net, now });
  assert.equal(c.published, 1, JSON.stringify(c)); assert.equal(c.drafted, 1);
  const [row] = await store.listCardDrafts();
  assert.equal(row.status, 'promoted'); assert.ok(row.promoted_slug);
  assert.ok(row.score < 6, `score ${row.score} is below even the nomination bar`);
  assert.ok(row.reasons.includes(P1_REASON), row.reasons.join(' | '));
  const page = draftBody(row, { published: true });
  assert.match(page, /on day one because the brief rated the story P1/); assert.match(page, /early read from few sources/);
  assert.ok(out.discord.some((l) => l.includes('card candidate') && l.includes('P1: card on day one')), out.discord.join('\n'));
  // the knob off: the same story is skipped on score alone
  process.env.CARD_P1_DAY_ONE = '0';
  const w2 = await published();
  Object.assign(w2.hot, { selected: false, threat_actor: null, source_urls: ['https://news.example.test/a'], raw_iocs: { exposure: { fixed_in: '2.4.1' } } });
  const c2 = await hypeSweep(w2.store, { run: w2.run, fetchImpl: net, now });
  assert.equal(c2.published, 0); assert.equal(c2.drafted, 0);
  // a P1 with nothing actionable yet is not drafted, and Discord says what it is waiting for
  delete process.env.CARD_P1_DAY_ONE;
  const w3 = await published();
  Object.assign(w3.hot, { selected: false, threat_actor: null, cves: [], source_urls: ['https://news.example.test/a'], raw_iocs: { exposure: null }, behaviors: [] });
  const c3 = await hypeSweep(w3.store, { run: w3.run, fetchImpl: net, now });
  assert.equal(c3.published, 0); assert.equal(c3.waiting, 1, JSON.stringify(c3));
  assert.ok(w3.out.discord.some((l) => l.includes('P1 without anything actionable yet')), w3.out.discord.join('\n'));
});

/** Four more P1s behind the world's hot story: quick reads from two outlets, each with a fix version (actionable), far under the bar. */
test('publish: a day-one card built from a quick read marks the brief link nobody opened and lists it for the follow-up, while the story is fresh', async (t) => {
  t.after(off);
  const now = Date.parse('2026-10-16T13:00:00Z');
  const B = 'https://news.example.test/b';
  const make = async (created_at) => {
    const w = await published();
    Object.assign(w.hot, { selected: false, threat_actor: null, cves: [], source_urls: ['https://news.example.test/a', B], raw_iocs: { exposure: { fixed_in: '2.4.1' } }, created_at });
    const c = await hypeSweep(w.store, { run: w.run, fetchImpl: routed({}), now });
    assert.equal(c.published, 1, JSON.stringify(c));
    return { ...w, row: (await w.store.listCardDrafts())[0] };
  };
  const { row, hot } = await make(new Date(now - 3600_000).toISOString());
  assert.deepEqual(row.draft.coverage.unread_sources, [{ url: B, story_id: hot.id }]);
  assert.equal(row.draft.sources.find((x) => x.url === B).unread, true); assert.ok(!row.draft.sources.find((x) => x.url !== B).unread);
  assert.match(draftBody(row, { published: true }), /news\.example\.test\/b<\/a>[^<]* · listed in the brief, not read when this version was written/);
  assert.deepEqual(pendingVendorAdvisories([row]), [{ head_id: row.id, slug: row.promoted_slug, cve: null, story_id: hot.id, url: B, tries: 0 }]);
  // a story older than the window: its card is not re-opened for a link of weeks ago
  const old = await make(new Date(now - (UNREAD_DAYS + 1) * 86_400_000).toISOString());
  assert.deepEqual(old.row.draft.coverage.unread_sources, []); assert.deepEqual(pendingVendorAdvisories([old.row]), []);
});

const moreP1s = (w) => { for (const n of [3, 4, 5, 6]) w.store._tables.stories.push(story(n, { run_id: w.run.id, selected: false, source_urls: ['https://news.example.test/a', 'https://news.example.test/b'], raw_iocs: { exposure: { fixed_in: `2.4.${n}` } } })); };

test('publish: day-one cards go to the brief\'s first CARD_P1_PER_DAY P1s (3); the others are counted and wait for the publish bar, sweep after sweep', async (t) => {
  t.after(() => { off(); delete process.env.CARD_P1_PER_DAY; });
  const w = await published(); moreP1s(w);
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  assert.equal(c.published, 3, JSON.stringify(c)); assert.equal(c.day_one_capped, 2); assert.equal(w.calls.length, 3);
  const rows = await w.store.listCardDrafts();
  assert.deepEqual(rows.map((r) => r.story_id).sort(), [uuid(1), uuid(3), uuid(4)], 'the top story and the next two P1s in brief order');
  assert.equal(w.out.emails.filter((m) => /AI verdict card published/.test(m.subject)).length, 3);
  // the cards existing changes nothing: no slot passes to the fourth P1 on a later sweep
  const c2 = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now: now + 3600_000 });
  assert.equal(c2.published, 0, JSON.stringify(c2)); assert.equal(c2.day_one_capped, 2); assert.equal(w.calls.length, 3);
  // the knob raised: every P1 gets its card
  process.env.CARD_P1_PER_DAY = '9';
  const c3 = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now: now + 7200_000 });
  assert.equal(c3.published, 2, JSON.stringify(c3)); assert.ok(!c3.day_one_capped); assert.equal(w.calls.length, 5);
});

test('a follow-up that continues a carded thread reaches the card whatever its own score: a fact the card lacks revises it, under the card\'s score, with no candidate line', async (t) => {
  t.after(off);
  const w = await published();
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  assert.equal(c1.published, 1, JSON.stringify(c1));
  const [v1] = await w.store.listCardDrafts();
  // five days on: a P3 quick read continues the story and states a fix version; on its own it scores far under the nominate bar
  const brief2 = await w.store.insertBrief({ message_id: 'm2', brief_date: '2026-10-21', subject: 'brief', received_at: '2026-10-21T11:00:00Z' });
  const run2 = await w.store.insertRun({ brief_id: brief2.id, stage: 'sent', started_at: '2026-10-21T11:30:00Z' });
  const follow = story(8, { run_id: run2.id, priority: 3, selected: false, title: 'Vendor says the fix is out', updates_story_id: w.hot.id, source_urls: ['https://a.example.test/1'], raw_iocs: { exposure: { fixed_in: '9.9.1' } } });
  const lone = story(9, { run_id: run2.id, priority: 3, selected: false, title: 'A quiet story of its own', source_urls: ['https://a.example.test/9'], raw_iocs: { exposure: { fixed_in: '1.2.3' } } });
  // and a P3 that continues the brief's uncarded quiet story: a thread, but no card to reach
  const orphan = story(10, { run_id: run2.id, priority: 3, selected: false, title: 'More on the quiet story', updates_story_id: uuid(2), source_urls: ['https://a.example.test/10'], raw_iocs: { exposure: { fixed_in: '4.5.6' } } });
  w.store._tables.stories.push(follow, lone, orphan);
  for (const id of [w.hot.id, uuid(2)]) { const row = w.store._tables.stories.find((x) => x.id === id); row.created_at = new Date(Date.now() - 86_400_000).toISOString(); delete row.raw_iocs?.hype; } // inside the store's trailing window; no verdict recorded for either
  const lines = w.out.discord.length;
  const c2 = await hypeSweep(w.store, { run: run2, fetchImpl: w.kevFetch, now: Date.parse('2026-10-21T13:00:00Z') });
  assert.equal(c2.revised, 1, JSON.stringify(c2)); assert.equal(c2.drafted, 0); assert.equal(c2.errors, 0);
  const rows = await w.store.listCardDrafts({ storyIds: [w.hot.id], limit: 5 });
  const v2 = rows.find((r) => r.version === 2);
  assert.deepEqual([v2.status, v2.promoted_slug, v2.story_id], ['promoted', v1.promoted_slug, uuid(8)]);
  assert.deepEqual(v2.thread_ids, [w.hot.id, uuid(8)]);
  assert.deepEqual([v2.score, v2.reasons], [v1.score, v1.reasons], 'the card keeps its own score and reasons');
  const mine = (await w.store.getStory(uuid(8))).raw_iocs.hype;
  assert.ok(mine.score < 6, `the follow-up's own verdict is its own (${mine.score})`); assert.equal(mine.draft_id, v2.id);
  assert.ok(!w.out.discord.slice(lines).some((l) => l.startsWith('Cutsign ▲ card candidate')), 'not a candidate: it feeds a card that exists');
  assert.ok(w.out.discord.slice(lines).some((l) => l.startsWith('Cutsign ▣ AI verdict card re-issued (v2)')));
  // a low-scoring story that continues nothing, or continues a thread with no published card, is left alone as before
  assert.equal((await w.store.listCardDrafts({ storyIds: [uuid(10), uuid(2)], limit: 5 })).length, 0);
  assert.equal((await w.store.getStory(uuid(10))).raw_iocs.hype, undefined);
  assert.equal((await w.store.listCardDrafts({ storyIds: [uuid(9)], limit: 5 })).length, 0);
  assert.equal((await w.store.getStory(uuid(9))).raw_iocs.hype, undefined);
});

test('KEV rule: a P1 whose flaw was KEV-listed within the week gets its card whatever its score, past the day-one three and on an older brief; an old listing, a P2 or the switch off does not', async (t) => {
  t.after(() => { off(); delete process.env.CARD_KEV_P1; });
  const kev = (five) => routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }, { cveID: 'CVE-2026-5', dateAdded: five }, { cveID: 'CVE-2021-9', dateAdded: '2021-12-10' }, { cveID: 'CVE-2026-7', dateAdded: '2026-10-15' }] });
  // the brief: the hot story and four more P1s (day-one cards: 1, 3, 4). Story 5 carries a CVE with a KEV listing,
  // story 6 one listed in 2021, and a P2 (story 7) one listed yesterday
  const make = async () => {
    const w = await published(); moreP1s(w);
    const row = (n) => w.store._tables.stories.find((x) => x.id === uuid(n));
    row(5).cves = ['CVE-2026-5']; row(6).cves = ['CVE-2021-9'];
    w.store._tables.stories.push(story(7, { run_id: w.run.id, priority: 2, selected: false, cves: ['CVE-2026-7'], source_urls: ['https://news.example.test/a'], raw_iocs: { exposure: { fixed_in: '2.4.7' } } }));
    return w;
  };
  const cardedIds = async (w) => (await w.store.listCardDrafts({ limit: 20 })).map((r) => Number(r.story_id.slice(0, 8))).sort();
  const now = Date.parse('2026-10-16T13:00:00Z');
  const w = await make();
  const c = await hypeSweep(w.store, { run: w.run, fetchImpl: kev('2026-10-14'), now });
  assert.deepEqual(await cardedIds(w), [1, 3, 4, 5], JSON.stringify(c)); assert.equal(c.published, 4); assert.equal(c.day_one_capped, 1, 'story 6: an old listing is not the rule');
  const five = (await w.store.listCardDrafts({ limit: 20 })).find((r) => r.story_id === uuid(5));
  assert.equal(five.status, 'promoted'); assert.ok(five.score < 6, `under the nominate bar (${five.score}): the rule alone carried it`);
  assert.ok(five.reasons.includes(KEV_P1_REASON) && !five.reasons.includes(P1_REASON), five.reasons.join(' | '));
  assert.ok((await w.store.listCardDrafts({ limit: 20 })).filter((r) => r.story_id !== uuid(5)).every((r) => !r.reasons.includes(KEV_P1_REASON)));
  // the switch off: the score and the day-one slots alone
  process.env.CARD_KEV_P1 = '0';
  const v = await make();
  await hypeSweep(v.store, { run: v.run, fetchImpl: kev('2026-10-14'), now });
  assert.deepEqual(await cardedIds(v), [1, 3, 4]);
  delete process.env.CARD_KEV_P1;
  // an older brief, swept ten days on, two days after the listing landed: no day-one slot applies, the rule does
  const o = await make(); o.run.started_at = '2026-10-16T11:30:00Z';
  const co = await hypeSweep(o.store, { run: o.run, fetchImpl: kev('2026-10-24'), now: Date.parse('2026-10-26T15:00:00Z') });
  assert.deepEqual(await cardedIds(o), [1, 5], JSON.stringify(co)); // story 1 is over the bar on its score
  // the same brief swept once the listing is more than a week old: the rule has lapsed, nothing is carded late
  const l = await make(); l.run.started_at = '2026-10-16T11:30:00Z';
  await hypeSweep(l.store, { run: l.run, fetchImpl: kev('2026-10-24'), now: Date.parse('2026-11-05T15:00:00Z') });
  assert.deepEqual(await cardedIds(l), [1]);
  // the helper: a listing from a day ahead (the catalog's date is a US day) to KEV_P1_DAYS back
  const th = [{ cves: ['CVE-A', 'CVE-B', 'CVE-C', 'CVE-D'] }];
  const at = Date.parse('2026-10-20T12:00:00Z');
  assert.deepEqual(kevListedLately(th, new Map([['CVE-A', '2026-10-20'], ['CVE-B', '2026-10-13'], ['CVE-C', '2026-10-12'], ['CVE-X', '2026-10-20']]), at), ['CVE-A', 'CVE-B']);
  assert.equal(KEV_P1_DAYS, 7);
});

test('preview drafts from before 4 November are published once, as written, with nobody mailed; everything else is left alone', async (t) => {
  t.after(() => { off(); delete process.env.STRANDED_DRAFTS; });
  process.env.CARD_AUTOPUBLISH = '1';
  const out = captureOutputs();
  const store = memoryStore();
  await store.insertSubscriber({ email: 'subscriber@example.test', token: 'b'.repeat(48), status: 'confirmed', requested_at: '2026-10-16T10:00:00Z' });
  const mk = (n, over = {}) => store.insertCardDraft({ story_id: uuid(n), thread_ids: [uuid(n)], title: `Example flaw ${n} reported exploited`, score: 7, reasons: ['P1 +2', 'deep read +1'], version: 1, status: 'draft',
    created_at: '2026-11-03T13:00:00Z', surfaced_at: null, draft: { ...DRAFT }, ...over });
  const a = await mk(1); const b = await mk(2, { created_at: '2026-10-28T13:00:00Z', title: 'Example flaw 1 reported exploited' }); // the same title: its own slug
  const later = await mk(3, { created_at: '2026-11-10T13:00:00Z' });                         // written after previews stopped: the loop's
  const reissue = await mk(4, { reasons: ['re-issue of card hand-card-2026'] });              // a re-issue draft for a hand-written card
  await mk(5, { status: 'promoted', promoted_slug: 'example-flaw-5-2026', created_at: '2026-11-04T13:00:00Z' });
  const superseded = await mk(5, { created_at: '2026-11-02T13:00:00Z' });                     // its thread has a published card
  await mk(6, { status: 'dismissed', created_at: '2026-11-04T13:00:00Z' });
  const afterDismiss = await mk(6, { created_at: '2026-11-01T13:00:00Z' });                   // its thread was dismissed
  const now = Date.parse('2026-12-07T15:00:00Z');
  // autopublish off: nothing; the switch off: nothing
  process.env.CARD_AUTOPUBLISH = '0'; assert.equal(await publishStrandedDrafts(store, { now }), null); process.env.CARD_AUTOPUBLISH = '1';
  process.env.STRANDED_DRAFTS = '0'; assert.equal(await publishStrandedDrafts(store, { now }), null); delete process.env.STRANDED_DRAFTS;
  const r = await publishStrandedDrafts(store, { now });
  assert.deepEqual(r.published.length, 2);
  const A = await store.getCardDraft(a.id); const B = await store.getCardDraft(b.id);
  assert.deepEqual([A.status, B.status], ['promoted', 'promoted']); assert.ok(A.promoted_slug && B.promoted_slug && A.promoted_slug !== B.promoted_slug);
  assert.deepEqual(r.published.slice().sort(), [A.promoted_slug, B.promoted_slug].sort());
  assert.equal(A.surfaced_at, '2026-12-07T15:00:00.000Z'); assert.ok(A.reasons.includes(STRANDED_REASON)); assert.deepEqual(A.draft, { ...DRAFT }, 'not rewritten');
  for (const x of [later, reissue, superseded, afterDismiss]) assert.equal((await store.getCardDraft(x.id)).status, 'draft');
  assert.deepEqual(out.emails, [], 'nobody mailed');
  assert.equal(out.discord.length, 1); assert.match(out.discord[0], /^Cutsign ▣ 2 preview drafts from before 4 November published as written \(one time; nobody mailed\):/);
  assert.ok(out.discord[0].includes(`/cards/${A.promoted_slug}`) && out.discord[0].includes(`/cards/${B.promoted_slug}`));
  // once: the next tick finds nothing; and past its end date the step does not read at all
  assert.equal(await publishStrandedDrafts(store, { now: now + 3600_000 }), null); assert.equal(out.discord.length, 1);
  const c = await mk(7);
  const dead = { ...store, listCardDrafts: async () => { throw new Error('no read is expected'); } };
  assert.equal(await publishStrandedDrafts(dead, { now: Date.parse(STRANDED.until) }), null);
  assert.equal((await store.getCardDraft(c.id)).status, 'draft');
});

test('publish: a revision re-issues the published card in place (same slug, old version superseded); dismissing unpublishes', async (t) => {
  t.after(off);
  const { store, run, kevFetch, calls, hot, out } = await published();
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  store._tables.evidence.push({ id: 'e1', story_id: hot.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 });
  assert.equal(c.revised, 1); assert.equal(c.published, 1); assert.equal(calls.length, 2);
  const all = (await store.listCardDrafts()).sort((a, b) => a.version - b.version);
  assert.equal(all[0].status, 'superseded'); assert.equal(all[1].status, 'promoted'); assert.equal(all[1].promoted_slug, all[0].promoted_slug);
  assert.equal(cardIndex(all).cards.filter((x) => x.source === 'ai').length, 1, 'one card, the current version');
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI verdict card re-issued (v2)')));
  // a person dismisses it: the loop stops and the card is gone from the index
  await store.updateCardDraft(all[1].id, { status: 'dismissed' });
  store._tables.evidence.push({ id: 'e2', story_id: hot.id, kind: 'guidance', raw: 'Hunt for Y', url: 'https://v.example.test/g', publisher_tier: 'B' });
  const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 8 * 3600_000 });
  assert.equal(c3.drafted + c3.revised + c3.published, 0); assert.equal(calls.length, 2);
  assert.equal(cardIndex(await store.listCardDrafts()).cards.filter((x) => x.source === 'ai').length, 0);
});

test('publish: a revision that leaves the Contain list alone keeps the card\'s response actions, and the record is not shown to the model', async (t) => {
  t.after(off);
  const { store, run, kevFetch, calls, hot } = await published();
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  const [v1] = await store.listCardDrafts({ status: 'promoted' });
  const item = (step, text) => ({ step, text, kind: 'other', when: 'always', asset: 'any', reversible: true, pattern: null, targets: [] });
  const actions = { v: 1, for: 'record-key-0001', at: new Date(now).toISOString(), items: v1.draft.contain.map((text, i) => item(i + 1, text)), indicators: [] };
  await store.updateCardDraft(v1.id, { draft: { ...v1.draft, actions } });
  store._tables.evidence.push({ id: 'e1', story_id: hot.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
  assert.equal((await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 })).revised, 1);
  const [v2] = await store.listCardDrafts({ status: 'promoted' });
  assert.equal(v2.version, 2); assert.deepEqual(v2.draft.actions, actions);
  assert.match(calls[1].messages[0].content, /<prior_draft version="1">/);
  assert.ok(!calls[1].messages[0].content.includes('record-key-0001'), 'the prior draft goes to the model without the record');
  // a record that no longer restates the list is not carried: the next sweep classifies the new row
  await store.updateCardDraft(v2.id, { draft: { ...v2.draft, actions: { ...actions, items: [item(1, 'Some other step')] } } });
  store._tables.evidence.push({ id: 'e2', story_id: hot.id, kind: 'guidance', raw: 'Hunt for Y', url: 'https://v.example.test/g', publisher_tier: 'B' });
  assert.equal((await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 8 * 3600_000 })).revised, 1);
  const [v3] = await store.listCardDrafts({ status: 'promoted' });
  assert.equal(v3.version, 3); assert.ok(!('actions' in v3.draft));
});

test('publish: with autopublish off the draft waits; turning it on publishes it on the next sweep without a new model call', async (t) => {
  t.after(off);
  const { out, store, run, kevFetch, calls } = await world();
  await store.insertSubscriber({ email: 'subscriber@example.test', token: 'b'.repeat(48), status: 'confirmed', requested_at: '2026-10-16T10:00:00Z' });
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal((await store.listCardDrafts())[0].status, 'draft');
  assert.ok(!out.emails.some((m) => m.to === 'subscriber@example.test'), 'an unpublished draft is not mailed to subscribers');
  process.env.CARD_AUTOPUBLISH = '1';
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(c.published, 1); assert.equal(calls.length, 1);
  const [row] = await store.listCardDrafts();
  assert.equal(row.status, 'promoted'); assert.ok(row.promoted_slug);
  // published without a rewrite is still the card's first publication: subscribers are mailed, once
  const mails = out.emails.filter((m) => m.to === 'subscriber@example.test');
  assert.equal(mails.length, 1, JSON.stringify(c)); assert.equal(c.subscribers_notified, 1);
  assert.match(mails[0].subject, /new verdict card/); assert.ok(mails[0].html.includes(`/cards/${row.promoted_slug}`));
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
  assert.equal(out.emails.filter((m) => m.to === 'subscriber@example.test').length, 1, 'not again on the next sweep');
});

test('mail: a published card\'s first publication is emailed; its re-issue posts to Discord and sends no email', async (t) => {
  t.after(off);
  const { store, run, kevFetch, hot, out } = await published();
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(out.emails.filter((m) => /AI verdict card published/.test(m.subject)).length, 1, 'the first publication is emailed');
  const before = out.emails.length;
  store._tables.evidence.push({ id: 'e1', story_id: hot.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 });
  assert.equal(c.revised, 1); assert.equal(c.published, 1);
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI verdict card re-issued (v2)')), 'the re-issue still reaches Discord');
  assert.equal(out.emails.length, before, 'no email for the re-issue');
  assert.ok(!out.emails.some((m) => /re-issued/.test(m.subject)));
});

test('mail: a draft revised while unpublished and published later is emailed as a publication, not called a re-issue', async (t) => {
  t.after(off);
  const { store, run, kevFetch, hot, out } = await world(); // autopublish off: the draft waits
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  store._tables.evidence.push({ id: 'e1', story_id: hot.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 });
  const head = (await store.listCardDrafts()).find((d) => d.status === 'draft');
  assert.equal(head.version, 2, 'revised while unpublished');
  const before = out.emails.length;
  process.env.CARD_AUTOPUBLISH = '1';
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 5 * 3600_000 });
  assert.equal(c.published, 1, JSON.stringify(c));
  const mails = out.emails.slice(before);
  assert.equal(mails.length, 1, 'its first publication is emailed'); assert.match(mails[0].subject, /AI verdict card published/);
  assert.ok(!out.discord.some((l) => /re-issued/.test(l)), 'never labelled a re-issue');
});

test('coverage: the published card is re-checked daily and a lane that moved is posted', async (t) => {
  t.after(off);
  const { store, run, out } = await published();
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }], routes: { 'developers.cloudflare.com': CF_FEED(false) } }), now });
  let [row] = await store.listCardDrafts();
  assert.equal(row.draft.coverage.lanes.find((l) => l.id === 'cloudflare_waf').status, 'nothing found');
  // the next day Cloudflare ships a rule: the daily re-check sees it
  const later = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }], routes: { 'developers.cloudflare.com': CF_FEED(true) } });
  const c = await hypeSweep(store, { run, fetchImpl: later, now: now + RECHECK_MS + 1 });
  assert.equal(c.coverage_checked, 1 + OWN, JSON.stringify(c)); assert.equal(c.coverage_changed, 1); assert.equal(c.published, 0);
  [row] = await store.listCardDrafts();
  assert.equal(row.draft.coverage.lanes.find((l) => l.id === 'cloudflare_waf').status, 'published');
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ coverage changed for AI card') && l.includes('Cloudflare WAF managed-ruleset changelog: nothing found → published')));
});

test('esql backfill: a card drafted before the dialect existed gets its ES|QL twins once, in place, linted and scrubbed; the hourly tick never asks', async (t) => {
  t.after(off);
  const { store, run, calls } = await published();
  // two hunts stored without the esql key (pre-dialect); a third with null already (the model said: no twin)
  const strip = ({ esql, ...h }) => h;
  const detect = [strip(DRAFT.detect[0]), { ...strip(DRAFT.detect[0]), name: 'Second hunt', spl: 'index=* action=failure | stats count by user' }, { ...DRAFT.detect[0], name: 'No twin', esql: null }];
  const old = await store.insertCardDraft({ story_id: uuid(8), thread_ids: [uuid(8)], title: 'Older published card', score: 10, reasons: [], cost_usd: 0.5,
    draft: { ...DRAFT, detect, cves: ['CVE-2026-8'], coverage: { checked_at: '2026-10-16T12:00:00Z', lanes: [] } }, version: 1, status: 'promoted', promoted_slug: 'older-2026', surfaced_at: '2026-10-16T12:00:00Z' });
  assert.equal(huntsWithoutEsql(old.draft).length, 2);
  assert.ok(draftBody(old, { published: true }).split('data-q="esql"').length === 1, 'nothing to switch to before the backfill');
  const twins = { hunts: [
    { name: 'Shell from appliance process', esql: 'FROM logs-prod-endpoint | WHERE process.parent.name == "httpd" AND process.name == "sh" | STATS count = COUNT(*)' },
    { name: 'Second hunt', esql: 'FROM logs-* | WHERE event.outcome == "failure" AND source.ip == "203.0.113.9" | STATS count = COUNT(*) BY user.name' },
  ] };
  const before = calls.length;
  const base = installFakeLLM((user, n, req) => (req?.schemaName === 'esql_twins' ? twins : DRAFT));
  const net = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }] });
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c = await hypeSweep(store, { run, fetchImpl: net, now });
  assert.equal(c.esql_backfilled, 1, JSON.stringify(c)); assert.equal(c.errors, 0);
  const twinCalls = base.filter((r) => r.schemaName === 'esql_twins');
  assert.equal(twinCalls.length, 1, 'one call per card, not per hunt');
  assert.equal(twinCalls[0].effort, 'low');
  assert.doesNotMatch(twinCalls[0].messages[0].content, /No twin/, 'a hunt that already has its slot is not re-asked');
  const row = await store.getCardDraft(old.id);
  assert.equal(row.draft.detect[0].esql, 'FROM logs-* | WHERE process.parent.name == "httpd" AND process.name == "sh" | STATS count = COUNT(*)', 'a concrete data stream becomes logs-*');
  assert.equal(row.draft.detect[1].esql, null, 'an IP literal the Splunk search did not carry fails lint and is dropped');
  assert.equal(row.draft.detect[2].esql, null);
  assert.equal(huntsWithoutEsql(row.draft).length, 0, 'every hunt now has its slot');
  assert.ok(row.cost_usd > 0.5, 'the call is charged to the card');
  assert.equal(row.version, 1, 'no new version: the text did not change');
  assert.ok(row.draft.coverage?.checked_at, 'the daily coverage patch ran after the twins and kept them');
  const page = draftBody(row, { published: true });
  assert.equal(page.split('data-q="esql"').length - 1, 1); assert.equal(page.split('data-q="spl"').length - 1, 3);
  // again: nothing left to translate, no call; the hourly coverage-only tick never translates
  const c2 = await hypeSweep(store, { run, fetchImpl: net, now: now + 3600_000 });
  assert.equal(c2.esql_backfilled, undefined); assert.equal(base.filter((r) => r.schemaName === 'esql_twins').length, 1);
  const fresh = await store.insertCardDraft({ story_id: uuid(9), thread_ids: [uuid(9)], title: 'Another old card', score: 10, reasons: [], draft: { ...DRAFT, detect: [strip(DRAFT.detect[0])], cves: [], coverage: { checked_at: '2026-10-01T12:00:00Z', lanes: [] } }, version: 1, status: 'promoted', promoted_slug: 'another-2026', surfaced_at: '2026-10-01T12:00:00Z' });
  await coverageOnlySweep(store, { fetchImpl: net, now: now + RECHECK_MS + 1 });
  assert.equal(huntsWithoutEsql((await store.getCardDraft(fresh.id)).draft).length, 1, 'the hourly tick left it for the daily sweep');
  assert.equal(base.filter((r) => r.schemaName === 'esql_twins').length, 1);
  void before;
});

test('esql backfill: an answer out of shape throws (retried another day) and a lint-clean public query passes', async () => {
  installFakeLLM(() => ({ nonsense: true }));
  await assert.rejects(backfillEsql({ detect: [{ name: 'x', spl: 'index=* | stats count' }] }), /failed validation/);
  assert.ok(lintPublicEsql('FROM logs-* | WHERE process.name == "sh" | STATS c = COUNT(*)').ok);
  assert.ok(!lintPublicEsql('FROM logs-* | WHERE user.name == "jsmith" | STATS c = COUNT(*)').ok, 'a username literal fails');
  assert.equal((await backfillEsql({ detect: [{ name: 'y', spl: 'index=*', esql: null }] })).translated, 0, 'nothing to do, no call');
});

test('coverage: a hand-written card gets the same daily check, stored on its manifest story row for the card page', async () => {
  const { store, run, hot, out } = await world({ carded: true });
  const card = CARDS[0];
  const now = Date.parse('2026-10-28T13:00:00Z');
  const net = routed({ kev: [{ cveID: card.cves[0] || 'CVE-2026-1', dateAdded: '2026-10-16' }], routes: { 'developers.cloudflare.com': CF_FEED(false) } });
  const c1 = await hypeSweep(store, { run, fetchImpl: net, now });
  assert.equal(c1.carded, 1); assert.equal(c1.coverage_checked, 1 + OWN);
  const row = await store.getStory(hot.id);
  const cov = row.raw_iocs.hype.card_coverage;
  assert.ok(cov?.lanes?.length);
  assert.ok(cov.cves.includes(card.cves[0] || 'CVE-2026-1'), 'the CVEs the card names are checked');
  // same day: not re-asked; next day: re-asked, and a change is posted
  const c2 = await hypeSweep(store, { run, fetchImpl: net, now: now + 3600_000 });
  assert.equal(c2.coverage_checked, 0);
  const c3 = await hypeSweep(store, { run, fetchImpl: routed({ kev: [], routes: { 'developers.cloudflare.com': CF_FEED(true) } }), now: now + RECHECK_MS + 1 });
  assert.equal(c3.coverage_checked, 1 + OWN);
  assert.ok(out.discord.some((l) => l.startsWith(`Cutsign ▣ coverage changed for card ${card.slug}`)), out.discord.join('\n'));
});

test('coverage: a hand-written card that declares CVEs is checked for those alone; one that declares none uses its thread\'s', async () => {
  // the thread's story names another campaign's CVE (CVE-2026-1, in KEV); the card declares its own
  const { store, run, hot } = await world({ carded: true });
  const card = CARDS[0];
  assert.ok(card.cves.length && !card.cves.includes('CVE-2026-1'));
  // a second hand card that declares no CVE, on a story that carries one
  const bare = CARDS.find((c) => c.status === 'active' && !c.cves.length && c.story_ids.length);
  store._tables.stories.push(story(9, { id: bare.story_ids[0], run_id: 'old-run', cves: ['CVE-2026-7'], source_urls: ['https://www.cisa.gov/news-events/alerts/x'] }));
  const now = Date.parse('2026-10-28T13:00:00Z');
  const net = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-16' }, { cveID: 'CVE-2026-7', dateAdded: '2026-10-16' }] });
  const c = await hypeSweep(store, { run, fetchImpl: net, now });
  assert.equal(c.errors, 0, JSON.stringify(c));
  const cov = (await store.getStory(hot.id)).raw_iocs.hype.card_coverage;
  assert.deepEqual(cov.cves, card.cves, 'the declared CVEs, not the thread\'s');
  assert.ok(!/CVE-2026-1\b/.test(JSON.stringify(cov)), 'no row, KEV entry or origin for the thread\'s other CVE');
  const bareCov = (await store.getStory(bare.story_ids[0])).raw_iocs.hype.card_coverage;
  assert.deepEqual(bareCov.cves, ['CVE-2026-7'], 'a card with no CVEs of its own is checked for its thread\'s');
});

test('coverage: cards and published drafts whose campaign is not in today\'s brief are still checked daily', async (t) => {
  t.after(off);
  const { store, run, out } = await published();
  const now = Date.parse('2026-10-28T13:00:00Z');
  // a hand-written card whose manifest row exists but belongs to an older run (not analyzed today)
  const card = CARDS.find((c) => c.status === 'active' && c !== CARDS[0] && c.story_ids.length);
  store._tables.stories.push(story(9, { id: card.story_ids[0], run_id: 'old-run', cves: card.cves, source_urls: ['https://www.cisa.gov/news-events/alerts/x'] }));
  // a published AI card from an earlier day, its check a day old
  const old = await store.insertCardDraft({ story_id: uuid(8), thread_ids: [uuid(8)], title: 'Older published card', score: 10, reasons: [], draft: { ...DRAFT, cves: ['CVE-2026-8'], coverage: { checked_at: '2026-10-27T12:00:00Z', lanes: [{ id: 'cloudflare_waf', name: 'Cloudflare WAF managed-ruleset changelog', status: 'nothing found', detail: '' }] } }, version: 1, status: 'promoted', promoted_slug: 'older-2026', surfaced_at: '2026-10-27T12:00:00Z' });
  const net = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }], routes: { 'developers.cloudflare.com': '<rss><channel><item><title>WAF Release - CVE-2026-8</title><link>https://developers.cloudflare.com/waf/change-log/z/</link></item></channel></rss>' } });
  const c = await hypeSweep(store, { run, fetchImpl: net, now });
  // today's story (1) + the older AI card + the untouched hand card
  assert.equal(c.coverage_checked, 3 + OWN, JSON.stringify(c)); assert.equal(c.errors, 0);
  assert.ok((await store.getStory(card.story_ids[0])).raw_iocs.hype.card_coverage.lanes.length, 'hand card checked and stored on its manifest row');
  const re = await store.getCardDraft(old.id);
  assert.equal(re.draft.coverage.lanes.find((l) => l.id === 'cloudflare_waf').status, 'published');
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ coverage changed for AI card older-2026')));
  // same day again: nothing is re-asked
  const c2 = await hypeSweep(store, { run, fetchImpl: net, now: now + 3600_000 });
  assert.equal(c2.coverage_checked, 0, JSON.stringify(c2));
});

test('subscribers: a card\'s first publication is mailed once to confirmed addresses; a revision only for a major fact, and never twice a day', async (t) => {
  t.after(off);
  const { out, store, run, kevFetch, hot } = await published();
  await store.insertSubscriber({ email: 'subscriber@example.test', token: 'b'.repeat(48), status: 'confirmed', requested_at: '2026-10-16T10:00:00Z' });
  await store.insertSubscriber({ email: 'pending@example.test', token: 'c'.repeat(48), status: 'pending', requested_at: '2026-10-16T10:00:00Z' });
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(c1.published, 1, JSON.stringify(c1));
  const mails = out.emails.filter((m) => m.to === 'subscriber@example.test');
  assert.equal(mails.length, 1); assert.match(mails[0].subject, /new verdict card/); assert.match(mails[0].html, /\/cards\//);
  assert.equal(mails[0].headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click');
  assert.ok(!out.emails.some((m) => m.to === 'pending@example.test'), 'an unconfirmed address gets nothing');
  assert.equal(c1.subscribers_notified, 1);
  // the evidence moves: the card is revised, subscribers are not mailed again
  store._tables.evidence.push({ id: 'e9', story_id: uuid(1), kind: 'guidance', raw: 'Hunt for X', url: 'https://www.cisa.gov/news-events/alerts/x', publisher_tier: 'A' });
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 });
  assert.equal(c2.revised, 1, JSON.stringify(c2));
  assert.equal(out.emails.filter((m) => m.to === 'subscriber@example.test').length, 1);
  // a major fact (a fix version) on the day of the publication mail: re-issued at once, but one mail per card a day
  const toSub = () => out.emails.filter((m) => m.to === 'subscriber@example.test');
  const fix = (v) => { hot.raw_iocs = { ...hot.raw_iocs, exposure: { ...hot.raw_iocs.exposure, fixed_in: v } }; };
  fix('9.9.1');
  const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 5 * 3600_000 });
  assert.equal(c3.revised, 1, JSON.stringify(c3)); assert.equal(toSub().length, 1, 'same day as the publication mail: silent');
  // the next day, another major fact: one update mail that says what changed
  const day2 = now + 24 * 3600_000;
  fix('9.9.1, 9.9.2');
  const c4 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: day2 });
  assert.equal(c4.revised, 1, JSON.stringify(c4)); assert.equal(c4.subscribers_notified, 1);
  assert.equal(toSub().length, 2);
  const upd = toSub()[1];
  assert.match(upd.subject, /^Cutsign ▣ verdict card updated: /); assert.match(upd.html, /Updated \(version \d+\): a fix version is now stated: 9\.9\.2\./); assert.match(upd.html, /\/cards\//);
  assert.equal(upd.headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click');
  // a second major fact that same day: re-issued, not mailed again
  fix('9.9.1, 9.9.2, 9.9.3');
  const c5 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: day2 + 3600_000 });
  assert.equal(c5.revised, 1, JSON.stringify(c5)); assert.equal(toSub().length, 2, 'one mail per card a day');
  // a minor fact the day after: the card is revised, subscribers hear nothing
  store._tables.evidence.push({ id: 'e10', story_id: uuid(1), kind: 'guidance', raw: 'Hunt for Y', url: 'https://www.cisa.gov/news-events/alerts/y', publisher_tier: 'A' });
  const c6 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: day2 + 24 * 3600_000 });
  assert.equal(c6.revised, 1, JSON.stringify(c6)); assert.equal(toSub().length, 2);
  // the mark that keeps it to one a day rides on the row and is never shown to the model
  const head = (await store.listCardDrafts()).find((r) => r.status === 'promoted');
  assert.equal(head.draft.subscribers_mailed, new Date(day2).toISOString().slice(0, 10));
});

test('coverage: the hourly tick re-checks stale cards on its own, fetches KEV only when one is stale, and defers past its deadline', async (t) => {
  t.after(off);
  const { store, out } = await published();
  const now = Date.parse('2026-10-28T13:00:00Z');
  const old = await store.insertCardDraft({ story_id: uuid(8), thread_ids: [uuid(8)], title: 'Older published card', score: 10, reasons: [], draft: { ...DRAFT, cves: ['CVE-2026-8'], coverage: { checked_at: '2026-10-27T12:00:00Z', lanes: [{ id: 'cloudflare_waf', name: 'Cloudflare WAF managed-ruleset changelog', status: 'nothing found', detail: '' }] } }, version: 1, status: 'promoted', promoted_slug: 'older-2026', surfaced_at: '2026-10-27T12:00:00Z' });
  const net = routed({ kev: [{ cveID: 'CVE-2026-8', dateAdded: '2026-10-15' }], routes: { 'developers.cloudflare.com': '<rss><channel><item><title>WAF Release - CVE-2026-8</title><link>https://developers.cloudflare.com/waf/change-log/z/</link></item></channel></rss>' } });
  // a deadline already past: every stale card is deferred, nothing is fetched (not even KEV)
  const d0 = await coverageOnlySweep(store, { fetchImpl: net, now, deadline: 0 });
  assert.equal(d0.coverage_checked, 0); assert.ok(d0.coverage_deferred >= 1, JSON.stringify(d0));
  assert.equal(net.calls.length, 0, 'nothing fetched when every card is deferred');
  // the real hourly call: the published draft and the hand cards with no check yet are all re-checked
  const c = await coverageOnlySweep(store, { fetchImpl: net, now });
  assert.ok(c.coverage_checked >= 1, JSON.stringify(c)); assert.equal(c.errors, 0);
  assert.equal(net.calls.filter((u) => u.includes('cisa.gov/sites/default/files/feeds')).length, 1, 'KEV fetched once for the whole sweep');
  const re = await store.getCardDraft(old.id);
  assert.equal(re.draft.coverage.lanes.find((l) => l.id === 'cloudflare_waf').status, 'published');
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ coverage changed for AI card older-2026')));
  // an hour later nothing is stale: no check, no KEV fetch
  const before = net.calls.length;
  const c2 = await coverageOnlySweep(store, { fetchImpl: net, now: now + 3600_000 });
  assert.equal(c2.coverage_checked, 0, JSON.stringify(c2));
  assert.equal(net.calls.length, before, 'a quiet hour fetches nothing');
});

test('coverage: stale cards are checked stalest first, whatever order they are listed in', async (t) => {
  t.after(off);
  const { store } = await published();
  const now = Date.parse('2026-10-28T13:00:00Z');
  const mk = (n, checked_at) => store.insertCardDraft({ story_id: uuid(n), thread_ids: [uuid(n)], title: `Card ${n}`, score: 10, reasons: [], draft: { ...DRAFT, cves: [`CVE-2026-${n}`], ...(checked_at ? { coverage: { checked_at, lanes: [], exposure: null } } : {}) }, version: 1, status: 'promoted', promoted_slug: `card-${n}-2026`, surfaced_at: '2026-10-20T12:00:00Z' });
  const recent = await mk(31, '2026-10-27T12:00:00Z');
  const never = await mk(32, null);
  const oldest = await mk(33, '2026-10-22T12:00:00Z');
  const fresh = await mk(34, '2026-10-28T12:00:00Z');
  const order = [];
  const update = store.updateCardDraft.bind(store);
  store.updateCardDraft = async (id, patch) => { if (patch.draft?.coverage) order.push(id); return update(id, patch); };
  const c = await coverageOnlySweep(store, { fetchImpl: routed({}), now });
  assert.equal(c.errors, 0, JSON.stringify(c));
  assert.deepEqual(order.filter((id) => [recent.id, never.id, oldest.id, fresh.id].includes(id)), [never.id, oldest.id, recent.id], 'never checked, then the oldest check; a fresh one is left alone');
});

// Revisions for new facts only (2026-11-01: one AI card was re-drafted 27 times overnight, the
// hourly tick sweeping two briefs that each carried a copy of its story with different counts).
const DAY = 86_400_000;
const briefRun = async (store, day) => {
  const b = await store.insertBrief({ message_id: `m-${day}`, brief_date: day, subject: 'brief', received_at: `${day}T11:00:00Z` });
  return store.insertRun({ brief_id: b.id, stage: 'sent' });
};

test('cardFacts: stable keys over the whole thread; a rephrased fix version or a re-extracted guidance item or sample is the same fact', async () => {
  const store = memoryStore(); const t = store._tables;
  const a = story(1, { cves: ['CVE-2026-1', 'CVE-2026-2'], raw_iocs: { exposure: { fixed_in: 'Appliance 7.0.3 and later' } } });
  const b = story(2, { cves: ['CVE-2026-1'], raw_iocs: { exposure: { fixed_in: '7.0.3' } }, updates_story_id: a.id });
  t.stories.push(a, b);
  t.behaviors.push({ id: 'b1', story_id: a.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true },
    { id: 'b2', story_id: b.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true },
    { id: 'b3', story_id: b.id, attack_technique: 'T1059', pattern_kind: 'other', vendor_stated: false });
  t.evidence.push({ id: 'e1', story_id: a.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://v.example.test/g#rule' },
    { id: 'e2', story_id: b.id, kind: 'guidance', raw: 'Hunt for X, reworded', url: 'https://v.example.test/g/' },
    { id: 'e3', story_id: a.id, kind: 'command_line', raw: 'SH -c id' }, { id: 'e4', story_id: b.id, kind: 'command_line', raw: 'sh  -c  id' });
  t.iocs.push({ id: 'i1', type: 'domain', value_norm: 'c2.example-bad.net' });
  t.story_iocs.push({ story_id: a.id, ioc_id: 'i1', role: 'c2' }, { story_id: b.id, ioc_id: 'i1', role: 'c2' });
  const events = [
    { id: 'ev1', watch_story_id: b.id, level: 'HIGH', kind: 'new_source', assessment: { material: true } },
    { id: 'ev2', watch_story_id: b.id, level: 'HIGH', kind: 'new_source', assessment: { material: false } }, // HIGH, not material
    { id: 'ev3', watch_story_id: uuid(9), level: 'HIGH', kind: 'kev_added' },                                   // another story's
  ];
  const facts = await cardFacts(store, { ids: [a.id, b.id], kev: new Map([['CVE-2026-1', { dateAdded: '2026-10-15' }]]), events });
  assert.deepEqual(facts.filter((k) => !k.startsWith('sample:')), ['beh:T1190', 'event:ev1', 'fix:7.0.3', 'guide:https://v.example.test/g', 'ioc:domain:c2.example-bad.net', 'kev:CVE-2026-1']);
  assert.equal(facts.filter((k) => k.startsWith('sample:command_line:')).length, 1, 'one sample, whatever its spacing and case');
  assert.deepEqual(describeFacts(facts), ['1 new published detection guidance item', '1 new vendor-stated behavior', '1 new evidence sample', '1 new IoC',
    'CISA KEV listed CVE-2026-1', 'a fix version is now stated: 7.0.3', '1 material development on watch']);
});

/** Two briefs a day apart, each with its own copy of one campaign (both update the first day's row), each copy with evidence the other lacks. */
async function twoBriefs() {
  const out = captureOutputs(); const store = memoryStore(); const t = store._tables;
  const calls = installFakeLLM(() => DRAFT);
  const runA = await briefRun(store, '2026-10-15'); const runB = await briefRun(store, '2026-10-16');
  const base = { cves: ['CVE-2026-1'], threat_actor: 'UNC0000', created_at: new Date().toISOString(), raw_iocs: { exposure: { only_if: ['internet-exposed'] } },
    source_urls: ['https://www.cisa.gov/news-events/alerts/x', 'https://a.example.test/1', 'https://b.example.test/2'] };
  const root = story(1, { ...base, run_id: 'r0' });
  const a = story(2, { ...base, run_id: runA.id, updates_story_id: root.id });
  const b = story(3, { ...base, run_id: runB.id, updates_story_id: root.id });
  t.stories.push(root, a, b);
  t.iocs.push({ id: 'i1', type: 'domain', value_norm: 'c2.example-bad.net', first_seen_run_id: runA.id });
  t.story_iocs.push({ story_id: a.id, ioc_id: 'i1', role: 'c2' });
  t.evidence.push({ id: 'e1', story_id: b.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://v.example.test/g', publisher_tier: 'A' });
  return { out, store, calls, runA, runB, a, b, kevFetch: routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }] }) };
}

test('facts: an old card reached from two briefs is seeded from both copies at once, so neither brief re-drafts it', async () => {
  const { store, calls, runA, runB, kevFetch, a, b } = await twoBriefs();
  // what the overnight loop left: versions drafted from each copy, the head holding a count snapshot
  const snap = JSON.stringify({ days: 2, guidance: 1, behaviors: 0, samples: 0, iocs: 0, kev: ['CVE-2026-1'], fixed_in: null, material: 0 });
  const row = { title: DRAFT.title, score: 12, reasons: [], draft: { ...DRAFT, cves: ['CVE-2026-1'] }, promoted_slug: 'vendor-appliance-2026', surfaced_at: '2026-10-16T12:00:00Z', fingerprint: snap };
  const v1 = await store.insertCardDraft({ ...row, story_id: a.id, thread_ids: [uuid(1), a.id], version: 1, status: 'superseded' });
  const v2 = await store.insertCardDraft({ ...row, story_id: b.id, thread_ids: [uuid(1), b.id], version: 2, supersedes: v1.id, status: 'promoted' });
  const now = Date.parse('2026-10-16T13:00:00Z');
  for (let i = 0; i < 4; i++) await hypeSweep(store, { run: i % 2 ? runB : runA, fetchImpl: kevFetch, now: now + i * 3600_000 });
  assert.equal(calls.length, 0, `${calls.length} drafts written`);
  assert.deepEqual(JSON.parse((await store.getCardDraft(v2.id)).fingerprint), { v: 2, facts: ['guide:https://v.example.test/g', 'ioc:domain:c2.example-bad.net', 'kev:CVE-2026-1'] });
});

test('facts: a card reached from two briefs is revised once for what the second copy adds, never back and forth', async () => {
  const { store, calls, runA, runB, kevFetch } = await twoBriefs();
  const now = Date.parse('2026-10-16T13:00:00Z');
  // the hourly tick sweeps both briefs, three hours running
  for (let i = 0; i < 6; i++) await hypeSweep(store, { run: i % 2 ? runB : runA, fetchImpl: kevFetch, now: now + i * 3600_000 });
  assert.equal(calls.length, 2, `${calls.length} drafts written`);
  const all = (await store.listCardDrafts()).sort((x, y) => x.version - y.version);
  assert.deepEqual(all.map((r) => [r.version, r.status]), [[1, 'superseded'], [2, 'draft']]);
  assert.match(calls[1].messages[0].content, /<changes>1 new published detection guidance item<\/changes>/, 'the one fact only the second copy carries');
  assert.match(calls[1].messages[0].content, /<published_guidance>[\s\S]*Hunt for X/, 'drafted from the copy that carries it');
  assert.deepEqual(JSON.parse(all[1].fingerprint), { v: 2, facts: ['guide:https://v.example.test/g', 'ioc:domain:c2.example-bad.net', 'kev:CVE-2026-1'] });
});

test('facts: another day of the story, one more outlet and a development aging out of the window revise nothing; a material development does', async () => {
  const { store, run, kevFetch, calls, hot } = await world();
  hot.created_at = new Date().toISOString(); // a prior row for the next brief (listPriorStories reads the real clock)
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(calls.length, 1);
  store._tables.watches.push({ id: 'w1', story_id: hot.id, title: hot.title, status: 'active' });
  store._tables.watch_events.push({ id: 'ev1', watch_id: 'w1', created_at: '2026-10-16T14:00:00Z', kind: 'new_source', level: 'HIGH', summary: 'Exploitation confirmed.', assessment: { material: true, summary: 'Exploitation confirmed.' } });
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
  assert.equal(c2.revised, 1); assert.equal(calls.length, 2);
  assert.match(calls[1].messages[0].content, /<changes>1 material development on watch<\/changes>/);
  // three days on, the development is out of the 48 h window: nothing was learned, nothing is written
  const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3 * DAY });
  assert.equal(c3.revised, 0, JSON.stringify(c3)); assert.equal(calls.length, 2);
  // the next brief carries the story again, from one more outlet, with nothing new to act on
  const run2 = await briefRun(store, '2026-10-19');
  store._tables.stories.push(story(3, { run_id: run2.id, updates_story_id: hot.id, cves: ['CVE-2026-1'], threat_actor: 'UNC0000', source_urls: [...hot.source_urls, 'https://c.example.test/3'] }));
  const c4 = await hypeSweep(store, { run: run2, fetchImpl: kevFetch, now: now + 3 * DAY + 3600_000 });
  assert.equal(c4.revised + c4.drafted, 0, JSON.stringify(c4)); assert.equal(calls.length, 2);
});

test('facts: a card stored before facts were kept is seeded on its next sweep with no model call, then revised only for a new fact', async () => {
  const { store, run, kevFetch, calls, hot } = await world();
  const now = Date.parse('2026-10-16T13:00:00Z');
  // the version the old loop stored: a count snapshot that differs from today's evidence
  const old = await store.insertCardDraft({ story_id: hot.id, thread_ids: [hot.id], title: DRAFT.title, score: 10, reasons: [], draft: { ...DRAFT, cves: ['CVE-2026-1'] },
    version: 1, status: 'draft', surfaced_at: '2026-10-16T12:00:00Z', fingerprint: JSON.stringify({ days: 1, guidance: 0, behaviors: 0, samples: 0, iocs: 0, kev: [], fixed_in: null, material: 0 }) });
  // KEV unreadable: seeding waits (a listing missed now would read as a new fact on the next sweep)
  const c0 = await hypeSweep(store, { run, fetchImpl: async () => new Response('down', { status: 503 }), now: now - 3600_000 });
  assert.equal(c0.seeded, undefined); assert.equal(calls.length, 0);
  assert.equal(JSON.parse((await store.getCardDraft(old.id)).fingerprint).v, undefined, 'still the old snapshot');
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(c1.seeded, 1); assert.equal(c1.revised, 0); assert.equal(calls.length, 0, 'the switch is not news');
  assert.deepEqual(JSON.parse((await store.getCardDraft(old.id)).fingerprint), { v: 2, facts: ['kev:CVE-2026-1'] });
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(c2.seeded, undefined); assert.equal(calls.length, 0);
  store._tables.evidence.push({ id: 'e1', story_id: hot.id, kind: 'guidance', raw: 'Hunt for X', url: 'https://v.example.test/g', publisher_tier: 'A' });
  const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
  assert.equal(c3.revised, 1); assert.equal(calls.length, 1);
  assert.match(calls[0].messages[0].content, /<changes>1 new published detection guidance item<\/changes>/);
});

test('facts: past CARD_REISSUES_PER_DAY revisions in a UTC day the new facts wait, Discord says so once, and the next day folds them in', async (t) => {
  t.after(() => { delete process.env.CARD_REISSUES_PER_DAY; });
  process.env.CARD_REISSUES_PER_DAY = '1';
  const { out, store, run, kevFetch, calls, hot } = await world();
  const t0 = Date.parse('2026-10-16T13:00:00Z');
  // the store dates a version by the real clock; date each one at its sweep's hour instead
  const stamp = (ms) => { for (const r of store._tables.card_drafts) if (!r.dated) Object.assign(r, { created_at: new Date(ms).toISOString(), dated: true }); };
  // vendor-stated behaviors: facts that revise at once (a guidance link alone would wait for the day's one fold-in, below)
  const beh = (id, tech) => store._tables.behaviors.push({ id, story_id: hot.id, attack_technique: tech, pattern_kind: 'other', vendor_stated: true });
  const notes = () => out.discord.filter((l) => l.includes('revisions today (UTC)'));
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 }); stamp(t0);
  beh('b1', 'T1190');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 + 3600_000 }); stamp(t0 + 3600_000);
  assert.equal(calls.length, 2, 'the day\'s one revision');
  beh('b2', 'T1059');
  const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 + 2 * 3600_000 });
  assert.equal(c3.revised, 0); assert.equal(c3.capped, 1); assert.equal(calls.length, 2);
  assert.equal(notes().length, 1); assert.match(notes()[0], /new facts wait for its first sweep after midnight: 1 new vendor-stated behavior/);
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 + 3 * 3600_000 });
  assert.equal(notes().length, 1, 'said once a day'); assert.equal(calls.length, 2);
  const c5 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: Date.parse('2026-10-17T01:00:00Z') });
  assert.equal(c5.revised, 1); assert.equal(calls.length, 3);
  assert.match(calls[2].messages[0].content, /<changes>1 new vendor-stated behavior<\/changes>/);
});

test('revisions: a sample, IoC or guidance link alone folds in once a UTC day; a KEV listing, fix version, vendor-stated behavior or material development revises at once', async () => {
  const { store, run, kevFetch, calls, hot } = await world();
  const t0 = Date.parse('2026-10-16T13:00:00Z');
  const stamp = (ms) => { for (const r of store._tables.card_drafts) if (!r.dated) Object.assign(r, { created_at: new Date(ms).toISOString(), dated: true }); };
  const guide = (id) => store._tables.evidence.push({ id, story_id: hot.id, kind: 'guidance', raw: 'Hunt', url: `https://v.example.test/${id}`, publisher_tier: 'A' });
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 }); stamp(t0);
  assert.equal(calls.length, 1);
  // a guidance link an hour after the card was written: held for the day
  guide('e1');
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 + 3600_000 });
  assert.equal(c2.revised, 0); assert.equal(c2.held, 1, JSON.stringify(c2)); assert.equal(calls.length, 1);
  // a vendor-stated behavior: revised now, and the held guidance rides along
  store._tables.behaviors.push({ id: 'b1', story_id: hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  const c3 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 + 2 * 3600_000 }); stamp(t0 + 2 * 3600_000);
  assert.equal(c3.revised, 1, JSON.stringify(c3)); assert.equal(calls.length, 2);
  assert.match(calls[1].messages[0].content, /<changes>1 new published detection guidance item; 1 new vendor-stated behavior<\/changes>/);
  // another link the same day: held again; the first sweep of the next UTC day folds it in
  guide('e2');
  const c4 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: t0 + 3 * 3600_000 });
  assert.equal(c4.revised, 0); assert.equal(c4.held, 1); assert.equal(calls.length, 2);
  const c5 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: Date.parse('2026-10-17T00:30:00Z') });
  assert.equal(c5.revised, 1, JSON.stringify(c5)); assert.equal(calls.length, 3);
  assert.match(calls[2].messages[0].content, /<changes>1 new published detection guidance item<\/changes>/);
  assert.equal(calls[2].effort, 'low');
});

test('a hand-written card reached through two briefs raises a development once, not once per copy', async () => {
  const out = captureOutputs(); const store = memoryStore();
  const calls = installFakeLLM(() => DRAFT);
  const card = CARDS[0];
  const runA = await briefRun(store, '2026-10-27'); const runB = await briefRun(store, '2026-10-28');
  // two of the card's manifest rows, each in its own brief
  store._tables.stories.push(story(1, { id: card.story_ids[0], run_id: runA.id, cves: ['CVE-2026-102764'] }), story(2, { id: card.story_ids[1], run_id: runB.id, cves: ['CVE-2026-102764'] }));
  const kevLate = async () => new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-102764', dateAdded: '2026-10-24' }] }), { status: 200 });
  const now = Date.parse('2026-10-28T13:00:00Z');
  const cA = await hypeSweep(store, { run: runA, fetchImpl: kevLate, now });
  assert.equal(cA.stale, 1); assert.equal(calls.length, 1);
  const cB = await hypeSweep(store, { run: runB, fetchImpl: kevLate, now: now + 60_000 });
  assert.equal(cB.carded, 1); assert.equal(cB.stale, 0, 'raised already, through the other copy'); assert.equal(calls.length, 1);
  assert.equal(out.discord.filter((l) => l.startsWith(`Cutsign ▲ card ${card.slug}`)).length, 1);
});

// ---- the card loop through the Batches API (lib/jobs.js collects what the sweep submitted) ----------

const batched = async (t, { publish = true, carded = false } = {}) => {
  process.env.LLM_BATCH = '1'; if (publish) process.env.CARD_AUTOPUBLISH = '1'; _resetBatchMode();
  t.after(() => { process.env.LLM_BATCH = '0'; off(); _resetBatchMode(); });
  return world({ carded });
};

test('batched: a draft is submitted once and finished by the collector — published with its coverage check and mail at half the cost; a later fact is a low-effort revision in place', async (t) => {
  const { out, store, run, calls, hot } = await batched(t);
  const net = routed({ kev: [{ cveID: 'CVE-2026-1', dateAdded: '2026-10-15' }], routes: { 'developers.cloudflare.com': CF_FEED(true) } });
  const fake = installFakeBatch(() => DRAFT); fake.ready = false;
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: net, now });
  assert.equal(c1.submitted, 1, JSON.stringify(c1)); assert.equal(c1.drafted + c1.published, 0); assert.equal(calls.length, 0, 'no live call');
  assert.equal((await store.listCardDrafts()).length, 0, 'nothing written until the answer lands');
  assert.equal(fake.submitted.length, 1); assert.equal(fake.submitted[0].params.output_config.effort, 'medium'); assert.ok(!('fallbacks' in fake.submitted[0].params));
  assert.deepEqual(store._tables.llm_jobs.map((j) => [j.kind, j.status]), [['card_draft', 'pending']]);
  // an hour on, unanswered: the sweep leaves the thread alone and the collector waits
  const c2 = await hypeSweep(store, { run, fetchImpl: net, now: now + 3600_000 });
  assert.equal(c2.submitted, 0); assert.equal(c2.in_flight, 1, JSON.stringify(c2)); assert.equal(fake.submitted.length, 1);
  const j1 = await collectJobs(store, { fetchImpl: net, now: now + 3600_000 });
  assert.equal(j1.pending, 1); assert.equal(j1.landed, 0);
  // answered: published with its coverage check, Discord and both mails; the story's hype state points at it
  fake.ready = true;
  const j2 = await collectJobs(store, { fetchImpl: net, now: now + 2 * 3600_000 });
  assert.equal(j2.landed, 1, JSON.stringify(j2)); assert.equal(j2.live, 0);
  const [row] = await store.listCardDrafts();
  assert.equal(row.status, 'promoted'); assert.equal(row.promoted_slug, 'vendor-appliance-zero-day-exploited-2026'); assert.equal(row.version, 1);
  assert.equal(row.draft.coverage.lanes.find((l) => l.id === 'cloudflare_waf').status, 'published');
  assert.equal(row.cost_usd, 0.0035, "half of Sonnet's live $0.007");
  assert.deepEqual(JSON.parse(row.fingerprint).facts, ['kev:CVE-2026-1']);
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI verdict card published') && l.includes('coverage:')), out.discord.join('\n'));
  assert.equal(out.emails.filter((m) => /AI verdict card published/.test(m.subject)).length, 1);
  assert.equal((await store.getStory(hot.id)).raw_iocs.hype.draft_id, row.id);
  assert.equal(store._tables.llm_jobs[0].status, 'done'); assert.equal(store._tables.llm_jobs[0].cost_usd, 0.0035); assert.equal(calls.length, 0);
  // nothing new: nothing submitted. A vendor-stated behavior: a revision submitted at low effort, landing as v2 in place
  const c3 = await hypeSweep(store, { run, fetchImpl: net, now: now + 3 * 3600_000 });
  assert.equal(c3.submitted + c3.revised + c3.drafted, 0, JSON.stringify(c3));
  store._tables.behaviors.push({ id: 'b1', story_id: hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  const c4 = await hypeSweep(store, { run, fetchImpl: net, now: now + 4 * 3600_000 });
  assert.equal(c4.submitted, 1, JSON.stringify(c4)); assert.equal(fake.submitted[1].params.output_config.effort, 'low');
  assert.match(fake.submitted[1].params.messages[0].content, /<prior_draft version="1">/);
  assert.match(fake.submitted[1].params.messages[0].content, /<changes>1 new vendor-stated behavior<\/changes>/);
  const j3 = await collectJobs(store, { fetchImpl: net, now: now + 5 * 3600_000 });
  assert.equal(j3.landed, 1, JSON.stringify(j3));
  const all = (await store.listCardDrafts()).sort((a, b) => a.version - b.version);
  assert.deepEqual(all.map((x) => [x.version, x.status, x.promoted_slug]), [[1, 'superseded', row.promoted_slug], [2, 'promoted', row.promoted_slug]]);
  assert.deepEqual(JSON.parse(all[1].fingerprint).facts, ['beh:T1190', 'kev:CVE-2026-1']);
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI verdict card re-issued (v2)') && l.includes('Changed: 1 new vendor-stated behavior')), out.discord.join('\n'));
  assert.equal(out.emails.filter((m) => /re-issued/.test(m.subject)).length, 0, 'a re-issue is Discord only, batched or not');
});

test('batched: a draft waits while the story\'s hunt proposals are in the batch, and is submitted the sweep after they land', async (t) => {
  const { store, run, kevFetch, calls, hot } = await batched(t);
  const fake = installFakeBatch(() => DRAFT);
  hot.raw_iocs = { ...hot.raw_iocs, proposals: { at: '2026-10-16T12:00:00Z', pending: 'job-1', batched: true } };
  const now = Date.parse('2026-10-16T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(c1.awaiting_hunts, 1, JSON.stringify(c1)); assert.equal(c1.submitted, 0); assert.equal(fake.submitted.length, 0); assert.equal(calls.length, 0);
  hot.raw_iocs.proposals = { at: '2026-10-16T12:00:00Z', finished_at: '2026-10-16T13:30:00Z', batched: true };
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(c2.submitted, 1, JSON.stringify(c2)); assert.equal(c2.awaiting_hunts, 0); assert.equal(calls.length, 0);
});

test('batched: an answer the API could not give is finished by one live call; an answer whose head changed meanwhile is abandoned; a first draft unanswered for two and a half hours is cancelled and made live; without the jobs table the loop runs live', async (t) => {
  const { store, run, kevFetch, calls, hot } = await batched(t);
  const fake = installFakeBatch(() => DRAFT);
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(fake.submitted.length, 1);
  fake.fail = 'invalid_request: The compiled grammar is too large';
  const j = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(j.landed, 1, JSON.stringify(j)); assert.equal(j.live, 1); assert.equal(calls.length, 1, 'one live call');
  assert.match(store._tables.llm_jobs[0].outcome, /^live: invalid_request/);
  const [row] = await store.listCardDrafts();
  assert.equal(row.status, 'promoted'); assert.equal(row.cost_usd, 0.014, 'the live call at the list price');
  // a revision submitted, then the head dismissed before it lands: abandoned, nothing written, no call
  fake.fail = null;
  store._tables.behaviors.push({ id: 'b1', story_id: hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
  assert.equal(c.submitted, 1, JSON.stringify(c));
  await store.updateCardDraft(row.id, { status: 'dismissed' });
  const j2 = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3 * 3600_000 });
  assert.equal(j2.abandoned, 1, JSON.stringify(j2)); assert.equal((await store.listCardDrafts()).length, 1); assert.equal(calls.length, 1);
  assert.equal(store._tables.llm_jobs[1].status, 'abandoned');
  // a first draft, two and a half hours and no answer: cancelled and finished live (two hours: still waited for)
  const w = await world();
  const fake2 = installFakeBatch(() => DRAFT); fake2.ready = false;
  await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  const j3a = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: Date.now() + 2 * 3600_000 });
  assert.equal(j3a.pending, 1, JSON.stringify(j3a)); assert.deepEqual(fake2.cancelled, []);
  const j3 = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: Date.now() + 3 * 3600_000 });
  assert.equal(j3.live, 1, JSON.stringify(j3)); assert.deepEqual(fake2.cancelled, ['msgbatch_1']); assert.equal(w.calls.length, 1);
  assert.match(w.store._tables.llm_jobs[0].outcome, /not answered in 2\.5 h/);
  // a revision of a card that is up keeps the six hours
  w.store._tables.behaviors.push({ id: 'b1', story_id: w.hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now: now + 3600_000 });
  assert.equal(fake2.submitted.length, 2);
  const j4a = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: Date.now() + 5 * 3600_000 });
  assert.equal(j4a.pending, 1, JSON.stringify(j4a)); assert.equal(fake2.cancelled.length, 1);
  const j4 = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: Date.now() + 7 * 3600_000 });
  assert.equal(j4.live, 1, JSON.stringify(j4)); assert.equal(fake2.cancelled.length, 2);
  assert.match(w.store._tables.llm_jobs[1].outcome, /not answered in 6 h/);
  assert.equal((await w.store.listCardDrafts())[0].status, 'promoted');
  // the table missing: the loop drafts live, as before
  const v = await world(); _resetBatchMode();
  v.store.listJobs = async () => { throw new Error('relation "llm_jobs" does not exist'); };
  const cv = await hypeSweep(v.store, { run: v.run, fetchImpl: v.kevFetch, now });
  assert.equal(cv.drafted, 1, JSON.stringify(cv)); assert.equal(cv.submitted, 0); assert.equal(v.calls.length, 1);
});

test('batched: a schema the batch could not compile is submitted without the grammar from then on; the API\'s reason is recorded and said once', async (t) => {
  const { out, store, run, kevFetch, calls, hot } = await batched(t);
  const fake = installFakeBatch(() => DRAFT);
  const now = Date.parse('2026-10-16T13:00:00Z');
  const GRAMMAR = 'invalid_request_error: The compiled grammar is too large, which would cause performance issues. Simplify your tool schemas';
  assert.equal(await batchGrammarless(store, 'card_draft'), false, 'no job yet: the grammar is tried');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.ok(fake.submitted[0].params.output_config.format, 'the first submission carries the compiled schema');
  assert.ok(!store._tables.llm_jobs[0].payload.grammarless);
  // the answer comes back as the API's error: redone live (which falls back by itself), the reason kept and said
  fake.fail = GRAMMAR;
  const j = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(j.live, 1, JSON.stringify(j)); assert.equal(j.api_errors, 1); assert.equal(calls.length, 1);
  assert.equal(store._tables.llm_jobs[0].outcome, `live: ${GRAMMAR}`);
  const said = out.discord.filter((l) => l.includes('came back as an API error'));
  assert.equal(said.length, 1, out.discord.join('\n')); assert.match(said[0], /1 batched answer came back .*card draft: invalid_request_error: The compiled grammar is too large/);
  // from then on this schema goes without the grammar, the schema as text in the system prompt; others are untouched
  assert.equal(await batchGrammarless(store, 'card_draft'), true);
  assert.equal(await batchGrammarless(store, 'card_draft_ics'), false, 'another schema is judged by its own jobs');
  assert.equal(await batchGrammarless(store, 'proposal'), false);
  fake.fail = null;
  store._tables.behaviors.push({ id: 'b1', story_id: hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
  assert.equal(c.submitted, 1, JSON.stringify(c));
  const p = fake.submitted[1].params;
  assert.ok(!p.output_config.format, 'no compiled schema'); assert.equal(p.output_config.effort, 'low');
  assert.match(p.system[0].text, /validates against this JSON Schema:\n\{/); assert.equal(p.system[0].cache_control.type, 'ephemeral');
  assert.equal(store._tables.llm_jobs[1].payload.grammarless, true);
  // and the batch answers: the revision lands at the batch price with no live call
  const j2 = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3 * 3600_000 });
  assert.equal(j2.landed, 1, JSON.stringify(j2)); assert.equal(j2.live, 0); assert.ok(!j2.api_errors); assert.equal(calls.length, 1, 'no second live call');
  assert.deepEqual((await store.listCardDrafts()).sort((a, b) => a.version - b.version).map((x) => [x.version, x.status]), [[1, 'superseded'], [2, 'promoted']]);
  assert.equal(out.discord.filter((l) => l.includes('came back as an API error')).length, 1, 'nothing more to say');
  // the job that landed says nothing of a grammar, and the schema still goes without it
  assert.equal(store._tables.llm_jobs[1].outcome, null);
  assert.equal(await batchGrammarless(store, 'card_draft'), true);
  store._tables.behaviors.push({ id: 'b2', story_id: hot.id, attack_technique: 'T1059', pattern_kind: 'other', vendor_stated: true });
  await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 4 * 3600_000 });
  assert.equal(fake.submitted.length, 3); assert.ok(!fake.submitted[2].params.output_config.format);

  // an errored answer nobody waits for any more is abandoned, and the reason still stays on its row
  const w = await world();
  const fake2 = installFakeBatch(() => DRAFT);
  await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  await collectJobs(w.store, { fetchImpl: w.kevFetch, now: now + 3600_000 });
  const [row] = await w.store.listCardDrafts();
  w.store._tables.behaviors.push({ id: 'b1', story_id: w.hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now: now + 2 * 3600_000 });
  assert.ok(fake2.submitted[1].params.output_config.format, 'this world has seen no grammar error');
  await w.store.updateCardDraft(row.id, { status: 'dismissed' });
  fake2.fail = GRAMMAR;
  const j3 = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: now + 3 * 3600_000 });
  assert.equal(j3.abandoned, 1, JSON.stringify(j3)); assert.equal(j3.api_errors, 1); assert.equal(w.calls.length, 0);
  assert.match(w.store._tables.llm_jobs[1].outcome, /^the version this revises is no longer the head \(batch: invalid_request_error: The compiled grammar is too large/);
  assert.equal(await batchGrammarless(w.store, 'card_draft'), true);
});

test('batched: a schema the batch answers with an error the grammar does not explain is drafted live where a sweep has the room, batched where it has not, and tried in the batch again a day later', async (t) => {
  const { store, run, kevFetch, calls, hot } = await batched(t);
  const fake = installFakeBatch(() => DRAFT);
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(fake.submitted.length, 1);
  assert.deepEqual(await batchPlan(store, 'card_draft'), { grammarless: false, live: false });
  fake.fail = 'api_error: usage limit reached';
  const j = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3600_000 });
  assert.equal(j.live, 1, JSON.stringify(j)); assert.equal(calls.length, 1);
  assert.equal(store._tables.llm_jobs[0].payload.batch_error, 'api_error: usage limit reached', 'the API\'s reason is kept on the row');
  assert.deepEqual(await batchPlan(store, 'card_draft'), { grammarless: false, live: true });
  // a sweep with room writes the next draft live: nothing goes to the batch, nothing waits for a tick
  store._tables.behaviors.push({ id: 'b1', story_id: hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: true });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 2 * 3600_000 });
  assert.equal(c.drafted_live, 1, JSON.stringify(c)); assert.equal(c.submitted, 0); assert.equal(c.revised, 1);
  assert.equal(fake.submitted.length, 1); assert.equal(calls.length, 2);
  assert.equal((await store.listCardDrafts()).filter((x) => x.status === 'promoted')[0].version, 2);
  // a sweep without the room (the watch tick, late) batches it as before: a live call is never started short of time
  store._tables.behaviors.push({ id: 'b2', story_id: hot.id, attack_technique: 'T1059', pattern_kind: 'other', vendor_stated: true });
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3 * 3600_000, reserveMs: 10_000, deadline: Date.now() + 60_000 });
  assert.equal(c2.submitted, 1, JSON.stringify(c2)); assert.ok(!c2.drafted_live); assert.equal(fake.submitted.length, 2); assert.equal(calls.length, 2);
  // a day after the error the batch is tried again
  assert.deepEqual(await batchPlan(store, 'card_draft', Date.now() + 25 * 3600_000), { grammarless: false, live: false });
  // the grammar error alone is answered by dropping the grammar, not by going live; on a submission already without it, it is
  const s2 = (await world()).store;
  const a = await s2.insertJob({ kind: 'card_draft', batch_id: 'b', custom_id: 'card_draft-1', payload: {} });
  await s2.updateJob(a.id, { status: 'done', finished_at: new Date().toISOString(), payload: { batch_error: 'invalid_request_error: The compiled grammar is too large' } });
  assert.deepEqual(await batchPlan(s2, 'card_draft'), { grammarless: true, live: false });
  const b = await s2.insertJob({ kind: 'card_draft', batch_id: 'b', custom_id: 'card_draft_ics-1', payload: { grammarless: true } });
  await s2.updateJob(b.id, { status: 'done', finished_at: new Date().toISOString(), payload: { grammarless: true, batch_error: 'invalid_request_error: The compiled grammar is too large' } });
  assert.deepEqual(await batchPlan(s2, 'card_draft_ics'), { grammarless: true, live: true });
  // what a job learned is about the model it ran on: after the tier moves to another model the plan starts plain
  const s3 = memoryStore();
  await s3.insertJob({ kind: 'card_draft', custom_id: 'card_draft-9', model: 'claude-sonnet-5-5', status: 'done', finished_at: new Date().toISOString(), outcome: 'landed', payload: { grammarless: true } });
  assert.deepEqual(await batchPlan(s3, 'card_draft'), { grammarless: false, live: false }, 'Sonnet 5.5 refused the grammar; the deep tier is on another model now');
  process.env.LLM_MODEL_DEEP = 'claude-sonnet-5-5';
  try { assert.deepEqual(await batchPlan(s3, 'card_draft'), { grammarless: true, live: false }, 'the same model again: its memory holds'); } finally { delete process.env.LLM_MODEL_DEEP; }
  await s3.insertJob({ kind: 'card_draft', custom_id: 'card_draft-10', status: 'done', finished_at: new Date(Date.now() + 1000).toISOString(), created_at: new Date(Date.now() + 1000).toISOString(), outcome: 'landed', payload: { grammarless: true } });
  assert.deepEqual(await batchPlan(s3, 'card_draft'), { grammarless: true, live: false }, 'a job row with no model recorded is believed as before');
  s2.lastFinishedJob = async () => { throw new Error('column does not exist'); };
  assert.deepEqual(await batchPlan(s2, 'card_draft'), { grammarless: false, live: false }, 'a read that fails changes nothing');
});

test('collector tick: answers are collected between the brief and the first watch tick, and a day-one draft that waited for its hunt proposals is written live at once; never while a run is open', async (t) => {
  const { store, run, kevFetch, calls, hot } = await batched(t);
  const fake = installFakeBatch((user, req) => (String(req.custom_id).startsWith('proposal') ? { proposed_queries: [] } : DRAFT));
  const now = Date.parse('2026-10-16T12:20:00Z');
  // a deep-read story whose hunt proposal is in the batch: two telemetry families, one pending job
  store._tables.behaviors.push({ id: 'p1', story_id: hot.id, attack_technique: 'T1190', pattern_kind: 'other', vendor_stated: false, log_source: 'web server access log' },
    { id: 'p2', story_id: hot.id, attack_technique: 'T1059', pattern_kind: 'process', vendor_stated: false, log_source: 'EDR process telemetry' });
  fake.batches.set('msgbatch_p', { custom_id: 'proposal-1', params: { model: 'claude-sonnet-5-5', messages: [{ role: 'user', content: 'x' }] } });
  const job = await store.insertJob({ kind: 'proposal', run_id: run.id, story_id: hot.id, batch_id: 'msgbatch_p', custom_id: 'proposal-1', model: 'claude-sonnet-5-5', payload: { model_tier: 'propose' } });
  hot.raw_iocs = { ...hot.raw_iocs, proposals: { at: '2026-10-16T12:19:00Z', pending: job.id, batched: true } };
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  assert.equal(c1.awaiting_hunts, 1, JSON.stringify(c1)); assert.equal(fake.submitted.length, 0);
  // a run still open: the collector leaves everything alone
  const open = await store.insertRun({ brief_id: run.brief_id, stage: 'parsed' });
  const skipped = await collectAndSweep(store, { fetchImpl: kevFetch, now: now + 2400_000, deadline: Date.now() + 270_000 });
  assert.equal(skipped.skipped, 'a run is open'); assert.equal(store._tables.llm_jobs[0].status, 'pending'); assert.equal(calls.length, 0);
  await store.updateRun(open.id, { stage: 'sent', dry: true });
  // the 13:00 UTC tick: the proposal lands, its run is swept, the day-one first draft is written live and published
  const out = await collectAndSweep(store, { fetchImpl: kevFetch, now: now + 2400_000, deadline: Date.now() + 270_000 });
  assert.equal(out.jobs.landed, 1, JSON.stringify(out)); assert.deepEqual(out.jobs.runs, [run.id]);
  assert.equal(out.hype.drafted_live, 1, JSON.stringify(out)); assert.equal(out.hype.submitted, 0);
  assert.equal(calls.filter((x) => x.schemaName !== 'proposal').length, 1, 'one live draft call'); assert.equal(fake.submitted.length, 0, 'nothing sent to the batch');
  const [row] = await store.listCardDrafts();
  assert.equal(row.status, 'promoted'); assert.equal(row.version, 1);
  // a revision is never made live for this reason: only the first draft of a day-one story
  store._tables.behaviors.push({ id: 'b1', story_id: hot.id, attack_technique: 'T1105', pattern_kind: 'other', vendor_stated: true });
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now: now + 3 * 3600_000, reserveMs: 10_000, liveDayOne: true });
  assert.equal(c2.submitted, 1, JSON.stringify(c2)); assert.ok(!c2.drafted_live);
  // without the room, or with CARD_DAY_ONE_LIVE=0, the first draft goes to the batch
  for (const how of ['no room', 'switched off']) {
    const w = await world(); const before = fake.submitted.length;
    if (how === 'switched off') process.env.CARD_DAY_ONE_LIVE = '0';
    const c3 = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now, reserveMs: 10_000, liveDayOne: true, ...(how === 'no room' ? { deadline: Date.now() + 60_000 } : {}) });
    delete process.env.CARD_DAY_ONE_LIVE;
    assert.equal(c3.submitted, 1, how + ' ' + JSON.stringify(c3)); assert.ok(!c3.drafted_live, how); assert.equal(fake.submitted.length, before + 1); assert.equal(w.calls.length, 0, how);
  }
});

test('the daily look at yesterday\'s day-one cards: a missing one is said and its draft submitted again, a slow one is said, an on-time or waiting one is not', async (t) => {
  const { out, store, run, kevFetch, hot } = await batched(t);
  const fake = installFakeBatch(() => DRAFT);
  store._tables.runs[0].counts = { emailed_at: '2026-10-16T12:20:00Z' };
  const next = Date.parse('2026-10-17T13:00:00Z'); // the 13:00 UTC tick of the day after
  const lines = () => out.discord.filter((l) => l.startsWith('Cutsign ⚠ day-one cards'));
  // the same day, and two days on: not this brief's turn
  assert.equal(await dayOneCheck(store, { fetchImpl: kevFetch, now: Date.parse('2026-10-16T14:00:00Z') }), null);
  assert.equal(await dayOneCheck(store, { fetchImpl: kevFetch, now: Date.parse('2026-10-18T13:00:00Z') }), null);
  // no card and nothing in flight: said, and submitted again
  const r1 = await dayOneCheck(store, { fetchImpl: kevFetch, now: next, deadline: Date.now() + 200_000 });
  assert.equal(r1.slots, 1, JSON.stringify(r1)); assert.equal(r1.missing.length, 1); assert.equal(r1.resubmitted, 1);
  assert.equal(r1.missing[0].why, 'no draft was in flight; submitted again now'); assert.equal(fake.submitted.length, 1);
  assert.equal(lines().length, 1); assert.match(lines()[0], /of the 2026-10-16 brief: 1 missing\n• no card: Story 1 — no draft was in flight; submitted again now/);
  // still in the batch: said with since when, and not submitted twice
  const r2 = await dayOneCheck(store, { fetchImpl: kevFetch, now: next, deadline: Date.now() + 200_000 });
  assert.match(r2.missing[0].why, /^its draft has been in the batch since \d{4}-\d\d-\d\d \d\d:\d\d UTC$/); assert.ok(!r2.resubmitted); assert.equal(fake.submitted.length, 1);
  // it lands. Up 5.7 hours after the mail: slow. Up 70 minutes after it: on time, and nothing is said
  await collectJobs(store, { fetchImpl: kevFetch, now: next });
  const row = store._tables.card_drafts[0];
  assert.equal(row.status, 'promoted');
  row.created_at = '2026-10-16T18:02:00Z'; const said = lines().length;
  const r3 = await dayOneCheck(store, { fetchImpl: kevFetch, now: next });
  assert.deepEqual(r3.slow, [{ title: 'Story 1', hours: 5.7 }]); assert.equal(r3.missing.length, 0);
  assert.match(lines().at(-1), /1 slow \(over 4 h after the brief\)\n• slow: Story 1 — up 5\.7 h after the brief/);
  row.created_at = '2026-10-16T13:30:00Z';
  const r4 = await dayOneCheck(store, { fetchImpl: kevFetch, now: next });
  assert.deepEqual([r4.slots, r4.on_time, r4.slow.length, r4.missing.length], [1, 1, 0, 0]); assert.equal(lines().length, said + 1, 'nothing more said');
  // a later version alone in hand says nothing about when the card first went up
  row.version = 3; row.created_at = '2026-10-17T09:00:00Z';
  assert.equal((await dayOneCheck(store, { fetchImpl: kevFetch, now: next })).on_time, 1);
  // a dismissed card is a person's decision; a story with nothing actionable is waiting, as Discord said on its day
  row.status = 'dismissed';
  assert.equal((await dayOneCheck(store, { fetchImpl: kevFetch, now: next })).on_time, 1);
  const w = await world({ actionableStory: false });
  w.store._tables.runs[0].counts = { emailed_at: '2026-10-16T12:20:00Z' };
  const r5 = await dayOneCheck(w.store, { fetchImpl: w.kevFetch, now: next });
  assert.deepEqual([r5.slots, r5.waiting, r5.missing.length], [1, 1, 0], JSON.stringify(r5));
  // hunt proposals still out: said, nothing submitted
  const v = await world(); const before = fake.submitted.length;
  v.store._tables.runs[0].counts = { emailed_at: '2026-10-16T12:20:00Z' };
  v.hot.raw_iocs = { ...v.hot.raw_iocs, proposals: { at: '2026-10-16T12:19:00Z', pending: 'job-1', batched: true } };
  const r6 = await dayOneCheck(v.store, { fetchImpl: v.kevFetch, now: next, deadline: Date.now() + 200_000 });
  assert.equal(r6.missing[0].why, 'its hunt proposals have not landed'); assert.equal(fake.submitted.length, before);
  // cards not published automatically: there is no day-one card to miss
  process.env.CARD_AUTOPUBLISH = '0';
  assert.equal(await dayOneCheck(v.store, { fetchImpl: v.kevFetch, now: next }), null);
  process.env.CARD_AUTOPUBLISH = '1';
  assert.ok(hot);
});

test('batched: a failed card draft gets its live call inside the tick\'s own deadline; one that failed two days ago is closed without a call; a retrieve that throws cancels nothing', async (t) => {
  const { readFileSync } = await import('node:fs');
  const { store, run, kevFetch, calls } = await batched(t);
  const fake = installFakeBatch(() => DRAFT);
  const now = Date.parse('2026-10-16T13:00:00Z');
  await hypeSweep(store, { run, fetchImpl: kevFetch, now });
  fake.fail = 'invalid_request: The compiled grammar is too large';
  // without the room a live card draft needs (150 s) the job waits for a later tick
  const j0 = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3600_000, deadline: Date.now() + 149_000 });
  assert.equal(j0.pending, 1, JSON.stringify(j0)); assert.equal(calls.length, 0);
  // the deadline the tick passes (api/watch.js) has that room: it once equalled it, and the call never started
  const m = readFileSync(new URL('../api/watch.js', import.meta.url), 'utf8').match(/collectJobs\(store, \{ deadline: started \+ ([\d_]+) \}\)/);
  assert.ok(m, 'the tick passes collectJobs a deadline');
  const j = await collectJobs(store, { fetchImpl: kevFetch, now: now + 3600_000, deadline: Date.now() + Number(m[1].replace(/_/g, '')) });
  assert.equal(j.live, 1, JSON.stringify(j)); assert.equal(calls.length, 1);
  assert.equal((await store.listCardDrafts())[0].status, 'promoted');
  // a batch that failed two days ago: closed, no model call, nothing published
  const w = await world();
  const fake2 = installFakeBatch(() => DRAFT);
  await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  fake2.fail = 'api_error: Overloaded';
  const j2 = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: Date.now() + 49 * 3600_000 });
  assert.equal(j2.failed, 1, JSON.stringify(j2)); assert.equal(j2.live, 0); assert.equal(w.calls.length, 0, 'no live call at list price');
  assert.equal(w.store._tables.llm_jobs[0].status, 'failed'); assert.match(w.store._tables.llm_jobs[0].outcome, /too old for a live rerun/);
  assert.equal((await w.store.listCardDrafts()).length, 0);
  assert.equal((await collectJobs(w.store, { fetchImpl: w.kevFetch, now: Date.now() + 50 * 3600_000 })).checked, 0, 'and it is not asked about again');
  // the batch API unreachable for a tick, seven hours in: nothing is cancelled or rerun; the answer is collected when it answers
  const v = await world();
  const fake3 = installFakeBatch(() => DRAFT);
  await hypeSweep(v.store, { run: v.run, fetchImpl: v.kevFetch, now });
  fake3.down = true;
  const j3 = await collectJobs(v.store, { fetchImpl: v.kevFetch, now: Date.now() + 7 * 3600_000 });
  assert.equal(j3.pending, 1, JSON.stringify(j3)); assert.deepEqual(fake3.cancelled, []); assert.equal(v.calls.length, 0);
  fake3.down = false;
  const j4 = await collectJobs(v.store, { fetchImpl: v.kevFetch, now: Date.now() + 8 * 3600_000 });
  assert.equal(j4.landed, 1, JSON.stringify(j4)); assert.equal(j4.live, 0); assert.equal(v.calls.length, 0, 'collected at the batch price');
  // unreachable for more than two days: the batch is taken for gone and the job closed, so the story's card is not held back for ever
  const u = await world();
  const fake4 = installFakeBatch(() => DRAFT);
  await hypeSweep(u.store, { run: u.run, fetchImpl: u.kevFetch, now });
  fake4.down = true;
  const j5 = await collectJobs(u.store, { fetchImpl: u.kevFetch, now: Date.now() + 49 * 3600_000 });
  assert.equal(j5.failed, 1, JSON.stringify(j5)); assert.equal(j5.pending, 0); assert.equal(u.calls.length, 0);
  assert.match(u.store._tables.llm_jobs[0].outcome, /could not be read: fetch failed.*too old for a live rerun/);
});

test('batched: a failed day-one draft of a P1 outside the brief\'s day-one cards is dropped, not rerun at list price; the others get their live call', async (t) => {
  const w = await batched(t); moreP1s(w);
  t.after(() => { delete process.env.CARD_P1_PER_DAY; });
  const fake = installFakeBatch(() => DRAFT);
  const now = Date.parse('2026-10-16T13:00:00Z');
  // five drafts submitted while every P1 had a day-one card (as before the cap)
  process.env.CARD_P1_PER_DAY = '9';
  const c = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now });
  assert.equal(c.submitted, 5, JSON.stringify(c));
  delete process.env.CARD_P1_PER_DAY;
  fake.fail = 'api_error: usage limit reached';
  const j = await collectJobs(w.store, { fetchImpl: w.kevFetch, now: now + 3600_000 });
  assert.equal(j.live, 3, JSON.stringify(j)); assert.equal(j.abandoned, 2); assert.equal(w.calls.length, 3, 'three live calls, not five');
  const dropped = w.store._tables.llm_jobs.filter((x) => x.status === 'abandoned');
  assert.deepEqual(dropped.map((x) => x.story_id).sort(), [uuid(5), uuid(6)]);
  for (const x of dropped) assert.match(x.outcome, /usage limit reached.*no live rerun/);
  assert.equal((await w.store.listCardDrafts()).length, 3);
  // an answer that did arrive for a P1 outside the cap is paid for: it is used
  const v = await batched(t); moreP1s(v);
  installFakeBatch(() => DRAFT);
  process.env.CARD_P1_PER_DAY = '9';
  await hypeSweep(v.store, { run: v.run, fetchImpl: v.kevFetch, now });
  delete process.env.CARD_P1_PER_DAY;
  const j2 = await collectJobs(v.store, { fetchImpl: v.kevFetch, now: now + 3600_000 });
  assert.equal(j2.landed, 5, JSON.stringify(j2)); assert.equal(j2.abandoned, 0); assert.equal(v.calls.length, 0);
});

test('batched: a hand-written card\'s re-issue draft goes through the batch too and lands as the surfaced draft its page links', async (t) => {
  const { out, store, run, calls, hot } = await batched(t, { publish: false, carded: true });
  const card = CARDS[0];
  const fake = installFakeBatch(() => DRAFT);
  const kevLate = async () => new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-102764', dateAdded: '2026-10-24', dueDate: '2026-10-27' }] }), { status: 200 });
  const now = Date.parse('2026-10-28T13:00:00Z');
  const c1 = await hypeSweep(store, { run, fetchImpl: kevLate, now });
  assert.equal(c1.stale, 1); assert.equal(c1.submitted, 1, JSON.stringify(c1)); assert.equal(c1.drafted, 0); assert.equal(calls.length, 0);
  assert.equal(store._tables.llm_jobs[0].payload.card_slug, card.slug);
  // the development is raised once; the next sweep sees the answer in flight and submits nothing
  const c2 = await hypeSweep(store, { run, fetchImpl: kevLate, now: now + 60_000 });
  assert.equal(c2.stale, 0); assert.equal(c2.submitted, 0); assert.equal(fake.submitted.length, 1);
  const j = await collectJobs(store, { fetchImpl: kevLate, now: now + 3600_000 });
  assert.equal(j.landed, 1, JSON.stringify(j));
  const [d] = await store.listCardDrafts();
  assert.ok(d.surfaced_at); assert.deepEqual(JSON.parse(d.fingerprint), { card: card.slug, devs: ['kev:CVE-2026-102764'] });
  assert.deepEqual(d.draft.changes_since_prior, ['CISA KEV listed CVE-2026-102764 on 2026-10-24 (federal due 2026-10-27)']);
  assert.ok(out.discord.some((l) => l.includes(`AI re-issue draft for card ${card.slug}`)), out.discord.join('\n'));
  assert.equal(out.emails.filter((m) => /AI draft ready to publish/.test(m.subject)).length, 1);
  assert.equal((await store.getStory(hot.id)).raw_iocs.hype.draft_id, d.id);
});

test('batched: a submission the API refuses is drafted live instead, and said once on Discord', async (t) => {
  const { out, store, run, kevFetch, calls } = await batched(t);
  installFakeBatch(() => DRAFT);
  const { _setBatchAPI } = await import('../lib/llm.js');
  _setBatchAPI({ async create() { throw new Error('400 output_config.format: unsupported'); } });
  const c = await hypeSweep(store, { run, fetchImpl: kevFetch, now: Date.parse('2026-10-16T13:00:00Z') });
  assert.equal(c.submitted, 0); assert.equal(c.batch_errors, 1); assert.equal(c.published, 1, JSON.stringify(c)); assert.equal(calls.length, 1, 'drafted live');
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ⚠ batch submission failed, drafting live')), out.discord.join('\n'));
  assert.equal(store._tables.llm_jobs.length, 0);
});

// ---- 2026-11-14: the watch tick's card loop has a deadline; quiet AI cards archive themselves ----

test('sweep: on a short reserve (the watch tick) stories are scored with little time left, a live draft waits, and a sweep with room writes it', async () => {
  const { store, run, kevFetch, calls } = await world();
  const now = Date.parse('2026-10-16T13:00:00Z');
  // 100 s left: less than a live draft needs, plenty to score
  const c1 = await hypeSweep(store, { run, fetchImpl: kevFetch, now, deadline: Date.now() + 100_000, reserveMs: 10_000 });
  assert.ok(!c1.yielded); assert.ok(c1.scored >= 1); assert.equal(c1.drafted, 0); assert.equal(c1.draft_deferred, 1, JSON.stringify(c1));
  assert.equal(calls.length, 0, 'no model call started');
  assert.equal(store._tables.card_drafts?.length || 0, 0);
  // less than the reserve left: it yields before a story, like any sweep
  const c0 = await hypeSweep(store, { run, fetchImpl: kevFetch, now, deadline: Date.now() + 5_000, reserveMs: 10_000 });
  assert.equal(c0.yielded, true); assert.equal(c0.scored, 0);
  // nothing was recorded as written, so the next sweep with room drafts it
  const c2 = await hypeSweep(store, { run, fetchImpl: kevFetch, now, deadline: Date.now() + 10 * 60_000, reserveMs: 10_000 });
  assert.equal(c2.drafted, 1, JSON.stringify(c2)); assert.equal(c2.draft_deferred, undefined);
});

test('archive: an AI card quiet for 30 days with no open watch is archived in place, once, and leaves the daily checks; a watched, developing or young one stays', async (t) => {
  const prev = { a: process.env.CARD_ACTIONS, b: process.env.CARD_ARCHIVE };
  t.after(() => { for (const [k, v] of [['CARD_ACTIONS', prev.a], ['CARD_ARCHIVE', prev.b]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });
  process.env.CARD_ACTIONS = '0'; // this test is about the archive step
  const out = captureOutputs();
  const store = memoryStore();
  const now = Date.parse('2026-12-20T15:00:00Z');
  const stale = { checked_at: '2026-12-18T12:00:00Z', lanes: [], exposure: null };
  const mk = (n, slug, created_at) => store.insertCardDraft({ created_at, story_id: uuid(n), thread_ids: [uuid(n)], title: `Card ${n}`, score: 10, reasons: [], version: 1, status: 'promoted', promoted_slug: slug, surfaced_at: created_at, draft: { ...DRAFT, cves: [], coverage: stale } });
  const quiet = await mk(31, 'quiet-2026', '2026-11-01T12:00:00Z');
  const watched = await mk(32, 'watched-2026', '2026-11-01T12:00:00Z');
  const moving = await mk(33, 'moving-2026', '2026-11-01T12:00:00Z');
  const young = await mk(34, 'young-2026', '2026-12-10T12:00:00Z');
  store._tables.watches.push(
    { id: 'w1', story_id: uuid(31), status: 'expired', last_change_at: '2026-11-03T00:00:00Z' },
    { id: 'w2', story_id: uuid(32), status: 'active', last_change_at: null },
    { id: 'w3', story_id: uuid(33), status: 'expired', last_change_at: '2026-12-05T00:00:00Z' });
  const net = routed();
  const get = async (r) => (await store.getCardDraft(r.id));
  // switched off: nothing is archived
  process.env.CARD_ARCHIVE = '0';
  const c0 = await coverageOnlySweep(store, { fetchImpl: net, now, deadline: 0 });
  assert.equal(c0.archived, undefined); assert.equal((await get(quiet)).draft.archived_on, undefined);
  delete process.env.CARD_ARCHIVE;
  const c = await coverageOnlySweep(store, { fetchImpl: net, now });
  assert.equal(c.archived, 1, JSON.stringify(c));
  const q = await get(quiet);
  assert.equal(q.draft.archived_on, '2026-12-20'); assert.equal(q.status, 'promoted'); assert.equal(q.promoted_slug, 'quiet-2026');
  assert.equal(q.draft.coverage.checked_at, stale.checked_at, 'an archived card is not re-checked');
  assert.equal(q.draft.verdict, DRAFT.verdict, 'the card itself is untouched');
  for (const r of [watched, moving, young]) {
    const row = await get(r);
    assert.equal(row.draft.archived_on, undefined, row.promoted_slug);
    assert.notEqual(row.draft.coverage.checked_at, stale.checked_at, `${row.promoted_slug} still gets its daily check`);
  }
  const said = out.discord.filter((l) => l.includes('archived'));
  assert.equal(said.length, 1, out.discord.join('\n'));
  assert.match(said[0], /1 AI card archived[^\n]*\n• quiet-2026 — card dated 2026-11-01, all watches expired, last development 2026-11-03/);
  // the next sweep says nothing more, and the site sees it archived at the same URL
  const again = await coverageOnlySweep(store, { fetchImpl: net, now: now + 3600_000 });
  assert.equal(again.archived, undefined); assert.equal(out.discord.filter((l) => l.includes('archived')).length, 1);
  assert.equal(aiCard(q).status, 'archived');
  const p = await publishedRows(store);
  assert.deepEqual([p.active.map((r) => r.promoted_slug).sort(), p.archived.map((r) => r.promoted_slug)], [['moving-2026', 'watched-2026', 'young-2026'], ['quiet-2026']]);
  assert.equal((await store.listCardDrafts({ status: 'promoted', slug: 'quiet-2026', limit: 1 }))[0].id, quiet.id);
});

test('KEV rules: a listing counts for the flaw a story is about, not for one it only lists; a story that names no CVE keeps its whole list (2026-12-09)', async () => {
  const kev = new Map([['CVE-2026-142748', '2026-12-09']]);
  const now = Date.parse('2026-12-10T13:00:00Z');
  const about = story(1, { cves: ['CVE-2026-142748'], title: 'NemesIIS (CVE-2026-142748) unauthenticated RCE in ASP.NET' });
  const mentions = story(2, { cves: ['CVE-2026-145705', 'CVE-2026-142748'], title: 'IIS2Bleed: HTTP.sys memory disclosure (CVE-2026-145705) chainable to RCE in a lab' });
  const unnamed = story(3, { cves: ['CVE-2026-145705', 'CVE-2026-142748', 'CVE-2026-139934'], title: 'Vendor patches three flaws, one of them exploited' });
  const kevReason = (s) => hypeScore({ story: s, kev, day: '2026-12-10', now }).reasons.find((r) => r.startsWith('KEV')) || null;
  assert.equal(kevReason(about), 'KEV CVE-2026-142748 +3');
  assert.equal(kevReason(mentions), null, 'the flaw it names as a separate issue was listed, not its own');
  assert.equal(kevReason(unnamed), 'KEV CVE-2026-142748 +3', 'no CVE in the headline: nothing is lost');
  assert.deepEqual(kevListedLately([mentions], kev, now), []);
  assert.deepEqual(kevListedLately([about, mentions], kev, now), ['CVE-2026-142748']);
  // and the card's facts: the listing is a fact of the story about that flaw only
  const store = memoryStore();
  store._tables.stories.push(about, mentions);
  const full = new Map([['CVE-2026-142748', { dateAdded: '2026-12-09' }]]);
  assert.deepEqual((await cardFacts(store, { ids: [about.id], kev: full })).filter((k) => k.startsWith('kev:')), ['kev:CVE-2026-142748']);
  assert.deepEqual((await cardFacts(store, { ids: [mentions.id], kev: full })).filter((k) => k.startsWith('kev:')), []);
});

test('differentSubject: a story whose headline names a CVE that neither the card nor the rest of its thread is about, with no name in common; never without CVEs on both sides', () => {
  const card = { title: 'Exchange OWA XSS CVE-2026-145693 exploited per CISA KEV; mitigation only', draft: { cves: ['CVE-2026-145693', 'CVE-2026-42897'] } };
  const iis = { title: 'IIS2Bleed: HTTP.sys memory disclosure (CVE-2026-145705) chainable to unauthenticated RCE on IIS', cves: ['CVE-2026-145705', 'CVE-2026-142748'] };
  assert.equal(differentSubject(iis, card), true);
  assert.equal(differentSubject({ title: 'CISA sets a deadline for CVE-2026-145693', cves: ['CVE-2026-145693'] }, card), false, 'the card\'s own flaw');
  assert.equal(differentSubject({ title: 'A second flaw, CVE-2026-42897, is exploited too', cves: ['CVE-2026-42897'] }, card), false, 'a CVE the card carries');
  assert.equal(differentSubject({ title: 'Attackers pivot after the mail server', cves: [] }, card), false, 'a story that names no CVE is not judged');
  assert.equal(differentSubject(iis, { title: 'A campaign card', draft: { cves: [] } }), false, 'nor is a card without CVEs');
  assert.equal(differentSubject({ title: 'Ransomware crew Akira now exploits Veeam CVE-2026-700702', cves: ['CVE-2026-700702'] }, { title: 'SonicWall CVE-2026-700701 exploited by Akira affiliates', draft: { cves: ['CVE-2026-700701'] } }), false, 'another flaw in the same named campaign');
  // the thread: the 2026-12-09 chain as it was linked, the IIS2Bleed item last
  const chain = [{ id: 'ex', title: 'Microsoft Exchange CVE-2026-145693 spoofing flaw exploited with no security update', cves: ['CVE-2026-145693', 'CVE-2026-42897'] },
    { id: 'pt', title: 'Microsoft December 2026 Patch Tuesday fixes 1,541 flaws, including exploited Azure API Management zero-day CVE-2026-139934', cves: ['CVE-2026-139934', 'CVE-2026-135312', 'CVE-2026-20961', 'CVE-2026-145693', 'CVE-2026-142748'] },
    { id: 'nem', title: 'NemesIIS (CVE-2026-142748) unauthenticated RCE in IIS/ASP.NET Web Forms; PoC public', cves: ['CVE-2026-142748'] }, { id: 'iis', ...iis }];
  assert.equal(differentSubject(chain[3], card, chain), true, 'nothing in the chain is about its flaw or shares its name');
  assert.equal(differentSubject(chain[2], card, chain.slice(0, 3)), true, 'nor would the NemesIIS item have been');
  // a second day on the flaw of the story before it is that story's follow-up, whatever the card carries
  const day2 = { id: 'nem2', title: 'CVE-2026-142748 exploited at scale, firms report', cves: ['CVE-2026-142748'] };
  assert.equal(differentSubject(day2, card, [chain[2], day2]), false);
  assert.equal(differentSubject({ id: 'n3', title: 'Attackers behind NemesIIS use CVE-2026-700703 next', cves: ['CVE-2026-700703'] }, card, [chain[2], { id: 'n3' }]), false, 'a name shared with an earlier story of the thread');
});

test('a story about another flaw than the published card it is linked to does not rewrite the card: nothing is drafted, Discord says so once, and the same link with the card\'s own flaw revises as usual', async (t) => {
  t.after(off);
  const w = await published();
  const c1 = await hypeSweep(w.store, { run: w.run, fetchImpl: w.kevFetch, now: Date.parse('2026-10-16T13:00:00Z') });
  assert.equal(c1.published, 1, JSON.stringify(c1));
  const [v1] = await w.store.listCardDrafts();
  const brief2 = await w.store.insertBrief({ message_id: 'm2', brief_date: '2026-10-21', subject: 'brief', received_at: '2026-10-21T11:00:00Z' });
  const run2 = await w.store.insertRun({ brief_id: brief2.id, stage: 'sent', started_at: '2026-10-21T11:30:00Z' });
  // linked to the card's story (as a listed CVE once did), about a different flaw, and carrying a fact the card lacks
  const other = story(8, { run_id: run2.id, priority: 3, selected: false, title: 'IIS2Bleed: HTTP.sys memory disclosure (CVE-2026-145705) chainable to RCE', cves: ['CVE-2026-145705', 'CVE-2026-1'],
    updates_story_id: w.hot.id, source_urls: ['https://a.example.test/1'], raw_iocs: { exposure: { fixed_in: '9.9.1' } } });
  w.store._tables.stories.push(other);
  { const row = w.store._tables.stories.find((x) => x.id === w.hot.id); row.created_at = new Date(Date.now() - 86_400_000).toISOString(); }
  const calls = w.calls.length; const lines = w.out.discord.length;
  const now2 = Date.parse('2026-10-21T13:00:00Z');
  const c2 = await hypeSweep(w.store, { run: run2, fetchImpl: w.kevFetch, now: now2 });
  assert.deepEqual([c2.revised, c2.drafted, c2.subject_held, c2.errors], [0, 0, 1, 0], JSON.stringify(c2));
  assert.equal(w.calls.length, calls, 'no model call');
  const heads = (await w.store.listCardDrafts({ storyIds: [w.hot.id], limit: 5 }));
  assert.deepEqual(heads.map((r) => [r.id, r.status]), [[v1.id, 'promoted']], 'the card is as it was');
  const said = () => w.out.discord.slice(lines).filter((l) => l.startsWith('Cutsign ⚠ "IIS2Bleed: HTTP.sys memory disclosure'));
  assert.equal(said().length, 1);
  assert.match(said()[0], new RegExp(`is linked to AI card ${v1.promoted_slug} .* but names a CVE that neither the card nor the stories before it are about, and shares no name with them: the card is not revised from it`));
  assert.equal((await w.store.getStory(uuid(8))).raw_iocs.hype.subject_hold, v1.id);
  const c3 = await hypeSweep(w.store, { run: run2, fetchImpl: w.kevFetch, now: now2 + 3600_000 });
  assert.equal(c3.subject_held, 1); assert.equal(said().length, 1, 'said once, not every sweep');
  // the same story, were it about the card's flaw: the fact revises the card
  Object.assign(w.store._tables.stories.find((x) => x.id === uuid(8)), { title: 'Vendor says the fix for the appliance flaw is out', cves: ['CVE-2026-1'] });
  const c4 = await hypeSweep(w.store, { run: run2, fetchImpl: w.kevFetch, now: now2 + 7200_000 });
  assert.deepEqual([c4.revised, c4.subject_held || 0], [1, 0], JSON.stringify(c4));
});

