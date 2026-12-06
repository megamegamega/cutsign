// CISA's ICS advisories as a second source of stories (lib/icsfeed.js, lib/pipeline.js stepParse).
import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { memoryStore } from '../lib/store-memory.js';
import { intake } from '../lib/intake.js';
import { driveRuns } from '../lib/pipeline.js';
import { ICS_FEED_URL, ICS_SECTION, advisoryDate, parseIcsFeed, pickAdvisories, advisoryItem, icsAdvisoryItems } from '../lib/icsfeed.js';
import { isIcsStory } from '../lib/ics.js';
import { fixtureMessage, withHeaders, fakeFetch, installFakeLLM, defaultResponder, captureOutputs, readFixture } from './helpers.js';

const FEED = readFixture('feeds/cisa-ics.xml');
const NOW = Date.parse('2026-11-18T11:20:00Z');
const url = (id) => `https://www.cisa.gov/news-events/ics-advisories/${id.toLowerCase()}`;
let out;
beforeEach(() => { out = captureOutputs(); delete process.env.ICS_ADVISORIES; delete process.env.ICS_ADVISORY_CAP; delete process.env.ICS_ADVISORY_MIN_CVSS; delete process.env.ICS_ADVISORY_DAYS; });

/** The usual fake network, with the feed (or a failure) at CISA's address. */
function netWithFeed(feed = FEED) {
  const base = fakeFetch();
  const impl = async (u, init) => {
    if (String(u) === ICS_FEED_URL) {
      impl.feedReads++;
      if (feed instanceof Error) throw feed;
      return typeof feed === 'number' ? new Response('no', { status: feed }) : new Response(feed, { status: 200, headers: { 'content-type': 'application/rss+xml' } });
    }
    return base(u, init);
  };
  impl.feedReads = 0; impl.calls = base.calls;
  return impl;
}

test('the feed parses into advisories: id, date from the id, highest score, CVEs, sectors, and what CISA says about exploitation', () => {
  const all = parseIcsFeed(FEED);
  assert.equal(all.length, 10, 'the entry that is not an advisory page on cisa.gov is left out');
  const gw = all.find((a) => a.id === 'ICSA-26-321-02');
  assert.deepEqual(gw, {
    id: 'ICSA-26-321-02', title: 'Example Substation Gateway', url: url('icsa-26-321-02'), published: '2026-11-17', cvss: 9.1, cves: ['CVE-2026-700103'],
    sectors: ['Energy', 'Critical Manufacturing'], summary: 'Successful exploitation of this vulnerability could allow an unauthenticated attacker to change device settings.', exploited: false,
  });
  assert.equal(all.find((a) => a.id === 'ICSA-26-321-03').title, 'Example Engineering Suite & Tools');
  assert.equal(all.find((a) => a.id === 'ICSA-26-321-03').exploited, null, 'silent on exploitation is not a denial');
  assert.equal(all.find((a) => a.id === 'ICSA-26-320-01').exploited, true);
  assert.deepEqual(all.find((a) => a.id === 'ICSA-26-321-01').cves, ['CVE-2026-700101', 'CVE-2026-700102']);
  assert.equal(advisoryDate('icsa-26-001-01'), '2026-01-01'); assert.equal(advisoryDate('ICSA-26-335-01'), '2026-12-01');
  assert.equal(advisoryDate('icsa-26-400-01'), null); assert.equal(advisoryDate('not-an-id'), null);
  assert.deepEqual(parseIcsFeed('<html><body>generic page</body></html>'), []);
  assert.deepEqual(parseIcsFeed(null), []);
});

test('what becomes a story: recent, High or Critical or exploited, unread; exploitation first, then Energy, then score; capped', () => {
  const all = parseIcsFeed(FEED);
  const ids = (opts) => pickAdvisories(all, { now: NOW, ...opts }).map((a) => a.id);
  assert.deepEqual(ids(), ['ICSA-26-320-01', 'ICSA-26-321-02', 'ICSA-26-321-05', 'ICSA-26-321-07', 'ICSA-26-321-03', 'ICSA-26-321-01'],
    'the exploited one leads although it scores lowest; then the Energy ones by score; then the rest by score');
  const all9 = ids({ cap: 99 });
  assert.equal(all9.length, 8);
  assert.ok(!all9.includes('ICSA-26-321-04'), 'Medium only: not a story');
  assert.ok(!all9.includes('ICSA-26-300-01'), 'three weeks old: not a story, whatever it scores');
  assert.deepEqual(ids({ cap: 99 }).slice(6), ['ICSA-26-321-06', 'ICSA-26-316-01'], 'what the cap passed over is next in line');
  assert.deepEqual(ids({ seen: new Set([url('icsa-26-320-01'), url('icsa-26-321-02')]) }).slice(0, 2), ['ICSA-26-321-05', 'ICSA-26-321-07'], 'an advisory already read is skipped');
  assert.deepEqual(ids({ minCvss: 9 }), ['ICSA-26-320-01', 'ICSA-26-321-02', 'ICSA-26-321-03'], 'exploitation gets in under any score bar');
  assert.deepEqual(ids({ days: 3, cap: 99 }).includes('ICSA-26-316-01'), false);
  assert.deepEqual(ids({ cap: 0 }), []);
  assert.deepEqual(pickAdvisories(all, { now: Date.parse('2026-11-10T12:00:00Z') }), [], 'an advisory dated after the brief is not that brief\'s');
});

test('an advisory becomes a brief item that claims no more than CISA does, and the ICS tag finds it', () => {
  const all = parseIcsFeed(FEED);
  const item = advisoryItem(all.find((a) => a.id === 'ICSA-26-321-02'));
  assert.deepEqual(item, {
    section: ICS_SECTION, severity: 'Critical', label: 'ICSA-26-321-02: Example Substation Gateway', urls: [url('icsa-26-321-02')],
    text: 'CISA ICS advisory ICSA-26-321-02, published 2026-11-17: Example Substation Gateway. Successful exploitation of this vulnerability could allow an unauthenticated attacker to change device settings. Highest CVSS base score in the advisory: 9.1. CVEs: CVE-2026-700103. Sectors CISA lists: Energy, Critical Manufacturing. CISA reports no known public exploitation.',
  });
  assert.ok(advisoryItem(all.find((a) => a.id === 'ICSA-26-320-01')).text.endsWith('The advisory reports exploitation.'));
  assert.ok(advisoryItem(all.find((a) => a.id === 'ICSA-26-321-03')).text.endsWith('The advisory does not say whether exploitation has been seen.'));
  assert.equal(advisoryItem(all.find((a) => a.id === 'ICSA-26-321-01')).severity, 'High');
  for (const a of all) assert.ok(isIcsStory({ title: advisoryItem(a).label, summary: advisoryItem(a).text }), a.id);
});

test('reading the feed never throws: off, unreachable, an error status or a changed format add nothing and say why', async () => {
  const store = memoryStore();
  const pick = async (feed) => icsAdvisoryItems(store, { fetchImpl: netWithFeed(feed), now: NOW });
  assert.equal((await pick(FEED)).items.length, 6); assert.equal((await pick(FEED)).note, null); assert.equal((await pick(FEED)).considered, 10);
  assert.deepEqual(await pick(503), { items: [], note: 'ICS advisory feed answered HTTP 503', considered: 0 });
  assert.match((await pick(new Error('network down'))).note, /could not be read: network down/);
  assert.match((await pick('<html>blocked</html>')).note, /no advisories in the expected shape/);
  process.env.ICS_ADVISORIES = '0';
  const net = netWithFeed(FEED);
  assert.deepEqual(await icsAdvisoryItems(store, { fetchImpl: net, now: NOW }), { items: [], note: null, considered: 0 });
  assert.equal(net.feedReads, 0, 'switched off: the feed is not even asked');
  delete process.env.ICS_ADVISORIES;
  process.env.ICS_ADVISORY_CAP = '2'; process.env.ICS_ADVISORY_MIN_CVSS = '9';
  assert.deepEqual((await pick(FEED)).items.map((i) => i.label.split(':')[0]), ['ICSA-26-320-01', 'ICSA-26-321-02']);
  // a link the brief already carries is the brief's story (a trailing slash is the same page)
  delete process.env.ICS_ADVISORY_CAP; delete process.env.ICS_ADVISORY_MIN_CVSS;
  const r = await icsAdvisoryItems(store, { fetchImpl: netWithFeed(FEED), now: NOW, briefUrls: [`${url('icsa-26-320-01')}/`] });
  assert.ok(!r.items.some((i) => i.label.startsWith('ICSA-26-320-01')));
});

const briefOn = (date, id) => ({ ...withHeaders('netscaler-style.eml', { 'Message-ID': `<${id}@example.test>`, Subject: `Daily brief ${date}` }), receivedAt: `${date}T11:20:00Z` });

test('a run adds the advisories after the brief\'s own stories, reads each once, and the next day adds only what is left', async () => {
  const store = memoryStore();
  const llm = installFakeLLM(defaultResponder);
  const t = store._tables;
  const net = netWithFeed();
  await intake(store, { messages: [{ ...fixtureMessage('netscaler-style.eml'), receivedAt: '2026-11-18T11:20:00Z' }] });
  await driveRuns(store, { fetchImpl: net });
  const run1 = t.runs.at(-1);
  assert.equal(run1.stage, 'sent');
  const mine = (run) => t.stories.filter((s) => s.run_id === run.id && s.section === ICS_SECTION).sort((a, b) => a.ordinal - b.ordinal);
  const brief1 = t.stories.filter((s) => s.run_id === run1.id && s.section !== ICS_SECTION);
  const added = mine(run1);
  assert.deepEqual(added.map((s) => s.brief_text.split(':')[0]), ['ICSA-26-320-01', 'ICSA-26-321-02', 'ICSA-26-321-05', 'ICSA-26-321-07', 'ICSA-26-321-03', 'ICSA-26-321-01']);
  assert.ok(brief1.length > 0 && Math.min(...added.map((s) => s.ordinal)) > Math.max(...brief1.map((s) => s.ordinal)) + 500, 'well past the brief\'s last item');
  assert.deepEqual(added.map((s) => s.source_urls), added.map((s) => [url(s.brief_text.split(':')[0])]));
  assert.ok(added.every((s) => s.status === 'extracted'), 'each got its read like any other story');
  assert.equal(run1.counts.ics_advisories, 6);
  assert.equal(net.feedReads, 1);
  assert.ok(net.calls.includes(url('icsa-26-321-02')), 'the advisory page itself is fetched as the story\'s source');
  assert.ok(!out.discord.some((l) => /ICS advisory feed/.test(l)), 'nothing to report when the feed reads cleanly');
  const firstReads = llm.filter((c) => c.schemaName === 'extraction' && /CISA ICS advisory ICSA-/.test(c.messages[0].content)).length;
  assert.ok(firstReads >= 6);

  // the next day's brief: the six are read, the two the cap passed over are added, nothing twice
  await intake(store, { messages: [briefOn('2026-11-19', 'day-two')] });
  await driveRuns(store, { fetchImpl: net });
  const run2 = t.runs.at(-1);
  assert.notEqual(run2.id, run1.id); assert.equal(run2.stage, 'sent');
  assert.deepEqual(mine(run2).map((s) => s.brief_text.split(':')[0]), ['ICSA-26-321-06', 'ICSA-26-316-01']);
  // the day after that: nothing new in the feed, nothing added, the brief still runs
  await intake(store, { messages: [briefOn('2026-11-20', 'day-three')] });
  await driveRuns(store, { fetchImpl: net });
  const run3 = t.runs.at(-1);
  assert.equal(run3.stage, 'sent'); assert.deepEqual(mine(run3), []); assert.equal(run3.counts.ics_advisories, 0);
});

test('a feed that fails costs the brief nothing: the run is sent, one line says why', async () => {
  const store = memoryStore();
  installFakeLLM(defaultResponder);
  await intake(store, { messages: [{ ...fixtureMessage('netscaler-style.eml'), receivedAt: '2026-11-18T11:20:00Z' }] });
  await driveRuns(store, { fetchImpl: netWithFeed(new Error('network down')) });
  const run = store._tables.runs.at(-1);
  assert.equal(run.stage, 'sent');
  assert.equal(store._tables.stories.filter((s) => s.section === ICS_SECTION).length, 0);
  assert.equal(out.discord.filter((l) => /ICS advisory feed could not be read: network down; the brief runs without ICS advisories today/.test(l)).length, 1);
});

test('"already read" does not depend on the page having been fetched: a story that carries the advisory is enough', async () => {
  const store = memoryStore();
  store._tables.stories.push({ id: 's-old', run_id: 'r-old', brief_text: 'ICSA-26-320-01: Example Building Controller: CISA ICS advisory…', status: 'extracted', source_urls: [url('icsa-26-320-01')] });
  store._tables.sources.push({ url: url('icsa-26-321-02'), outcome: 'ok' }); // fetched once as some other story's source
  const r = await icsAdvisoryItems(store, { fetchImpl: netWithFeed(), now: NOW });
  const ids = r.items.map((i) => i.label.split(':')[0]);
  assert.ok(!ids.includes('ICSA-26-320-01') && !ids.includes('ICSA-26-321-02'));
  assert.equal(ids[0], 'ICSA-26-321-05');
  // the run being parsed does not count its own rows, so a repeated parse picks the same advisories
  const again = await icsAdvisoryItems(store, { fetchImpl: netWithFeed(), now: NOW, runId: 'r-old' });
  assert.equal(again.items[0].label.split(':')[0], 'ICSA-26-320-01');
});
