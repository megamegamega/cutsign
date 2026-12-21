// The ICS shape of an AI verdict card (lib/carddraft.js) and its coverage lanes (lib/coverage.js).
import test, { beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  SYSTEM_PROMPT, ICS_PROMPT, DraftSchema, IcsDraftSchema, ICS_LADDER, ICS_REACH, ICS_CHECKS, ICS_OPERATIONS_NOTE, ICS_ACTIVE_CHECK_NOTE,
  isIcsThread, draftRequest, finishDraftAnswer, draftBody, scrub,
} from '../lib/carddraft.js';
import { checkCoverage } from '../lib/coverage.js';
import { ICS_FEED_URL } from '../lib/icsfeed.js';
import { isIcsTechnique, techniqueName } from '../lib/attack.js';
import { installFakeLLM, installFakeBatch, captureOutputs, readFixture } from './helpers.js';
import { memoryStore } from '../lib/store-memory.js';
import { activeCards, storylessCard } from '../lib/cards.js';
// the manifest's hand-written cards with no brief story are checked in the same sweep (test/owncoverage.test.js)
const OWN = activeCards().filter(storylessCard).length;
import { hypeSweep, coverageOnlySweep, ICS_SHAPE_SINCE, dayOneIds, ICS_SLOT_REASON, P1_REASON, icsCatchUp, icsCatchUpDue, ICS_CATCHUP, ICS_CATCHUP_REASON } from '../lib/hype.js';
import { buildDigestData } from '../lib/render.js';
import { collectJobs } from '../lib/jobs.js';
import { _setBatchAPI } from '../lib/llm.js';
import { _resetBatchMode } from '../lib/batchmode.js';

let out;
beforeEach(() => { out = captureOutputs(); _resetBatchMode(); });
after(() => { _setBatchAPI(null); _resetBatchMode(); });

const CVE = 'CVE-2026-700103';
const BASE = {
  title: 'Example substation gateway flaw lets an unauthenticated caller change settings', verdict: 'Close the management port at the boundary today; patch at the next window. [S1]', lane: 'Isolate + monitor',
  confidence: 'high', confidence_reason: 'A CERT advisory states the flaw and the fix.',
  what_happened: ['CISA published an advisory for the gateway. [S1]', 'No exploitation is reported. [S1]'],
  timeline: [{ date: '2026-11-17', event: 'Advisory published', source: 'S1' }],
  detect: [{ name: 'Management port reached from outside the control network', log_source: 'boundary firewall', spl: 'index=* dest_port=8443 | stats count by src', esql: 'FROM logs-* | WHERE destination.port == 8443 | STATS c = COUNT(*) BY source.ip', hit_means: 'a host outside the control network reached the gateway' }],
  verify: ['Confirm the source is not the engineering jump host.'],
  triage: { priority: 'P2', why: 'Unauthenticated, no exploitation reported.' },
  scope: { affected: ['Example Substation Gateway <=1.0'], only_if: ['management interface reachable'], not_affected_if: ['1.1 or later'], fixed_in: '1.1', enumerate: ['Every gateway and its firmware version'] },
  contain: ['Block the management port at the boundary firewall.', 'With operations: schedule the firmware update.'], eradicate: [], recover: ['Compare device settings with the last known-good export.'],
  reenter_when: ['Exploitation is reported'], debrief: ['Record which gateways were reachable'],
  coverage_checks: [{ category: 'passive OT monitoring', check: 'ask the monitoring vendor for a signature' }],
  open_questions: [], changes_since_prior: [],
  sources: [{ ref: 'S1', url: 'https://www.cisa.gov/news-events/ics-advisories/icsa-26-321-02', publisher: 'CISA' }],
};
const ICS = {
  consequence_confirmed: 'none', consequence_confirmed_why: 'The advisory reports no known exploitation. [S1]',
  consequence_possible: 'manipulation', consequence_possible_why: 'An unauthenticated attacker could change device settings. [S1]',
  reach: 'field_devices',
  do_today: { exposure: 'The management interface on port 8443 must not be reachable from the business network. [S1]', credentials: null, remote_access: null, manual_operation: 'With operations: confirm the bay can be switched locally if the gateway is isolated.', patch_window: 'Firmware 1.1 fixes it; the update restarts the gateway. [S1]' },
};
const icsStory = { id: 's1', title: 'ICSA-26-321-02: Example Substation Gateway', summary: 'CISA ICS advisory for a substation gateway.', cves: [CVE], sector_relevance: ['energy', 'ics'], attack_techniques: [], source_urls: ['https://www.cisa.gov/news-events/ics-advisories/icsa-26-321-02'], sources: [] };
const itStory = { id: 's2', title: 'Vendor appliance zero-day exploited; patch and hunt', summary: 'A web shell is dropped on the appliance.', cves: ['CVE-2026-700001'], sector_relevance: ['all'], attack_techniques: ['T1190'], source_urls: ['https://vendor.example.test/advisory'], sources: [] };
const req = (story, extra = {}) => draftRequest({ story, thread: [story], data: { date: '2026-11-18' }, score: 9, reasons: ['test'], ...extra });
const answer = (obj) => ({ data: obj, text: JSON.stringify(obj), cost: 0.01, model: 'claude-sonnet-5-5' });

test('an ICS thread is drafted for an operator: its own prompt section and a schema with the ics block; every other thread exactly as before', () => {
  const a = req(icsStory); const b = req(itStory);
  assert.equal(b.args.system, SYSTEM_PROMPT); assert.equal(b.args.schema, DraftSchema); assert.equal(b.args.schemaName, 'card_draft');
  assert.equal(a.args.system, SYSTEM_PROMPT + ICS_PROMPT); assert.equal(a.args.schema, IcsDraftSchema); assert.equal(a.args.schemaName, 'card_draft_ics');
  assert.ok(a.args.system.startsWith(SYSTEM_PROMPT), 'the shared prompt stays the cached prefix');
  assert.ok(isIcsThread([itStory, icsStory]) && !isIcsThread([itStory]) && !isIcsThread([]));
  assert.ok(isIcsThread([itStory], { draft: { ics: ICS } }), 'a draft that already has the block is revised as an ICS card');
  assert.equal(req(itStory, { prior: { version: 1, draft: { ...BASE, ics: ICS } }, changes: ['x'] }).args.schema, IcsDraftSchema);
  assert.ok(IcsDraftSchema.safeParse({ ...BASE, ics: ICS }).success);
  assert.ok(!IcsDraftSchema.safeParse(BASE).success, 'an ICS draft without the block is not valid');
  assert.ok(!IcsDraftSchema.safeParse({ ...BASE, ics: { ...ICS, consequence_possible: 'catastrophe' } }).success);
  assert.ok(DraftSchema.safeParse(BASE).success);
});

test('the reader, the ladder and the rules are in the prompt, and the ladder is ATT&CK for ICS', () => {
  assert.match(ICS_PROMPT, /CISO of an industrial operator \(ICS or energy sector\), not a financial-sector enterprise/);
  for (const k of ['none', ...ICS_LADDER.map((s) => s.key)]) assert.ok(ICS_PROMPT.includes(`\`${k}\``), `ladder step ${k}`);
  for (const k of Object.keys(ICS_REACH)) assert.ok(ICS_PROMPT.includes(`\`${k}\``), `reach ${k}`);
  for (const [k] of ICS_CHECKS) assert.ok(ICS_PROMPT.includes(`\`${k}\``), `check ${k}`);
  assert.match(ICS_PROMPT, /Never tell the reader to scan, restart, reflash, patch or disconnect a live controller/);
  assert.match(ICS_PROMPT, /No hunt may require actively scanning controllers/);
  assert.deepEqual(ICS_LADDER.map((s) => s.key), ['access', 'data', 'view', 'control', 'manipulation', 'physical']);
  for (const s of ICS_LADDER) for (const t of s.techniques) assert.ok(isIcsTechnique(t), `${t} is not in the ICS matrix`);
  assert.equal(techniqueName('T0829'), 'Loss of View'); assert.equal(techniqueName('T0831'), 'Manipulation of Control');
  assert.equal(readFileSync(new URL('../prompts/carddraft.system.md', import.meta.url), 'utf8'), SYSTEM_PROMPT, 'the shared prompt file is untouched by the ICS section');
});

test('the finished draft keeps and scrubs the ics block; a model that leaves it out is asked once more, then refused', async () => {
  const r = req(icsStory);
  const good = await finishDraftAnswer(r, answer({ ...BASE, ics: { ...ICS, consequence_confirmed_why: ['Seen on plc7.co', 'rp.example.test. [S1]'].join('') } }), { thread: [icsStory] });
  assert.equal(good.draft.ics.consequence_possible, 'manipulation');
  assert.equal(good.draft.ics.consequence_confirmed_why, 'Seen on <host>. [S1]', 'the hygiene scrub reaches the block');
  assert.equal(good.draft.ics.do_today.credentials, null);
  assert.equal(scrub({ ...BASE }).ics, undefined);
  // left out, then supplied on the correction turn
  const calls = installFakeLLM(() => ({ ...BASE, ics: ICS }));
  const fixed = await finishDraftAnswer(r, answer(BASE), { thread: [icsStory] });
  assert.equal(calls.length, 1); assert.match(calls[0].messages.at(-1).content, /failed validation: ics/);
  assert.equal(fixed.draft.ics.reach, 'field_devices');
  installFakeLLM(() => BASE);
  await assert.rejects(finishDraftAnswer(r, answer(BASE), { thread: [icsStory] }), /failed validation twice: ics/);
  // a thread that is not ICS never needs the block, and an invented one is dropped
  const plain = await finishDraftAnswer(req(itStory), answer({ ...BASE, ics: ICS }), { thread: [itStory] });
  assert.equal(plain.draft.ics, undefined);
});

const row = (draft) => ({ id: 'd1', version: 1, status: 'promoted', promoted_slug: 'example-gateway-2026', score: 9, reasons: [], created_at: '2026-11-18T13:00:00Z', title: draft.title, draft });

test('the ICS card page: the ladder with the confirmed and possible steps, where it sits, and what to check today, in order', () => {
  const page = draftBody(row({ ...BASE, ics: ICS }), { published: true });
  const at = (s) => page.indexOf(s);
  assert.ok(at('<h3>How far along</h3>') > 0 && at('<h3>How far along</h3>') < at('<h3>Check today, in this order</h3>') && at('<h3>Check today, in this order</h3>') < at('<h3>What happened</h3>'), 'before the narrative');
  const steps = [...page.matchAll(/<span class="c"[^>]*>(\d)\. ([^<]+)/g)].map((m) => `${m[1]}. ${m[2].trim()}`);
  assert.deepEqual(steps, ['1. Unauthorised access', '2. Industrial information taken', '3. Loss of view', '4. Loss of control', '5. Manipulation of control', '6. Physical damage or safety']);
  assert.ok(page.includes('<span class="c" style="border:2px dashed var(--acc)">5. Manipulation of control <a href="https://attack.mitre.org/techniques/T0831/">T0831</a> · possible</span>'));
  assert.ok(!page.includes('· confirmed'), 'no step is marked confirmed when no intrusion is reported');
  assert.ok(page.includes('<b>Confirmed by the sources:</b> no intrusion reported. The advisory reports no known exploitation. [<a href="https://www.cisa.gov/news-events/ics-advisories/icsa-26-321-02">S1</a>]'));
  assert.ok(page.includes('<b>Could reach:</b> Manipulation of control. An unauthenticated attacker could change device settings.'));
  assert.ok(page.includes(`Where it sits: ${ICS_REACH.field_devices}.`));
  const items = [...page.slice(at('<h3>Check today, in this order</h3>')).matchAll(/<li><b>([^<]+)\.<\/b> (<span class="s">)?/g)].slice(0, 5).map((m) => [m[1], m[2] ? 'general' : 'specific']);
  assert.deepEqual(items, [['Exposure', 'specific'], ['Credentials', 'general'], ['Remote access', 'general'], ['Manual operation', 'specific'], ['Patch window', 'specific']]);
  assert.ok(page.includes('Are default, hardcoded or shared credentials still in use on the affected devices?'));
  assert.ok(page.includes(ICS_OPERATIONS_NOTE));
  // an incident: the confirmed step is marked, and a step that is both says so
  const hit = draftBody(row({ ...BASE, ics: { ...ICS, consequence_confirmed: 'view', consequence_possible: 'view' } }), { published: true });
  assert.ok(hit.includes('<span class="c" style="border:2px solid var(--bad);font-weight:700">3. Loss of view <a href="https://attack.mitre.org/techniques/T0829/">T0829</a> · confirmed · furthest possible</span>'));
  assert.ok(hit.includes('<b>Confirmed by the sources:</b> Loss of view.'));
  // any other card has none of it
  const plain = draftBody(row(BASE), { published: true });
  for (const s of ['How far along', 'Check today, in this order', ICS_OPERATIONS_NOTE, ICS_ACTIVE_CHECK_NOTE]) assert.ok(!plain.includes(s), s);
});

test('an ICS card that offers a Nuclei check says not to run it against a live controller; other cards keep the plain advice', () => {
  const coverage = { checked_at: '2026-11-18T13:00:00Z', cves: [CVE], lanes: [{ id: `nuclei:${CVE}`, category: 'Community', name: `Nuclei template · ${CVE}`, status: 'published', detail: 'template in nuclei-templates (main): http/cves', url: `https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml` }], summary: { published: 1, nothing: 0, failed: 0, unchecked: 0 }, exposure: { items: [], products: [] } };
  const icsPage = draftBody(row({ ...BASE, ics: ICS, coverage }), { published: true });
  assert.ok(icsPage.includes('<h3>Check your own hosts</h3>') && icsPage.includes(`<p class="s"><b>${ICS_ACTIVE_CHECK_NOTE.replace("'", '&#39;')}</b></p>`));
  assert.ok(icsPage.indexOf(ICS_ACTIVE_CHECK_NOTE.slice(0, 40)) < icsPage.indexOf('<pre>nuclei -t'), 'the warning comes before the command');
  assert.ok(icsPage.includes('(Scanner queries for it are under Exposure queries below.)'));
  const plain = draftBody(row({ ...BASE, coverage }), { published: true });
  assert.ok(plain.includes('<h3>Check your own hosts</h3>') && !plain.includes('control-system story'));
  // an ICS card drafted before the block existed: its re-checked coverage carries the CISA ICS row, and that is enough for the warning
  const older = draftBody(row({ ...BASE, coverage: { ...coverage, lanes: [...coverage.lanes, { id: 'cisa_ics', category: 'Government', name: 'CISA ICS advisory', status: 'nothing found', detail: 'x', url: '' }] } }), { published: true });
  assert.ok(older.includes('control-system story') && !older.includes('How far along'));
});

// ---- coverage lanes ------------------------------------------------------------------------------
const quick = { ghMinGapMs: 0, sleep: async () => {}, githubToken: '', shodanKey: '', exposureCves: [] };
function net({ feed = readFixture('feeds/cisa-ics.xml'), kics = '' } = {}) {
  const calls = [];
  const impl = async (url) => {
    const u = String(url); calls.push(u);
    if (u === ICS_FEED_URL) return typeof feed === 'number' ? new Response('', { status: feed }) : new Response(feed, { status: 200 });
    if (u.includes('ics-cert.kaspersky.com')) return new Response(`<?xml version="1.0"?><rss><channel>${kics}<item><title>Quarterly report</title><link>https://ics-cert.example.test/q</link><description>numbers</description></item></channel></rss>`, { status: 200 });
    return new Response('nope', { status: 404 });
  };
  impl.calls = calls;
  return impl;
}
const lane = (cov, id) => cov.lanes.find((l) => l.id === id);

test('coverage for an ICS card asks CISA\'s ICS advisories and the ICS research feeds; no other card does', async () => {
  const n1 = net({ kics: `<item><title>Gateway flaw ${CVE} analysed</title><link>https://ics-cert.example.test/a</link><description>details</description></item>` });
  const cov = await checkCoverage({ ics: true, cves: [CVE], sources: ['https://news.example.test/story'], fetchImpl: n1, ...quick });
  assert.deepEqual([lane(cov, 'cisa_ics').status, lane(cov, 'cisa_ics').category, lane(cov, 'cisa_ics').detail, lane(cov, 'cisa_ics').url],
    ['published', 'Government', 'ICSA-26-321-02 Example Substation Gateway (2026-11-17)', 'https://www.cisa.gov/news-events/ics-advisories/icsa-26-321-02']);
  assert.equal(lane(cov, 'kaspersky_ics').status, 'published'); assert.equal(lane(cov, 'kaspersky_ics').category, 'ICS / OT');
  for (const id of ['dragos', 'claroty_team82', 'forescout']) assert.equal(lane(cov, id).status, 'check failed', id); // unreachable in the lab: a row, never a throw
  const cats = cov.lanes.map((l) => l.category);
  assert.ok(cats.indexOf('ICS / OT') > cats.lastIndexOf('Government') && cats.indexOf('ICS / OT') < cats.indexOf('VM scanners'), 'printed after Government, before the scanners');

  // exposure: an ICS card's block asks the port of each protocol the card names, CVE or none; the same words on any other card ask nothing
  const worded = { cves: [], title: 'Example Modbus gateways reached from the internet', summaryText: 'Operators should close the path.', affected: ['Gateways speaking DNP3'], fetchImpl: net(), ...quick };
  assert.deepEqual((await checkCoverage({ ...worded, ics: true })).exposure.items.map((i) => [i.kind, i.query]), [['protocol', 'port:502'], ['protocol', 'port:20000']]);
  assert.deepEqual((await checkCoverage({ ...worded, ics: true, icsText: 'Unitronics controllers' })).exposure.items.map((i) => i.query), ['port:20256'], 'the caller\'s text, when given, is what is read');
  assert.deepEqual((await checkCoverage({ ...worded })).exposure.items, []);
  // the advisory is among the thread's own sources: no feed read is needed for that row
  const n2 = net();
  const own = await checkCoverage({ ics: true, cves: [CVE], sources: ['https://www.cisa.gov/news-events/ics-advisories/icsa-26-321-02'], fetchImpl: n2, ...quick });
  assert.equal(lane(own, 'cisa_ics').detail, 'ICSA-26-321-02, among the thread\'s sources');
  assert.ok(!n2.calls.includes(ICS_FEED_URL));
  // a CVE none of the newest advisories lists; a feed that fails; no CVE at all
  const miss = await checkCoverage({ ics: true, cves: ['CVE-2026-700999'], fetchImpl: net(), ...quick });
  assert.equal(lane(miss, 'cisa_ics').status, 'nothing found'); assert.match(lane(miss, 'cisa_ics').detail, /none of CISA's 10 newest ICS advisories lists CVE-2026-700999; an older one may/);
  assert.equal(lane(await checkCoverage({ ics: true, cves: [CVE], fetchImpl: net({ feed: 503 }), ...quick }), 'cisa_ics').status, 'check failed');
  assert.equal(lane(await checkCoverage({ ics: true, cves: [], terms: ['Example Gateway'], fetchImpl: net(), ...quick }), 'cisa_ics').status, 'not checkable');

  const n3 = net();
  const plain = await checkCoverage({ cves: [CVE], fetchImpl: n3, ...quick });
  assert.equal(lane(plain, 'cisa_ics'), undefined);
  assert.ok(!plain.lanes.some((l) => l.category === 'ICS / OT'));
  assert.ok(!n3.calls.some((u) => u === ICS_FEED_URL || /dragos|claroty|kaspersky|forescout/.test(u)), 'a card that is not ICS asks none of it');
});

// ---- the card loop, end to end ---------------------------------------------------------------------
const uuid = (n) => `${String(n).padStart(8, '0')}-0000-4000-8000-000000000000`;
async function loopWorld(over = {}) {
  const store = memoryStore();
  const brief = await store.insertBrief({ message_id: 'm1', brief_date: '2026-11-18', subject: 'brief', received_at: '2026-11-18T11:00:00Z' });
  const run = await store.insertRun({ brief_id: brief.id, stage: 'sent' });
  const hot = { id: uuid(1), run_id: run.id, ordinal: 1, status: 'extracted', title: 'Example substation gateway flaw exploited to change settings', summary: 'A SCADA gateway used in substations is exploited.',
    priority: 1, selected: true, cves: [CVE], threat_actor: 'UNC0000', sector_relevance: ['energy'], attack_techniques: [], raw_iocs: { exposure: { only_if: ['internet-exposed'] } },
    source_urls: ['https://www.cisa.gov/news-events/alerts/x', 'https://a.example.test/1', 'https://b.example.test/2'], sources: [], guidance: [], behaviors: [], samples: [], newIocs: [], repeatIocs: [], updates_story_id: null, ...over };
  store._tables.stories.push(hot);
  const feed = readFixture('feeds/cisa-ics.xml');
  const fetchImpl = async (url) => {
    const u = String(url); fetchImpl.calls.push(u);
    if (u.includes('cisa.gov/sites/default/files/feeds')) return new Response(JSON.stringify({ vulnerabilities: [{ cveID: CVE, dateAdded: '2026-11-17' }] }), { status: 200 });
    if (u === ICS_FEED_URL) return new Response(feed, { status: 200 });
    return new Response('nope', { status: 404 });
  };
  fetchImpl.calls = [];
  return { store, run, hot, fetchImpl };
}
const NOW = Date.parse('2026-11-18T13:00:00Z');
const icsLanes = (cov) => (cov?.lanes || []).filter((l) => l.id === 'cisa_ics' || l.category === 'ICS / OT').map((l) => l.id).sort();

test('the card loop: an ICS thread is drafted with the ICS schema and checked against the ICS sources, at the draft and at every later re-check', async () => {
  const { store, run, fetchImpl } = await loopWorld();
  const calls = installFakeLLM((user, n, req) => (req?.schemaName === 'card_draft_ics' ? { ...BASE, ics: ICS } : BASE));
  const c = await hypeSweep(store, { run, fetchImpl, now: NOW });
  assert.equal(c.drafted, 1, JSON.stringify(c)); assert.equal(c.errors, 0, JSON.stringify(c));
  assert.equal(calls.filter((x) => /^card_draft/.test(x.schemaName)).map((x) => x.schemaName).join(), 'card_draft_ics');
  const [d] = await store.listCardDrafts();
  assert.equal(d.draft.ics.consequence_possible, 'manipulation');
  assert.deepEqual(icsLanes(d.draft.coverage), ['cisa_ics', 'claroty_team82', 'dragos', 'forescout', 'kaspersky_ics']);
  assert.equal(d.draft.coverage.lanes.find((l) => l.id === 'cisa_ics').status, 'published');
  assert.ok(draftBody(d).includes('<h3>How far along</h3>'));
  // a day on, the coverage-only sweep re-asks the same sources for the same card
  const before = fetchImpl.calls.length;
  const again = await coverageOnlySweep(store, { fetchImpl, now: NOW + 21 * 3600_000 });
  assert.equal(again.coverage_checked, 1 + OWN, JSON.stringify(again));
  assert.ok(fetchImpl.calls.slice(before).includes(ICS_FEED_URL));
  const [d2] = await store.listCardDrafts();
  assert.equal(Date.parse(d2.draft.coverage.checked_at), NOW + 21 * 3600_000);
  assert.deepEqual(icsLanes(d2.draft.coverage), ['cisa_ics', 'claroty_team82', 'dragos', 'forescout', 'kaspersky_ics']);
});

/** A brief of P1s under the publish bar, each with a fix to act on: `kinds` in brief order, 'it' or 'ics'. */
async function briefWorld(kinds) {
  const w = await loopWorld({ selected: false, threat_actor: null, cves: ['CVE-2026-700300'], source_urls: ['https://a.example.test/0'], raw_iocs: { exposure: { fixed_in: '1.0' } },
    ...(kinds[0] === 'ics' ? {} : { title: 'Example mail gateway flaw exploited', summary: 'A mail appliance is exploited.', sector_relevance: ['all'] }) });
  kinds.slice(1).forEach((k, i) => {
    const n = i + 2;
    w.store._tables.stories.push({ ...w.hot, id: uuid(n), ordinal: n, cves: [`CVE-2026-70030${n}`], source_urls: [`https://a.example.test/${n}`], raw_iocs: { exposure: { fixed_in: `1.${n}` } },
      ...(k === 'ics' ? { title: `Example water utility PLCs reached from the internet (${n})`, summary: 'Attackers change setpoints on exposed PLCs at a water utility.', sector_relevance: ['ics'] }
        : { title: `Example mail gateway flaw exploited (${n})`, summary: 'A mail appliance is exploited.', sector_relevance: ['all'] }) });
  });
  const calls = installFakeLLM((user, n, req) => (req?.schemaName === 'card_draft_ics' ? { ...BASE, ics: ICS } : BASE));
  return { ...w, calls };
}
const carded = async (store) => (await store.listCardDrafts({ limit: 20 })).map((r) => Number(r.story_id.slice(0, 8))).sort();

test('day one: the brief\'s first control-system P1 gets a card beyond the first three; one slot, used only when the three hold none', async (t) => {
  t.after(() => { delete process.env.CARD_ICS_PER_DAY; delete process.env.CARD_P1_DAY_ONE; });
  // three IT P1s lead the brief; the fourth P1 is the first ICS one, the sixth another
  const a = await briefWorld(['it', 'it', 'it', 'ics', 'it', 'ics']);
  const d = await buildDigestData(a.store, a.run);
  assert.deepEqual([...dayOneIds(d)].sort(), [uuid(1), uuid(2), uuid(3), uuid(4)]); assert.deepEqual([...dayOneIds(d).icsSlot], [uuid(4)]);
  const c = await hypeSweep(a.store, { run: a.run, fetchImpl: a.fetchImpl, now: NOW, actions: false });
  assert.equal(c.published, 4, JSON.stringify(c)); assert.equal(c.day_one_capped, 2, 'the fifth P1 and the second ICS one wait for the publish bar');
  assert.deepEqual(await carded(a.store), [1, 2, 3, 4]);
  const ics = (await a.store.listCardDrafts({ limit: 20 })).find((r) => r.story_id === uuid(4));
  // its exposure block asks the industrial ports (the thread speaks of exposed PLCs and names no protocol); an IT card's never does
  const ex = ics.draft.coverage.exposure;
  assert.deepEqual(ex.protocols, ['enip', 'modbus', 's7', 'dnp3', 'bacnet']); assert.deepEqual(ex.items.filter((i) => i.kind === 'protocol').map((i) => i.query), ['port:44818', 'port:502', 'port:102', 'port:20000', 'port:47808']);
  assert.match(draftBody(ics), /<pre style="margin:4px 0">port:44818<\/pre>/);
  for (const r of (await a.store.listCardDrafts({ limit: 20 })).filter((x) => x.story_id !== uuid(4))) assert.ok(!(r.draft.coverage.exposure.items || []).some((i) => i.kind === 'protocol'), r.title);
  assert.ok(ics.draft.ics, 'drafted in the ICS shape'); assert.ok(ics.reasons.includes(ICS_SLOT_REASON) && ics.reasons.includes(P1_REASON), ics.reasons.join(' | '));
  assert.ok((await a.store.listCardDrafts({ limit: 20 })).filter((r) => r.story_id !== uuid(4)).every((r) => !r.reasons.includes(ICS_SLOT_REASON)));
  // later sweeps hand the slot to nobody else
  const c2 = await hypeSweep(a.store, { run: a.run, fetchImpl: a.fetchImpl, now: NOW + 3600_000, actions: false });
  assert.equal(c2.published, 0, JSON.stringify(c2)); assert.deepEqual(await carded(a.store), [1, 2, 3, 4]);
  // an ICS P1 already among the first three: the reader has an ICS card, no fourth draft
  const b = await briefWorld(['it', 'ics', 'it', 'ics', 'it']);
  const cb = await hypeSweep(b.store, { run: b.run, fetchImpl: b.fetchImpl, now: NOW, actions: false });
  assert.equal(cb.published, 3, JSON.stringify(cb)); assert.deepEqual(await carded(b.store), [1, 2, 3]);
  // two slots asked for
  process.env.CARD_ICS_PER_DAY = '2';
  const b2 = await briefWorld(['it', 'ics', 'it', 'ics', 'it']);
  await hypeSweep(b2.store, { run: b2.run, fetchImpl: b2.fetchImpl, now: NOW, actions: false });
  assert.deepEqual(await carded(b2.store), [1, 2, 3, 4]);
  // the rule off, and day-one cards off altogether
  process.env.CARD_ICS_PER_DAY = '0';
  const e = await briefWorld(['it', 'it', 'it', 'ics']);
  await hypeSweep(e.store, { run: e.run, fetchImpl: e.fetchImpl, now: NOW, actions: false });
  assert.deepEqual(await carded(e.store), [1, 2, 3]);
  delete process.env.CARD_ICS_PER_DAY; process.env.CARD_P1_DAY_ONE = '0';
  const f = await briefWorld(['it', 'it', 'it', 'ics']);
  await hypeSweep(f.store, { run: f.run, fetchImpl: f.fetchImpl, now: NOW, actions: false });
  assert.deepEqual(await carded(f.store), []);
  delete process.env.CARD_P1_DAY_ONE;
  // an ICS P1 with nothing to act on yet is not drafted (the same rule as any P1), and an older brief is not swept for it
  const g = await briefWorld(['it', 'it', 'it', 'ics']);
  Object.assign(g.store._tables.stories.find((x) => x.id === uuid(4)), { cves: [], raw_iocs: { exposure: null } });
  const cg = await hypeSweep(g.store, { run: g.run, fetchImpl: g.fetchImpl, now: NOW, actions: false });
  assert.deepEqual(await carded(g.store), [1, 2, 3]); assert.equal(cg.waiting, 1, JSON.stringify(cg));
  const h = await briefWorld(['it', 'it', 'it', 'ics']);
  h.run.started_at = '2026-11-18T11:30:00Z';
  await hypeSweep(h.store, { run: h.run, fetchImpl: h.fetchImpl, now: NOW + 3 * 86_400_000, actions: false });
  assert.deepEqual(await carded(h.store), [], 'day-one cards are for the brief of the day');
});

test('the card loop: a card drafted before the ICS shape existed gets the ICS sources at its next re-check; a card that is not ICS never does', async () => {
  // an ICS thread whose stored draft has no ics block (drafted by the earlier code)
  const a = await loopWorld();
  installFakeLLM(() => BASE);
  const id = (await a.store.insertCardDraft({ story_id: a.hot.id, thread_ids: [a.hot.id], title: BASE.title, score: 9, reasons: [], version: 1, status: 'draft', surfaced_at: '2026-11-18T12:00:00Z',
    draft: { ...BASE, cves: [CVE], coverage: { checked_at: '2026-11-17T12:00:00Z', cves: [CVE], lanes: [], summary: {}, exposure: null } } })).id;
  const r = await coverageOnlySweep(a.store, { fetchImpl: a.fetchImpl, now: NOW });
  assert.equal(r.coverage_checked, 1 + OWN, JSON.stringify(r));
  const d = await a.store.getCardDraft(id);
  assert.equal(d.draft.ics, undefined, 'a re-check never invents the block');
  assert.deepEqual(icsLanes(d.draft.coverage), ['cisa_ics', 'claroty_team82', 'dragos', 'forescout', 'kaspersky_ics']);
  // the same card about an office product
  const b = await loopWorld({ title: 'Example mail gateway flaw exploited', summary: 'A mail appliance is exploited.', sector_relevance: ['all'] });
  const id2 = (await b.store.insertCardDraft({ story_id: b.hot.id, thread_ids: [b.hot.id], title: BASE.title, score: 9, reasons: [], version: 1, status: 'draft', surfaced_at: '2026-11-18T12:00:00Z',
    draft: { ...BASE, title: 'Example mail gateway flaw exploited', cves: [CVE], coverage: { checked_at: '2026-11-17T12:00:00Z', cves: [CVE], lanes: [], summary: {}, exposure: null } } })).id;
  const r2 = await coverageOnlySweep(b.store, { fetchImpl: b.fetchImpl, now: NOW });
  assert.equal(r2.coverage_checked, 1 + OWN, JSON.stringify(r2));
  assert.deepEqual(icsLanes((await b.store.getCardDraft(id2)).draft.coverage), []);
  assert.ok(!b.fetchImpl.calls.includes(ICS_FEED_URL));
});

// ---- a card from before the ICS shape is re-drafted in it, once ---------------------------------------
const ICS_LANE = { id: 'cisa_ics', category: 'Government', name: 'CISA ICS advisory', status: 'nothing found', detail: 'x', url: '' };
/** An ICS story in an older brief with a published card drafted without the ics block, and today's brief about something else. */
async function olderCardWorld({ created = '2026-12-05T13:00:00Z', lanes = [ICS_LANE], status = 'promoted', fingerprint = JSON.stringify({ v: 2, facts: ['kev:' + CVE] }), draftOver = {} } = {}) {
  const w = await loopWorld();
  const now = Date.parse('2026-12-06T20:30:00Z');
  const head = await w.store.insertCardDraft({ story_id: w.hot.id, thread_ids: [w.hot.id], title: BASE.title, score: 9, reasons: ['KEV'], version: 1, status, promoted_slug: status === 'promoted' ? 'example-gateway-2026' : null,
    created_at: created, surfaced_at: created, fingerprint, cost_usd: 0.05,
    draft: { ...BASE, cves: [CVE], subscribers_mailed: '2026-12-05', coverage: { checked_at: new Date(now - 3600_000).toISOString(), cves: [CVE], lanes, summary: {}, exposure: null }, ...draftOver } });
  const brief = await w.store.insertBrief({ message_id: 'm2', brief_date: '2026-12-06', subject: 'brief', received_at: '2026-12-06T11:00:00Z' });
  const today = await w.store.insertRun({ brief_id: brief.id, stage: 'sent' });
  w.store._tables.stories.push({ id: uuid(9), run_id: today.id, ordinal: 1, status: 'extracted', title: 'An unrelated office story', summary: 'Nothing industrial.', priority: 3, selected: false, cves: [],
    threat_actor: null, sector_relevance: ['all'], attack_techniques: [], raw_iocs: { exposure: null }, source_urls: [], sources: [], guidance: [], behaviors: [], samples: [], newIocs: [], repeatIocs: [], updates_story_id: null });
  return { ...w, head, today, now };
}

/** Tests run with batching off (test/helpers.js); the re-draft goes only through batches, so these switch it on. */
const batchingOn = (t) => { const before = process.env.LLM_BATCH; delete process.env.LLM_BATCH; _resetBatchMode(); t.after(() => { process.env.LLM_BATCH = before; _resetBatchMode(); }); };

test('a published card about control systems from before the ICS shape is re-drafted in it once: batched, no subscriber mail, same address', async (t) => {
  batchingOn(t);
  const w = await olderCardWorld();
  const live = installFakeLLM(() => { throw new Error('no live call is expected'); });
  const batch = installFakeBatch(() => ({ ...BASE, ics: ICS, changes_since_prior: ['Re-drafted for an industrial operator.'] }));
  assert.ok(Date.parse(w.head.created_at) < Date.parse(ICS_SHAPE_SINCE));
  const c = await hypeSweep(w.store, { run: w.today, fetchImpl: w.fetchImpl, now: w.now });
  assert.equal(c.ics_reshaped, 1, JSON.stringify(c)); assert.equal(c.errors, 0, JSON.stringify(c));
  assert.equal(batch.submitted.length, 1);
  assert.ok(batch.submitted[0].custom_id.startsWith('card_draft_ics-'), 'asked with the ICS schema');
  assert.match(batch.submitted[0].params.system[0].text, /CISO of an industrial operator/);
  assert.match(batch.submitted[0].params.messages[0].content, /<prior_draft version="1">/);
  assert.match(batch.submitted[0].params.messages[0].content, /<changes>No new evidence\. This card is about control systems/);
  const [job] = await w.store.listJobs({ status: 'pending', kind: 'card_draft' });
  assert.equal(job.payload.existing_id, w.head.id); assert.equal(job.payload.ics_reshape, true); assert.deepEqual(job.payload.facts, []);
  const marked = await w.store.getCardDraft(w.head.id);
  assert.equal(marked.draft.ics_reshape.job, job.id); assert.equal(marked.status, 'promoted', 'the card stays up while the answer is awaited');
  assert.ok(out.discord.some((l) => l.includes('example-gateway-2026 is being re-drafted in the ICS shape')));
  // the same tick again, and the next: nothing more is asked
  await hypeSweep(w.store, { run: w.today, fetchImpl: w.fetchImpl, now: w.now + 60_000 });
  assert.equal(batch.submitted.length, 1);
  // the answer lands: version 2 under the same address, with the block; the old version superseded; nobody mailed
  const mails = out.emails.length;
  const landed = await collectJobs(w.store, { fetchImpl: w.fetchImpl, now: w.now + 3600_000 });
  assert.equal(landed.landed, 1, JSON.stringify(landed)); assert.equal(landed.failed, 0);
  const rows = await w.store.listCardDrafts({ limit: 10 });
  const v2 = rows.find((r) => r.version === 2); const v1 = rows.find((r) => r.version === 1);
  assert.equal(v2.status, 'promoted'); assert.equal(v2.promoted_slug, 'example-gateway-2026'); assert.equal(v2.supersedes, v1.id); assert.equal(v1.status, 'superseded');
  assert.equal(v2.draft.ics.consequence_possible, 'manipulation'); assert.equal(v2.draft.ics_reshape, undefined);
  assert.equal(v2.fingerprint, v1.fingerprint, 'the facts the card holds are carried over, so nothing reads as new later');
  assert.equal(v2.draft.subscribers_mailed, '2026-12-05', 'no subscriber mail for a change of shape');
  assert.ok(!out.emails.slice(mails).some((m) => /subscriber|unsubscribe/i.test(JSON.stringify(m))), 'only the owner hears of it');
  assert.ok(draftBody(v2, { published: true }).includes('<h3>How far along</h3>'));
  // and never again
  await hypeSweep(w.store, { run: w.today, fetchImpl: w.fetchImpl, now: w.now + 2 * 3600_000 });
  assert.equal(batch.submitted.length, 1);
  assert.equal(live.filter((x) => /^card_draft/.test(x.schemaName)).length, 0, 'no draft is ever asked live for this');
});

test('the one-time ICS re-draft leaves every other card alone, and a request that cannot be made is reported once, not retried', async (t) => {
  batchingOn(t);
  const quiet = async (over, why) => {
    _resetBatchMode();
    const w = await olderCardWorld(over);
    installFakeLLM(() => { throw new Error('no live call is expected'); });
    const batch = installFakeBatch(() => ({ ...BASE, ics: ICS }));
    const c = await hypeSweep(w.store, { run: w.today, fetchImpl: w.fetchImpl, now: w.now });
    assert.equal(batch.submitted.length, 0, why); assert.equal(c.ics_reshaped, undefined, why);
    assert.deepEqual((await w.store.getCardDraft(w.head.id)).draft.ics_reshape, over.draftOver?.ics_reshape, why);
  };
  await quiet({ lanes: [] }, 'a card whose coverage check did not find it to be ICS');
  await quiet({ created: '2026-12-06T19:30:00Z' }, 'a card drafted since the ICS shape exists');
  await quiet({ status: 'draft' }, 'a draft that is not published');
  await quiet({ fingerprint: null }, 'a card whose facts are not recorded yet');
  await quiet({ draftOver: { ics: ICS } }, 'a card that already has the block');
  await quiet({ draftOver: { ics_reshape: { at: '2026-12-06T20:00:00Z', error: 'x' } } }, 'a card already asked once');
  await quiet({ draftOver: { archived_on: '2026-12-04' } }, 'an archived card');
  // a vendor advisory about to be read, or read within the day, may revise the card by itself, in the ICS shape
  const adv = { url: 'https://cert.vendor.example.test/a-1.html', cve: CVE, by: 'x', known: false };
  const cov = (extra) => ({ checked_at: '2026-12-06T19:30:00Z', cves: [CVE], lanes: [ICS_LANE], summary: {}, exposure: null, ...extra });
  await quiet({ draftOver: { coverage: cov({ vendor_advisories: [adv] }) } }, 'a vendor advisory still waits to be read');
  await quiet({ draftOver: { coverage: cov({ vendor_advisories: [adv] }), vendor_read: { [adv.url]: { at: '2026-12-06T15:00:00Z', done: true, tries: 1 } } } }, 'a vendor advisory read within the day');
  process.env.LLM_BATCH = '0';
  try { await quiet({}, 'batching switched off: no live call is made for this'); } finally { delete process.env.LLM_BATCH; }
  {
    _resetBatchMode();
    const w2 = await olderCardWorld({ draftOver: { coverage: cov({ vendor_advisories: [adv] }), vendor_read: { [adv.url]: { at: '2026-12-05T15:00:00Z', done: true, tries: 1 } } } });
    installFakeLLM(() => { throw new Error('no live call is expected'); });
    const b2 = installFakeBatch(() => ({ ...BASE, ics: ICS }));
    await hypeSweep(w2.store, { run: w2.today, fetchImpl: w2.fetchImpl, now: w2.now });
    assert.equal(b2.submitted.length, 1, 'an advisory read more than a day ago no longer holds the re-draft back');
  }
  // the Batches API refuses the request: written on the card, said once, and the next sweep does not ask again
  _resetBatchMode();
  const w = await olderCardWorld();
  installFakeLLM(() => { throw new Error('no live call is expected'); });
  let asked = 0;
  _setBatchAPI({ async create() { asked++; throw new Error('overloaded'); }, async retrieve() { return {}; }, async results() { return []; }, async cancel() { return {}; } });
  const c = await hypeSweep(w.store, { run: w.today, fetchImpl: w.fetchImpl, now: w.now });
  assert.equal(asked, 1); assert.equal(c.ics_reshaped, undefined);
  const row = await w.store.getCardDraft(w.head.id);
  assert.match(row.draft.ics_reshape.error, /overloaded/); assert.equal(row.status, 'promoted');
  assert.equal(out.discord.filter((l) => l.includes('was not re-drafted in the ICS shape: overloaded')).length, 1);
  await hypeSweep(w.store, { run: w.today, fetchImpl: w.fetchImpl, now: w.now + 3600_000 });
  assert.equal(asked, 1);
});

/**
 * Briefs from before the ICS day-one slot: 1 Dec (an ICS P2 on a named group), 4 Dec (three IT P1s, then an
 * ICS P1 on the same group under another alias list, sharing an address with the first and never linked to
 * it), 6 Dec (the newest: the loop's own business), and 20 Nov (before the window). One subscriber.
 */
async function catchWorld() {
  const store = memoryStore();
  await store.insertSubscriber({ email: 'subscriber@example.test', token: 'b'.repeat(48), status: 'confirmed', requested_at: '2026-11-01T10:00:00Z' });
  const mk = async (date) => { const brief = await store.insertBrief({ message_id: `m-${date}`, brief_date: date, subject: 'brief', received_at: `${date}T11:00:00Z` }); return store.insertRun({ brief_id: brief.id, stage: 'sent', started_at: `${date}T11:30:00Z` }); };
  const old = await mk('2026-11-20'); const early = await mk('2026-12-01'); const mid = await mk('2026-12-04'); const latest = await mk('2026-12-06');
  const st = (n, run, over = {}) => ({ id: uuid(n), run_id: run.id, ordinal: n, status: 'extracted', title: `Example mail gateway flaw exploited (${n})`, summary: 'A mail appliance is exploited.', priority: 1, selected: false,
    cves: [`CVE-2026-7005${String(n).padStart(2, '0')}`], threat_actor: null, malware_family: null, sector_relevance: ['all'], attack_techniques: [], raw_iocs: { exposure: { fixed_in: `1.${n}` } }, source_urls: [`https://a.example.test/${n}`],
    sources: [], guidance: [], behaviors: [], samples: [], newIocs: [], repeatIocs: [], updates_story_id: null, created_at: `${String(run.started_at).slice(0, 10)}T12:00:00Z`, ...over });
  const ics = (n, run, over = {}) => st(n, run, { title: 'Example state-linked group targets exposed PLCs at water utilities', summary: 'Attackers change setpoints on exposed PLCs at water utilities.', sector_relevance: ['ics'],
    threat_actor: 'TGR-EX-1 (Example Av3ngers)', cves: [], raw_iocs: { exposure: null }, ...over });
  const t = store._tables;
  t.stories.push(ics(10, early, { priority: 2, title: 'Example Av3ngers reprogram PLCs at water utilities, researchers say', threat_actor: 'TGR-EX-1 (ExampleAv3ngers, Storm-0000)' }));
  // the 4 Dec brief's first story is over the publish bar on its own (KEV-listed that day, a primary source, three outlets) and has no card
  t.stories.push(st(1, mid, { selected: true, threat_actor: 'UNC0000', source_urls: ['https://www.cisa.gov/news-events/alerts/x', 'https://a.example.test/1', 'https://b.example.test/2'], raw_iocs: { exposure: { only_if: ['internet-exposed'], fixed_in: '1.1' } } }),
    st(2, mid), st(3, mid), ics(4, mid));
  t.stories.push(st(21, latest), st(22, latest), st(23, latest), ics(24, latest)); // the same group again, two days later
  t.stories.push(st(31, old), st(32, old), st(33, old), ics(34, old, { threat_actor: null }));
  t.iocs.push({ id: 'i1', type: 'ipv4', value: '203.0.113.7', value_norm: '203.0.113.7', context: 'C2' });
  t.story_iocs.push({ story_id: uuid(10), ioc_id: 'i1', role: 'new' }, { story_id: uuid(4), ioc_id: 'i1', role: 'repeat' }, { story_id: uuid(24), ioc_id: 'i1', role: 'repeat' }, { story_id: uuid(34), ioc_id: 'i1', role: 'new' });
  const fetchImpl = async (url) => (String(url).includes('cisa.gov/sites/default/files/feeds') ? new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-700501', dateAdded: '2026-12-04' }] }), { status: 200 }) : new Response('nope', { status: 404 }));
  const runs = () => store.listRecentSentRuns(30);
  return { store, old, early, mid, latest, fetchImpl, runs };
}
const CATCH_NOW = Date.parse('2026-12-07T15:00:00Z');
const icsAnswer = (user, n, req) => (req?.schemaName === 'card_draft_ics' ? { ...BASE, ics: ICS } : BASE);

test('ICS catch-up: a brief from before the slot gets its ICS card once, written from the thread it belongs to, and nobody is mailed', async () => {
  const w = await catchWorld();
  // a published card of another brief whose daily coverage check is due: the catch-up is not the sweep that makes it
  const other = await w.store.insertCardDraft({ story_id: uuid(31), thread_ids: [uuid(31)], title: 'Another card', score: 9, reasons: [], version: 1, status: 'promoted', promoted_slug: 'another-card-2026',
    created_at: '2026-11-20T13:00:00Z', surfaced_at: '2026-11-20T13:00:00Z', fingerprint: JSON.stringify({ v: 2, facts: ['fix:1.31'] }),
    draft: { ...BASE, cves: ['CVE-2026-700531'], subscribers_mailed: '2026-11-20', coverage: { checked_at: '2026-11-21T00:00:00Z', cves: ['CVE-2026-700531'], lanes: [], summary: {}, exposure: null } } });
  const calls = installFakeLLM(icsAnswer);
  assert.deepEqual(icsCatchUpDue(await w.runs(), w.latest.id).map((r) => r.id), [w.mid.id, w.early.id], 'newest first; not the newest run, not a run before the window');
  const r1 = await icsCatchUp(w.store, await w.runs(), { latestId: w.latest.id, fetchImpl: w.fetchImpl, now: CATCH_NOW });
  assert.deepEqual([r1.outcome, r1.done, r1.story_id, r1.linked_to, r1.left], ['card published', true, uuid(4), uuid(10), 1], JSON.stringify(r1));
  // linked to the story it continues (same group under another alias list, a shared address), so the card has both
  assert.equal((await w.store.getStory(uuid(4))).updates_story_id, uuid(10));
  const cards = (await w.store.listCardDrafts({ limit: 20 })).filter((x) => x.id !== other.id);
  assert.equal(cards.length, 1, 'the brief\'s other stories are not swept, not even one over the publish bar');
  assert.equal((await w.store.getCardDraft(other.id)).draft.coverage.checked_at, '2026-11-21T00:00:00Z', 'no coverage sweep rides on the catch-up');
  const [card] = cards;
  assert.deepEqual([card.story_id, card.status, card.thread_ids], [uuid(4), 'promoted', [uuid(10), uuid(4)]]);
  assert.ok(card.promoted_slug && card.draft.ics);
  for (const reason of [P1_REASON, ICS_SLOT_REASON, ICS_CATCHUP_REASON]) assert.ok(card.reasons.includes(reason), reason);
  const drafts = calls.filter((x) => /^card_draft/.test(x.schemaName));
  assert.equal(drafts.length, 1); assert.equal(drafts[0].schemaName, 'card_draft_ics');
  assert.match(drafts[0].messages[0].content, /Example Av3ngers reprogram PLCs at water utilities, researchers say/);
  // published and said on Discord; no mail to the subscriber or to the owner, and no mail day recorded
  assert.deepEqual(out.emails, []); assert.equal(card.draft.subscribers_mailed, undefined);
  assert.ok(out.discord.some((l) => l.startsWith('Cutsign ▣ AI verdict card published')));
  assert.ok(out.discord.includes('Cutsign ▣ ICS catch-up, brief 2026-12-04: "Example state-linked group targets exposed PLCs at water utilities" — card published; linked to the earlier story it continues'), out.discord.join('\n'));
  assert.equal((await w.store.getRun(w.mid.id)).counts.ics_catchup.done, true);
  // the next tick: the 1 Dec brief has no ICS P1 past its first P1s; settled without a line or a call
  const lines = out.discord.length;
  const r2 = await icsCatchUp(w.store, await w.runs(), { latestId: w.latest.id, fetchImpl: w.fetchImpl, now: CATCH_NOW + 3600_000 });
  assert.deepEqual([r2.run_id, r2.outcome, r2.done, r2.left], [w.early.id, 'no ICS P1 past the first P1s', true, 0]);
  assert.equal(out.discord.length, lines); assert.equal(calls.filter((x) => /^card_draft/.test(x.schemaName)).length, 1);
  // nothing is owed after that: no read, no call, and the newest run and the old one were never touched
  assert.equal(await icsCatchUp(w.store, await w.runs(), { latestId: w.latest.id, fetchImpl: w.fetchImpl, now: CATCH_NOW + 7200_000 }), null);
  assert.equal((await w.store.listCardDrafts({ limit: 20 })).length, 2);
  assert.equal((await w.store.getStory(uuid(24))).updates_story_id, null); assert.equal((await w.store.getRun(w.latest.id)).counts?.ics_catchup, undefined);
  // the card is a card like any other afterwards: the loop for its run leaves it as it is
  await hypeSweep(w.store, { run: w.mid, fetchImpl: w.fetchImpl, now: CATCH_NOW + 3 * 3600_000, actions: false });
  assert.deepEqual((await w.store.listCardDrafts({ storyIds: [uuid(4)], limit: 5 })).map((x) => [x.version, x.status]), [[1, 'promoted']]);
});

test('ICS catch-up, batched: the request says nobody is to be mailed, and the card that lands mails nobody', async (t) => {
  batchingOn(t);
  const w = await catchWorld();
  installFakeLLM(() => { throw new Error('no live call is expected'); });
  const batch = installFakeBatch(() => ({ ...BASE, ics: ICS }));
  const r1 = await icsCatchUp(w.store, await w.runs(), { latestId: w.latest.id, fetchImpl: w.fetchImpl, now: CATCH_NOW });
  assert.deepEqual([r1.outcome, r1.done], ['draft submitted (batched; published when it lands)', true], JSON.stringify(r1));
  assert.equal(batch.submitted.length, 1);
  const [job] = await w.store.listJobs({ status: 'pending', kind: 'card_draft' });
  assert.deepEqual([job.story_id, job.payload.quiet, job.payload.thread_ids], [uuid(4), true, [uuid(10), uuid(4)]]);
  assert.ok(job.payload.reasons.includes(ICS_CATCHUP_REASON));
  const landed = await collectJobs(w.store, { fetchImpl: w.fetchImpl, now: CATCH_NOW + 3600_000 });
  assert.equal(landed.landed, 1, JSON.stringify(landed));
  const cards = await w.store.listCardDrafts({ limit: 20 });
  assert.equal(cards.length, 1); const [card] = cards;
  assert.deepEqual([card.story_id, card.status], [uuid(4), 'promoted']); assert.ok(card.draft.ics);
  assert.deepEqual(out.emails, []);
});

test('ICS catch-up: a tick out of time tries again, three times at most; the switches turn it off; outside its window it owes nothing', async (t) => {
  t.after(() => { delete process.env.ICS_CATCHUP; delete process.env.CARD_ICS_PER_DAY; });
  const w = await catchWorld();
  const calls = installFakeLLM(icsAnswer);
  for (let n = 1; n <= ICS_CATCHUP.tries; n++) {
    const r = await icsCatchUp(w.store, await w.runs(), { latestId: w.latest.id, fetchImpl: w.fetchImpl, now: CATCH_NOW + n * 3600_000, deadline: Date.now() });
    assert.deepEqual([r.run_id, r.tries, r.done], [w.mid.id, n, n === ICS_CATCHUP.tries], JSON.stringify(r));
  }
  assert.equal(calls.filter((x) => /^card_draft/.test(x.schemaName)).length, 0);
  assert.ok(out.discord.at(-1).endsWith('the tick ran out of time before the draft; linked to the earlier story it continues; given up after three tries') || out.discord.at(-1).endsWith('the tick ran out of time before the draft; given up after three tries'), out.discord.at(-1));
  assert.deepEqual(icsCatchUpDue(await w.runs(), w.latest.id).map((r) => r.id), [w.early.id]);
  // switches
  const v = await catchWorld();
  process.env.ICS_CATCHUP = '0';
  assert.deepEqual(icsCatchUpDue(await v.runs(), v.latest.id), []); assert.equal(await icsCatchUp(v.store, await v.runs(), { latestId: v.latest.id, fetchImpl: v.fetchImpl, now: CATCH_NOW }), null);
  delete process.env.ICS_CATCHUP; process.env.CARD_ICS_PER_DAY = '0';
  assert.deepEqual(icsCatchUpDue(await v.runs(), v.latest.id), []);
  delete process.env.CARD_ICS_PER_DAY;
  // the window: a run sent on or after its end is the loop's own, a dry or unfinished run is never taken
  const mkRun = (over) => ({ id: 'x', stage: 'sent', dry: false, started_at: '2026-12-04T11:30:00Z', counts: {}, ...over });
  assert.equal(icsCatchUpDue([mkRun()], null).length, 1);
  for (const over of [{ started_at: ICS_CATCHUP.before }, { started_at: '2026-11-28T23:59:00Z' }, { dry: true }, { stage: 'rendered' }, { counts: { ics_catchup: { done: true } } }]) assert.equal(icsCatchUpDue([mkRun(over)], null).length, 0, JSON.stringify(over));
  assert.equal(icsCatchUpDue([mkRun()], 'x').length, 0, 'the newest run');
  assert.deepEqual(icsCatchUpDue([mkRun({ id: 'first' }), mkRun({ id: 'resent', started_at: '2026-12-04T16:00:00Z' }), mkRun({ id: 'next', started_at: '2026-12-05T11:30:00Z' })], null).map((r) => r.id), ['next', 'resent'], 'a brief sent twice in a day: its newest run only');
});
