// The ICS shape of an AI verdict card (lib/carddraft.js) and its coverage lanes (lib/coverage.js).
import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  SYSTEM_PROMPT, ICS_PROMPT, DraftSchema, IcsDraftSchema, ICS_LADDER, ICS_REACH, ICS_CHECKS, ICS_OPERATIONS_NOTE, ICS_ACTIVE_CHECK_NOTE,
  isIcsThread, draftRequest, finishDraftAnswer, draftBody, scrub,
} from '../lib/carddraft.js';
import { checkCoverage } from '../lib/coverage.js';
import { ICS_FEED_URL } from '../lib/icsfeed.js';
import { isIcsTechnique, techniqueName } from '../lib/attack.js';
import { installFakeLLM, captureOutputs, readFixture } from './helpers.js';
import { memoryStore } from '../lib/store-memory.js';
import { hypeSweep, coverageOnlySweep } from '../lib/hype.js';

beforeEach(() => { captureOutputs(); });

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
  assert.equal(again.coverage_checked, 1, JSON.stringify(again));
  assert.ok(fetchImpl.calls.slice(before).includes(ICS_FEED_URL));
  const [d2] = await store.listCardDrafts();
  assert.equal(Date.parse(d2.draft.coverage.checked_at), NOW + 21 * 3600_000);
  assert.deepEqual(icsLanes(d2.draft.coverage), ['cisa_ics', 'claroty_team82', 'dragos', 'forescout', 'kaspersky_ics']);
});

test('the card loop: a card drafted before the ICS shape existed gets the ICS sources at its next re-check; a card that is not ICS never does', async () => {
  // an ICS thread whose stored draft has no ics block (drafted by the earlier code)
  const a = await loopWorld();
  installFakeLLM(() => BASE);
  const id = (await a.store.insertCardDraft({ story_id: a.hot.id, thread_ids: [a.hot.id], title: BASE.title, score: 9, reasons: [], version: 1, status: 'draft', surfaced_at: '2026-11-18T12:00:00Z',
    draft: { ...BASE, cves: [CVE], coverage: { checked_at: '2026-11-17T12:00:00Z', cves: [CVE], lanes: [], summary: {}, exposure: null } } })).id;
  const r = await coverageOnlySweep(a.store, { fetchImpl: a.fetchImpl, now: NOW });
  assert.equal(r.coverage_checked, 1, JSON.stringify(r));
  const d = await a.store.getCardDraft(id);
  assert.equal(d.draft.ics, undefined, 'a re-check never invents the block');
  assert.deepEqual(icsLanes(d.draft.coverage), ['cisa_ics', 'claroty_team82', 'dragos', 'forescout', 'kaspersky_ics']);
  // the same card about an office product
  const b = await loopWorld({ title: 'Example mail gateway flaw exploited', summary: 'A mail appliance is exploited.', sector_relevance: ['all'] });
  const id2 = (await b.store.insertCardDraft({ story_id: b.hot.id, thread_ids: [b.hot.id], title: BASE.title, score: 9, reasons: [], version: 1, status: 'draft', surfaced_at: '2026-11-18T12:00:00Z',
    draft: { ...BASE, title: 'Example mail gateway flaw exploited', cves: [CVE], coverage: { checked_at: '2026-11-17T12:00:00Z', cves: [CVE], lanes: [], summary: {}, exposure: null } } })).id;
  const r2 = await coverageOnlySweep(b.store, { fetchImpl: b.fetchImpl, now: NOW });
  assert.equal(r2.coverage_checked, 1, JSON.stringify(r2));
  assert.deepEqual(icsLanes((await b.store.getCardDraft(id2)).draft.coverage), []);
  assert.ok(!b.fetchImpl.calls.includes(ICS_FEED_URL));
});
