// The ICS / OT tag (lib/ics.js), the ATT&CK for ICS matrix (lib/attack.js) and the ICS tab (lib/icsview.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isValidTechnique, isIcsTechnique, techniqueName, ATTACK_ICS_VERSION } from '../lib/attack.js';
import { invalidTechniques, scrubTechniques } from '../lib/extract.js';
import { ICS_TAG, withIcsTag, icsSignals, isIcsStory, ICS_PREFILTER, icsFilters, passesIcsPrefilter } from '../lib/ics.js';
import { icsReport, icsBody, icsJson } from '../lib/icsview.js';
import { memoryStore } from '../lib/store-memory.js';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const mirror = JSON.parse(read('../lib/attack-ids.json'));

test('the ATT&CK mirror holds the ICS matrix beside Enterprise, and the two share no ID', () => {
  const ics = Object.keys(mirror.ics.techniques);
  assert.ok(ics.length >= 80, `ICS techniques: ${ics.length}`);
  assert.ok(ATTACK_ICS_VERSION);
  assert.deepEqual(ics.filter((id) => Object.hasOwn(mirror.techniques, id)), []);
  for (const [id, name] of [['T0883', 'Internet Accessible Device'], ['T0831', 'Manipulation of Control'], ['T0829', 'Loss of View']]) {
    assert.ok(isValidTechnique(id)); assert.ok(isIcsTechnique(id)); assert.equal(techniqueName(id), name);
  }
  assert.ok(isIcsTechnique(' t0883 '), 'case and spacing are forgiven, as for Enterprise IDs');
  assert.ok(isValidTechnique('T1190')); assert.ok(!isIcsTechnique('T1190')); assert.equal(techniqueName('T1190'), mirror.techniques.T1190);
  for (const bad of ['T0999', 'T9999', 'T0883.001', '', null]) assert.ok(!isValidTechnique(bad), String(bad));
});

test('extraction keeps a control-system technique and still drops an ID in neither matrix', () => {
  const d = { story: { attack_techniques: ['t0831', 'T1190', 'T0999'] }, behaviors: [{ attack_technique: 'T0829' }, { attack_technique: 'T0999' }], detection_guidance: [{ attack_technique: 'T0883' }], evidence_samples: [{ attack_technique: null }] };
  assert.deepEqual(invalidTechniques(d), ['T0999']);
  scrubTechniques(d);
  assert.deepEqual(d.story.attack_techniques, ['T0831', 'T1190']);
  assert.deepEqual(d.behaviors.map((b) => b.attack_technique), ['T0829', null]);
  assert.equal(d.detection_guidance[0].attack_technique, 'T0883');
  const retry = read('../lib/extract.js');
  assert.ok(retry.includes('in the Enterprise or ICS matrix'), 'the retry message no longer tells the model only Enterprise IDs exist');
});

test('the stored tag is one word: variants and ICS techniques add `ics`, nothing else does', () => {
  assert.deepEqual(withIcsTag(['energy', 'OT'], []), ['energy', 'OT', ICS_TAG]);
  assert.deepEqual(withIcsTag(['industrial control systems'], []), ['industrial control systems', ICS_TAG]);
  assert.deepEqual(withIcsTag(['financial'], ['T1190', 'T0831']), ['financial', ICS_TAG]);
  assert.deepEqual(withIcsTag(['ics', 'energy'], ['T0831']), ['ics', 'energy'], 'never added twice');
  assert.deepEqual(withIcsTag(['financial', 'all'], ['T1190']), ['financial', 'all']);
  assert.deepEqual(withIcsTag(['robotics', 'logistics'], []), ['robotics', 'logistics'], 'a tag that merely contains "ot" or "ics" is not the tag');
  assert.deepEqual(withIcsTag(undefined, undefined), []);
  const pipeline = read('../lib/pipeline.js');
  assert.ok(pipeline.includes('sector_relevance: withPqcTag(withIcsTag(d.story.sector_relevance, d.story.attack_techniques))'), 'a fresh extraction is stored through withIcsTag (and the PQC tag\'s twin, test/pqc.test.js)');
});

// invented stories in the shapes the corpus holds
const YES = [
  ['Campaign targets internet-exposed PLCs at water and energy organizations', 'Operators changed setpoints through the HMI on exposed devices.'],
  ['Critical CODESYS runtime flaw allows unauthenticated code execution', 'No exploitation known.'],
  ['Research reports consumer devices observed on OT and healthcare networks', ''],
  ['ICS Patch Tuesday: several vendors publish advisories', ''],
  ['Attacks force exposed refrigeration controllers into defrost cycles', 'Agencies say to isolate the devices.'],
  ['Ransomware hits a port operator and a pipeline company', 'Intrusion method unconfirmed.'],
  ['Vendor patches flaw in a gateway', 'The advisory ICSA-26-300-01 covers the fix.'],
  ['Siemens SIMATIC gateway flaw exploited to plant a backdoor', ''],
  ['Unpatched Danfoss store controllers allow remote takeover', ''],
  ['New technique set covers water-utility campaigns', ''],
  ['Researchers find many industrial serial gateways lack authentication', ''],
  ['Group defaces website of an electricity network operator; grid not affected', ''],
];
const NO = [
  ['Ivanti Connect Secure zero-days chained in attacks', 'Hunters should look for anomalous ICS behavior and log tampering.'],
  ['Group exploits Log4Shell on vCenter to reach a code-signing server', 'Kaspersky ICS CERT documented the intrusion.'],
  ['Phishing lure delivers stealer through an ICS file attached to a calendar invite', ''],
  ['Retailer Example PLC discloses breach of customer data', 'Attackers accessed a domain controller.'],
  ['Siemens Software Center DLL sideloading flaw exploited in ClickFix attacks', ''],
  ['Analytics platform breach exposes records; attackers got root on hotfix servers', 'Security metrics and topics for the board.'],
  ['Ransomware hits 600 critical infrastructure organizations', ''],
  ['Device code phishing campaign targets manufacturing and healthcare organizations', ''],
  ['Switch zero-day exploited against a thousand devices; firmware fix ineffective', ''],
];

test('the wording rule tags control-system stories and says why; look-alikes are left alone', () => {
  for (const [title, summary] of YES) assert.ok(isIcsStory({ title, summary }), `should tag: ${title}`);
  for (const [title, summary] of NO) assert.deepEqual(icsSignals({ title, summary }), [], `should not tag: ${title}`);
  assert.deepEqual(icsSignals({ title: YES[2][0], summary: '' }), ['OT']);
  assert.deepEqual(icsSignals({ title: YES[7][0], summary: '' }), ['industrial vendor', 'SIMATIC'], 'two weaker hints together');
  assert.deepEqual(icsSignals({ title: 'Siemens discloses breach of an HR system', summary: '' }), [], 'one weaker hint alone is not enough');
  // the tag and an ICS technique count on their own, and come first
  assert.deepEqual(icsSignals({ title: 'Operator reports intrusion', summary: '', sector_relevance: ['energy', 'ics'] }), ['tagged at extraction']);
  assert.deepEqual(icsSignals({ title: 'Operator reports intrusion', summary: '', attack_techniques: ['T1190', 't0831', 'T0831'] }), ['ATT&CK for ICS T0831']);
  assert.deepEqual(icsSignals({}), []);
});

test('what the database is asked for lets through every story the rule would tag', () => {
  for (const [title, summary] of YES) assert.ok(passesIcsPrefilter({ title, summary }), `prefilter misses: ${title}`);
  assert.ok(passesIcsPrefilter({ title: 'Operator reports intrusion', summary: '', sector_relevance: ['ics'] }));
  assert.ok(!passesIcsPrefilter({ title: 'Bank discloses breach', summary: 'Customer data exposed.' }));
  // the filter strings: the grammar the site search already uses, in short pieces
  for (const t of ICS_PREFILTER) { assert.equal(t, t.toLowerCase()); assert.ok(!/[,()."\\:%_*]/.test(t), `reserved character in "${t}"`); assert.ok(t.length >= 3, t); }
  const filters = icsFilters();
  assert.ok(filters.length >= 2 && filters.every((f) => f.length <= 1500));
  assert.ok(filters[0].startsWith(`sector_relevance.cs.{${ICS_TAG}},title.ilike.ics %,summary.ilike.ics %,title.ilike.ot %,summary.ilike.ot %,`), 'the tag, then an acronym opening the text');
  assert.ok(passesIcsPrefilter({ title: 'OT networks see consumer devices', summary: '' }) && !passesIcsPrefilter({ title: 'Robotics topics', summary: 'Analytics ot' }));
  const all = filters.join(',');
  for (const t of ICS_PREFILTER) { assert.ok(all.includes(`title.ilike.%${t}%`)); assert.ok(all.includes(`summary.ilike.%${t}%`)); }
  const db = read('../lib/db.js');
  assert.ok(db.includes('icsFilters()') && db.includes('.or(f)'), 'the database read uses those filters');
});

function seeded() {
  const store = memoryStore();
  const t = store._tables;
  const brief = (id, date) => t.briefs.push({ id, status: 'accepted', brief_date: date, received_at: `${date}T12:00:00Z` });
  const run = (id, briefId, extra = {}) => t.runs.push({ id, brief_id: briefId, stage: 'sent', dry: false, started_at: '2026-11-01T12:00:00Z', ...extra });
  const story = (id, runId, title, extra = {}) => t.stories.push({ id, run_id: runId, status: 'extracted', title, summary: '', priority: 3, selected: false, cves: [], attack_techniques: [], sector_relevance: [], created_at: '2026-11-01T12:00:00Z', ...extra });
  brief('b1', '2026-11-01'); brief('b2', '2026-11-03'); brief('b3', '2026-11-03'); brief('b4', '2026-11-04');
  run('r1', 'b1'); run('r2', 'b2', { started_at: '2026-11-03T10:00:00Z' }); run('r3', 'b3', { started_at: '2026-11-03T12:00:00Z' }); run('r-dry', 'b4', { dry: true });
  story('aaaaaaaa-0001', 'r1', 'Attacks force exposed refrigeration controllers into defrost cycles', { priority: 1, selected: true, cves: ['CVE-2026-700010'], severity: 'Critical' });
  story('aaaaaaaa-0002', 'r1', 'Bank discloses breach', { summary: 'Customer data exposed.' });
  story('aaaaaaaa-0003', 'r1', 'Analytics platform breach; attackers got root on hotfix servers');            // passes no filter
  story('aaaaaaaa-0004', 'r2', 'Research reports consumer devices observed on OT networks');                   // an older run of 11-03
  story('aaaaaaaa-0005', 'r3', 'Research reports consumer devices observed on OT networks', { priority: 2 });  // the newest run of 11-03
  story('aaaaaaaa-0006', 'r3', 'Operator reports intrusion', { attack_techniques: ['T1190', 'T0831'], sector_relevance: ['energy', 'ics'], updates_story_id: 'aaaaaaaa-0001' });
  story('aaaaaaaa-0007', 'r-dry', 'Campaign targets internet-exposed PLCs at water organizations');
  story('aaaaaaaa-0008', 'r3', 'Retailer Example PLC discloses breach of customer data');                      // passes the filter, not the rule
  story('aaaaaaaa-0009', 'r1', 'Vendor patches SCADA flaw', { status: 'failed' });
  t.story_iocs.push({ story_id: 'aaaaaaaa-0001', ioc_id: 'i1' }, { story_id: 'aaaaaaaa-0001', ioc_id: 'i2' });
  return store;
}

test('the ICS tab lists tagged stories from sent runs, newest first, each with why and where it lives', async () => {
  const rows = await seeded().listIcsStories();
  assert.deepEqual(rows.map((r) => r.id).sort(), ['aaaaaaaa-0001', 'aaaaaaaa-0005', 'aaaaaaaa-0006', 'aaaaaaaa-0008'],
    'no dry run, no failed story, no older run of a date, nothing the filter rejects');
  const report = icsReport(rows);
  assert.deepEqual(report.stories.map((s) => s.id), ['aaaaaaaa-0005', 'aaaaaaaa-0006', 'aaaaaaaa-0001'], 'newest brief first, then priority');
  assert.deepEqual(report.totals, { stories: 3, p1: 1, p2: 1, p3: 1, with_ics_techniques: 1, candidates: 4 });
  assert.equal(report.first, '2026-11-01'); assert.equal(report.last, '2026-11-03');
  assert.deepEqual(report.stories[1].ics_techniques, [{ id: 'T0831', name: 'Manipulation of Control', url: 'https://attack.mitre.org/techniques/T0831/' }]);

  const html = icsBody(report, { chipsFor: (s) => (s.id === 'aaaaaaaa-0001' ? '<a class="c" href="/cards/example">Verdict card</a>' : '') });
  assert.ok(html.includes('3 stories · 2026-11-01 to 2026-11-03 · 1 P1 · 1 P2 · 1 P3 · 1 with ATT&amp;CK for ICS techniques'));
  assert.ok(html.includes('href="/?d=2026-11-01&view=analyst#s-aaaaaaaa">brief 2026-11-01</a>'));
  assert.ok(html.includes('href="/?d=2026-11-01&view=ciso#s-aaaaaaaa">CISO card</a>'));
  assert.ok(html.includes('IoC card (2)') && html.includes('href="/cards/example">Verdict card</a>') && html.includes('CVE-2026-700010'));
  assert.ok(html.includes('Tagged for: refrigeration controller, controller'));
  assert.ok(html.includes('Tagged for: tagged at extraction, ATT&amp;CK for ICS T0831'));
  assert.ok(html.includes('<a href="https://attack.mitre.org/techniques/T0831/">T0831 Manipulation of Control</a>'));
  assert.ok(!html.includes('Retailer Example') && !html.includes('Bank discloses'));
  assert.ok(html.includes('it is not a feed of every ICS advisory'), 'the page says what it does not cover');
  assert.ok(icsBody(icsReport([])).includes('No stored story is tagged ICS / OT yet.'));

  const j = icsJson(report, { base: 'https://example.test' });
  assert.equal(j.kind, 'cutsign.ics'); assert.equal(j.stories.length, 3);
  const s = j.stories[1];
  assert.deepEqual([s.id, s.brief_date, s.priority, s.tagged_for, s.attack_ics, s.attack_enterprise, s.updates_story_id, s.url],
    ['aaaaaaaa-0006', '2026-11-03', 3, ['tagged at extraction', 'ATT&CK for ICS T0831'], [{ id: 'T0831', name: 'Manipulation of Control' }], ['T1190'], 'aaaaaaaa-0001', 'https://example.test/?d=2026-11-03&view=analyst#s-aaaaaaaa']);
});

test('the page serves the tab, links it from every tab strip, and marks tagged stories', () => {
  const page = read('../api/page.js');
  assert.ok(page.includes("if (req.query.view === 'ics') {") && page.includes('icsReport(await store.listIcsStories())') && page.includes('icsJson(report)'));
  const actors = page.split('<a href="/?view=actors">Actors</a>').length - 1;
  assert.ok(actors >= 8);
  assert.equal(page.split('<a href="/?view=actors">Actors</a><a href="/?view=ics">ICS</a>').length - 1, actors - 1, 'every strip that links Actors links ICS next to it (the ICS tab\'s own strip shows it as current)');
  assert.ok(page.includes('<span>Actors</span><a href="/?view=ics">ICS</a>') && page.includes('<a href="/?view=actors">Actors</a><span>ICS</span>'));
  assert.equal(page.split("(isIcsStory(s) ? ICS_CHIP : '')").length - 1, 2, 'the chip on search results and on the day\'s CISO cards');
  assert.ok(page.includes('ics: isIcsStory(s),'), 'the agent JSON says which stories are tagged');
  assert.ok(!page.includes("FULL_CARD_VIEWS = new Set(['card', 'cards', 'exposure', 'actions', 'ics'"), 'the tab links cards; it does not read them in full');
  const rewrites = JSON.parse(read('../vercel.json')).rewrites;
  assert.equal(rewrites.find((r) => r.source === '/ics')?.destination, '/api/page?view=ics');
});

test('the extraction prompt asks for the tag and for ICS techniques only on the control-system side, with IDs that exist', () => {
  const prompt = read('../prompts/extract.system.md');
  assert.ok(prompt.includes('Add `ics` when the story concerns industrial control systems or operational technology'));
  assert.ok(prompt.includes('Never use an ICS ID for ordinary IT activity at an industrial company.'));
  const ids = [...prompt.matchAll(/`(T0\d{3})`/g)].map((m) => m[1]);
  assert.ok(ids.length >= 3);
  for (const id of ids) assert.ok(isIcsTechnique(id), id);
});
