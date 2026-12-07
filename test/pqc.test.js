// The PQC tag and tab: which stories are about the cryptography transition (lib/pqc.js), and the
// tracker drawn from them (lib/pqcview.js): dates ahead, kinds, and the status each story states.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { PQC_TAG, withPqcTag, pqcSignals, isPqcStory, PQC_PREFILTER, pqcFilters, passesPqcPrefilter } from '../lib/pqc.js';
import { pqcKind, pqcStatus, datesIn, pqcDeadlines, pqcReport, pqcJson, pqcBody, KINDS, PQC_NOTE } from '../lib/pqcview.js';
import { cleanLocation, viewOf } from '../lib/sitelog.js';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');

test('the stored tag is one word: variants add `pqc`, nothing else does', () => {
  assert.deepEqual(withPqcTag(['government', 'post-quantum']), ['government', 'post-quantum', PQC_TAG]);
  assert.deepEqual(withPqcTag(['PQC']), ['PQC', PQC_TAG]);
  assert.deepEqual(withPqcTag(['Post-Quantum Cryptography', 'all']), ['Post-Quantum Cryptography', 'all', PQC_TAG]);
  assert.deepEqual(withPqcTag(['pqc', 'post quantum']), ['pqc', 'post quantum'], 'never added twice');
  assert.deepEqual(withPqcTag(['financial', 'crypto', 'cryptocurrency', 'quantum computing vendors']), ['financial', 'crypto', 'cryptocurrency', 'quantum computing vendors']);
  assert.deepEqual(withPqcTag(undefined), []);
  assert.ok(read('../lib/pipeline.js').includes('sector_relevance: withPqcTag(withIcsTag('), 'a fresh extraction is stored through withPqcTag');
});

// invented stories in the shapes the corpus holds: [title, summary, a reason the rule must give, kind]
const YES = [
  ['Agencies publish vendor questions for post-quantum cryptography readiness', 'CISA and the NSA released joint guidance with questions to assess supplier readiness. No threat actor activity is described.', 'post-quantum', 'guidance'],
  ['Lab publishes theoretical quantum attack on ML-KEM and ML-DSA; cryptographers call it impractical', 'A review group judged the attack impractical and urged continued migration.', 'post-quantum standard', 'research'],
  ['Browser to distrust CA chains with ECDSA P-256 CA keys from March 15, 2027; no practical P-256 attack established', 'The browser will stop trusting chains that contain a CA key using P-256.', 'algorithm deprecation', 'platform'],
  ['Research reduces cost of attacking legacy 1024-bit RSA keys; no exploitation reported', 'Cryptographers report a cheaper signature forgery. The keys were not factored.', 'attack on RSA', 'research'],
  ['AI labs confirm undisclosed cryptographic weaknesses', 'Two labs said they found mathematical weaknesses in existing cryptography, without identifying the affected algorithms.', 'cryptographic weakness', 'research'],
  ['Explainer on harvest-now-decrypt-later risk', 'Contributors state there is no public evidence of it at scale.', 'harvest now decrypt later', 'analysis'],
  ['Migration stalled by lack of cryptographic inventories', 'An analysis argues most organizations cannot plan without one.', 'cryptographic inventory', 'analysis'],
  ['Server release ships hybrid TLS by default', 'Defaults include ML-KEM hybrid key exchange.', 'post-quantum standard', 'platform'],
  ['NCSC confirms new threat to in-use encryption algorithms', 'The agency declined to name them and said the finding is separate from the quantum attack research. No immediate threat was stated.', 'quantum threat', 'guidance'],
  ['Library maintainers will deprecate RSA key transport in the next release', 'The project said the cipher suites are retired on the same date.', 'algorithm deprecation', 'platform'],
  ['Standards body finalises timeline', 'RSA and ECDSA are disallowed after the transition, the cryptographers on the panel said.', 'algorithm deprecation', 'other'],
  ['Operators urged to prepare', 'The note covers CNSA suites and crypto-agility planning.', 'crypto-agility', 'other'],
  ['Espionage group adopts ML-KEM-1024 to protect backdoor delivery', 'The loader derives shared keys from ML-KEM public keys to decrypt the backdoor payload.', 'post-quantum standard', 'adversary'],
];
// look-alikes the rule must leave alone
const NO = [
  ['Quantum Systems confirms cyberattack disrupting drone operations', 'The drone maker did not attribute the attack.'],
  ['Attackers target a Temenos Quantum Fabric deployment', 'Anonymous-token exchange was abused.'],
  ['Control Center hard-coded cryptographic key flaw allows forged admin tokens', 'An unauthenticated attacker can forge an authentication token.'],
  ['New ransomware encrypts files with RSA-4096 and ChaCha20', 'The encryption algorithm choice and the public-key handling mirror earlier families; cryptographers found no flaw.'],
  ['Stealer uses ECDH over P-256 to protect C2 traffic', 'The key exchange hides the stolen data in transit.'],
  ['Exchange halts withdrawals after crypto theft', 'About $46M in cryptocurrency was moved out.'],
  ['Cryptominer hides on exposed job agents', 'The miner fakes GPU readings.'],
  ['Intelligence chief warns of AI risk to the cryptography underpinning the economy', 'A policy speech with no technical detail.'],
  ['Highlights from RSA Conference', 'Vendors showed agent security products; RSA Security announced a new token.'],
  ['TLS 1.2 client flaw lets a man in the middle impersonate servers', 'Patches are available.'],
  ['Startup raises funding for quantum computing hardware', 'The round values the company at $2B.'],
  ['Cryptography panel draws a crowd at RSA Conference', 'Vendors showed products.'],
  ['Library fixes RSA padding check', 'A cryptographic comparison was skipped in one code path.'],
  // one operator's key handling: algorithms are named, nothing about them changes
  ['CA revokes eight more intermediate certificates after private key mishap', 'The CA revoked eight RSA intermediates. A script also reduced eight ECDSA private keys to a single byte, which a researcher recovered.'],
  ['Browsers block compromised CA certificates', 'The intermediates\' P-384 private keys were generated with small values, letting anyone recover them. Cryptographers confirmed the key exchange was unaffected.'],
  ['Panel debates RSA key sizes', 'Cryptographers disagreed about elliptic curve alternatives and public-key algorithms.'],
];

test('the wording rule tags transition stories and says why; look-alikes are left alone', () => {
  for (const [title, summary, reason] of YES) assert.ok(pqcSignals({ title, summary }).includes(reason), `${title} → ${pqcSignals({ title, summary }).join(', ') || 'nothing'} (wanted ${reason})`);
  for (const [title, summary] of NO) assert.deepEqual(pqcSignals({ title, summary }), [], title);
  // the tag alone is enough, and is said first
  assert.deepEqual(pqcSignals({ title: 'Regulator sets a date', summary: '', sector_relevance: ['financial', 'pqc'] }), ['tagged at extraction']);
  assert.ok(isPqcStory({ title: 'x', summary: '', sector_relevance: ['post-quantum'] }));
  // a story about malware is read for the first group only: a named family, or the words
  assert.deepEqual(pqcSignals({ title: 'Group retools', summary: 'It will deprecate RSA and stop trusting P-256 keys in its panel.', malware_family: 'Example' }), []);
  assert.deepEqual(pqcSignals({ title: 'Group retools', summary: 'It will deprecate RSA and stop trusting P-256 keys in its panel.' }), ['algorithm deprecation'], 'the same words in a story that is not about malware');
  assert.deepEqual(pqcSignals({ title: 'Group retools', summary: 'It now wraps keys with ML-KEM.', malware_family: 'Example' }), ['post-quantum standard']);
  assert.ok(pqcSignals({ title: YES[11][0], summary: YES[11][1] }).includes('CNSA'));
  assert.deepEqual(pqcSignals({}), []);
});

test('what the database is asked for lets through every story the rule would tag', () => {
  for (const [title, summary] of YES) assert.ok(passesPqcPrefilter({ title, summary }), `prefilter misses: ${title}`);
  assert.ok(passesPqcPrefilter({ title: 'Regulator sets a date', summary: '', sector_relevance: ['pqc'] }));
  assert.ok(passesPqcPrefilter({ title: 'RSA key sizes debated', summary: '' }), 'an acronym opening the text');
  assert.ok(!passesPqcPrefilter({ title: 'Bank discloses breach', summary: 'Adversaries exposed customer data.' }), '"rsa" inside a word is not asked for');
  for (const t of PQC_PREFILTER) { assert.equal(t, t.toLowerCase()); assert.ok(!/[,()."\\:%_*]/.test(t), `reserved character in "${t}"`); assert.ok(t.length >= 3, t); }
  const filters = pqcFilters();
  assert.ok(filters.length >= 2 && filters.every((f) => f.length <= 1500));
  assert.ok(filters[0].startsWith(`sector_relevance.cs.{${PQC_TAG}},title.ilike.rsa %,summary.ilike.rsa %,`), 'the tag, then an acronym opening the text');
  const all = filters.join(',');
  for (const t of PQC_PREFILTER) { assert.ok(all.includes(`title.ilike.%${t}%`)); assert.ok(all.includes(`summary.ilike.%${t}%`)); }
  const db = read('../lib/db.js');
  assert.ok(db.includes('this.listTaggedStories(pqcFilters(), limit)') && db.includes('this.listTaggedStories(icsFilters(), limit)') && db.includes('.or(f)'), 'both tabs read through the one filtered query');
});

test('a story gets one kind and the status its own words state', () => {
  for (const [title, summary, , kind] of YES) assert.equal(pqcKind({ title, summary, ...(kind === 'adversary' ? { threat_actor: 'Example Group' } : {}) }), kind, title);
  assert.equal(pqcKind({ title: 'Research paper', summary: '', malware_family: 'Example' }), 'adversary', 'a named family outranks the wording');
  assert.equal(pqcKind({ title: 'Vendor blog on NSA guidance', summary: 'NSA published guidance.' }), 'analysis', 'the title is read before the summary');
  assert.equal(pqcKind({ title: 'NSA publishes guidance on migration', summary: 'A vendor blog disagreed.' }), 'guidance', 'a kind the title meets is not outranked by one only the summary meets');
  assert.equal(pqcKind({}), 'other');
  assert.deepEqual(KINDS.map(([k]) => k), ['guidance', 'research', 'platform', 'adversary', 'analysis', 'other']);
  assert.deepEqual(pqcStatus({ title: YES[1][0], summary: YES[1][1] }), ['theoretical', 'not practical']);
  assert.deepEqual(pqcStatus({ title: YES[2][0], summary: YES[2][1] }), ['no practical attack established']);
  assert.deepEqual(pqcStatus({ title: YES[3][0], summary: YES[3][1] }), ['not demonstrated', 'no attacks reported']);
  assert.deepEqual(pqcStatus({ title: YES[4][0], summary: YES[4][1] }), ['algorithms not named']);
  assert.deepEqual(pqcStatus({ title: YES[8][0], summary: YES[8][1] }), ['algorithms not named', 'no immediate threat stated']);
  assert.deepEqual(pqcStatus({ title: 'Agency sets a date', summary: 'Operators must comply and should take immediate action.' }), [], 'nothing is claimed for a story that states nothing');
});

test('dates are read as stated, and only a date later than its brief becomes a row', () => {
  const keys = (s) => datesIn(s).map((d) => `${d.key}/${d.precision}`);
  assert.deepEqual(keys('Distrust starts March 15, 2027, the vendor said.'), ['2027-03-15/day']);
  assert.deepEqual(keys('From 15 March 2027 and again on 1st Sept. 2028'), ['2027-03-15/day', '2028-09-01/day']);
  assert.deepEqual(keys('Effective 2027-03-15.'), ['2027-03-15/day']);
  assert.deepEqual(keys('Planned by March 2027.'), ['2027-03/month']);
  assert.deepEqual(keys('Deprecated by 2030 and disallowed after 2035; GA expected 2027.'), ['2030/year', '2035/year', '2027/year']);
  assert.deepEqual(keys('Windows Server 2028 and CVE-2027-1234 and 2,030 hosts and port 2049'), [], 'a year that is a product, an identifier or a count is not a date');
  assert.deepEqual(keys('On February 30, 2027 nothing happens; it may 2027 happen.'), [], 'no impossible day, no lower-case month');
  assert.deepEqual(keys('March 15, 2027'), ['2027-03-15/day'], 'the year of a full date is not counted a second time');

  const now = Date.parse('2026-12-07T20:00:00Z');
  const stories = [
    { id: 'a0', title: 'Early word of a distrust date', brief_date: '2026-12-02', summary: 'A draft names March 15, 2027 as the date.' },
    { id: 'a1', title: 'Browser to distrust P-256 CA chains from March 15, 2027', brief_date: '2026-12-04', summary: 'The browser announced it will stop trusting the chains starting March 15, 2027, with a full-page warning. Operators should check every certificate.' },
    { id: 'a2', title: 'Two browsers move away from P-256', brief_date: '2026-12-07', summary: 'Both plan to distrust P-256 CA chains by March 2027. A second curve follows in 2029, the vendors said in June 2026.' },
    { id: 'a3', title: 'Agency sets migration dates', brief_date: '2026-11-06', summary: 'High-priority systems move by 2030. The earlier milestone of November 1, 2026 has passed. Everything is done by December 2026. Auditors look again in December 2026.' },
    { id: 'a4', title: 'Undated story', brief_date: '2026-12-01', summary: 'Nothing here.' },
    { id: 'a5', title: 'No brief date', summary: 'By 2031.' },
  ];
  const rows = pqcDeadlines(stories, { now });
  assert.deepEqual(rows.map((r) => [r.date, r.precision, r.when, r.passed, r.stories.map((s) => s.id).join('+')]), [
    ['2026-12', 'month', 'Dec 2026', false, 'a3'],             // stated in November: ahead of its brief, and December is not over
    ['2027-03-15', 'day', '15 Mar 2027', false, 'a2+a1+a0'],    // the month a later story states joins the day; newest story first
    ['2029', 'year', '2029', false, 'a2'],
    ['2030', 'year', '2030', false, 'a3'],
  ], 'a date at or before its brief (1 Nov 2026 in a 6 Nov brief, June 2026 in December) is history, not a row');
  assert.equal(rows[1].what, 'The browser announced it will stop trusting the chains starting March 15, 2027, with a full-page warning.', 'worded by the newest brief that states the day, from its summary in preference to its title');
  assert.equal(rows[0].what, 'Everything is done by December 2026.', 'the first sentence of a summary that states it');
  assert.equal(rows[2].what, 'A second curve follows in 2029, the vendors said in June 2026.');
  assert.equal(rows[3].what, 'High-priority systems move by 2030.');
  // once the period is over the row says so
  const later = pqcDeadlines(stories, { now: Date.parse('2027-03-16T00:00:00Z') });
  assert.deepEqual(later.map((r) => [r.date, r.passed]), [['2026-12', true], ['2027-03-15', true], ['2029', false], ['2030', false]]);
  assert.equal(pqcDeadlines(stories, { now: Date.parse('2027-03-15T23:00:00Z') })[1].passed, false, 'not passed on the day itself');
  // a year is over only when it ends
  assert.equal(pqcDeadlines(stories, { now: Date.parse('2029-12-31T12:00:00Z') })[2].passed, false);
  assert.equal(pqcDeadlines(stories, { now: Date.parse('2030-01-01T00:00:00Z') })[2].passed, true);
});

function seeded() {
  const store = memoryStore();
  const t = store._tables;
  const brief = (id, date) => t.briefs.push({ id, status: 'accepted', brief_date: date, received_at: `${date}T12:00:00Z` });
  const run = (id, briefId, extra = {}) => t.runs.push({ id, brief_id: briefId, stage: 'sent', dry: false, started_at: '2026-12-01T12:00:00Z', ...extra });
  const story = (id, runId, title, extra = {}) => t.stories.push({ id, run_id: runId, status: 'extracted', title, summary: '', priority: 3, selected: false, cves: [], attack_techniques: [], sector_relevance: [], created_at: '2026-12-01T12:00:00Z', ...extra });
  brief('b1', '2026-12-01'); brief('b2', '2026-12-04'); brief('b3', '2026-12-04'); brief('b4', '2026-12-05');
  run('r1', 'b1'); run('r2', 'b2', { started_at: '2026-12-04T10:00:00Z' }); run('r3', 'b3', { started_at: '2026-12-04T12:00:00Z' }); run('r-dry', 'b4', { dry: true });
  story('bbbbbbbb-0001', 'r1', YES[1][0], { summary: YES[1][1] });
  story('bbbbbbbb-0002', 'r1', 'Bank discloses breach', { summary: 'Customer data exposed.' });                        // passes no filter
  story('bbbbbbbb-0003', 'r2', YES[2][0], { summary: YES[2][1] });                                                     // an older run of 12-04
  story('bbbbbbbb-0004', 'r3', YES[2][0], { summary: 'The browser will stop trusting the chains starting March 15, 2027.', priority: 2, selected: true });
  story('bbbbbbbb-0005', 'r3', YES[12][0], { summary: YES[12][1], threat_actor: 'Example Group', malware_family: 'Example', priority: 2, cves: ['CVE-2026-700020'], updates_story_id: 'bbbbbbbb-0001' });
  story('bbbbbbbb-0006', 'r3', 'Regulator sets a date', { sector_relevance: ['financial', 'pqc'] });
  story('bbbbbbbb-0007', 'r-dry', YES[0][0], { summary: YES[0][1] });
  story('bbbbbbbb-0008', 'r3', NO[2][0], { summary: NO[2][1] });                                                        // passes the filter, not the rule
  story('bbbbbbbb-0009', 'r1', YES[5][0], { summary: YES[5][1], status: 'failed' });
  return store;
}

test('the PQC tab lists tagged stories from sent runs by kind, with the dates ahead and where each story lives', async () => {
  const rows = await seeded().listPqcStories();
  assert.deepEqual(rows.map((r) => r.id).sort(), ['bbbbbbbb-0001', 'bbbbbbbb-0004', 'bbbbbbbb-0005', 'bbbbbbbb-0006', 'bbbbbbbb-0008'],
    'no dry run, no failed story, no older run of a date, nothing the filter rejects');
  const report = pqcReport(rows, { now: Date.parse('2026-12-07T20:00:00Z') });
  assert.deepEqual(report.stories.map((s) => [s.id, s.kind]), [['bbbbbbbb-0004', 'platform'], ['bbbbbbbb-0005', 'adversary'], ['bbbbbbbb-0006', 'other'], ['bbbbbbbb-0001', 'research']], 'newest brief first, then priority, then title');
  assert.deepEqual(report.totals, { stories: 4, guidance: 0, research: 1, platform: 1, adversary: 1, analysis: 0, other: 1, dates_ahead: 1, candidates: 5 });
  assert.equal(report.first, '2026-12-01'); assert.equal(report.last, '2026-12-04');

  const html = pqcBody(report, { chipsFor: (s) => (s.id === 'bbbbbbbb-0005' ? '<a class="c" href="/cards/example">Verdict card</a>' : '') });
  assert.ok(html.includes('4 stories · 2026-12-01 to 2026-12-04 · 1 date ahead · 0 government · 1 research · 1 platform'));
  assert.ok(html.includes('>Dates ahead</h2>') && html.includes('>15 Mar 2027</td><td>The browser will stop trusting the chains starting March 15, 2027.<br>'));
  assert.ok(html.includes('<a href="/?d=2026-12-04&view=analyst#s-bbbbbbbb">brief 2026-12-04</a>'));
  assert.ok(!html.includes('Dates that have passed'));
  const order = ['Research and claims', 'Platform and vendor changes', 'Adversary use', 'Other coverage'].map((h) => html.indexOf(h));
  assert.ok(order.every((i) => i > 0) && order.join() === [...order].sort((a, b) => a - b).join(), 'the kinds in their fixed order');
  assert.ok(!html.includes('Government statements and guidance') && !html.includes('Analysis and explainers'), 'an empty kind draws no heading');
  assert.ok(html.includes('href="/?d=2026-12-04&view=ciso#s-bbbbbbbb">CISO card</a>') && html.includes('href="/cards/example">Verdict card</a>') && html.includes('CVE-2026-700020'));
  assert.ok(html.includes('<span class="c">theoretical</span><span class="c">not practical</span>'), 'the status a story states is on its card');
  assert.ok(html.includes('<span class="c">no practical attack established</span>') && html.includes('actor: Example Group') && html.includes('malware: Example'));
  assert.ok(html.includes('Tagged for: tagged at extraction') && html.includes('Tagged for: post-quantum standard'));
  assert.ok(!html.includes('hard-coded') && !html.includes('Bank discloses'));
  assert.ok(html.includes('it is not a register of every standards deadline'), 'the page says what it does not cover');
  // a date behind today moves under its own fold; an empty tab says so
  const after = pqcBody(pqcReport(rows, { now: Date.parse('2027-06-01T00:00:00Z') }));
  assert.ok(after.includes('No tagged story states a date that is still ahead.') && after.includes('Dates that have passed (1)'));
  assert.equal(pqcReport(rows, { now: Date.parse('2027-06-01T00:00:00Z') }).totals.dates_ahead, 0);
  const empty = pqcBody(pqcReport([]));
  assert.ok(empty.includes('No stored story is tagged PQC yet.') && !empty.includes('Dates ahead'));
  // markup in a title or summary is text
  const hostile = pqcBody(pqcReport([{ id: 'x', title: 'PQC <script>alert(1)</script>', summary: 'By March 2031 <b>x</b>.', brief_date: '2026-12-01' }], { now: Date.parse('2026-12-07T00:00:00Z') }));
  assert.ok(hostile.includes('PQC &lt;script&gt;') && hostile.includes('>Mar 2031</td>') && !hostile.includes('<b>x</b>') && !hostile.includes('<script>alert'));

  const j = pqcJson(report, { base: 'https://example.test' });
  assert.equal(j.kind, 'cutsign.pqc'); assert.equal(j.stories.length, 4); assert.ok(j.note.startsWith('Public OSINT only. ') && j.note.includes(PQC_NOTE));
  assert.deepEqual(j.kinds.guidance, 'Government statements and guidance');
  assert.deepEqual(j.dates, [{ date: '2027-03-15', precision: 'day', passed: false, stated: 'The browser will stop trusting the chains starting March 15, 2027.',
    stories: [{ id: 'bbbbbbbb-0004', title: YES[2][0], brief_date: '2026-12-04', url: 'https://example.test/?d=2026-12-04&view=analyst#s-bbbbbbbb' }] }]);
  const s = j.stories[1];
  assert.deepEqual([s.id, s.brief_date, s.priority, s.kind, s.status, s.tagged_for, s.threat_actor, s.updates_story_id, s.url],
    ['bbbbbbbb-0005', '2026-12-04', 2, 'adversary', [], ['post-quantum standard'], 'Example Group', 'bbbbbbbb-0001', 'https://example.test/?d=2026-12-04&view=analyst#s-bbbbbbbb']);
});

test('the page serves the tab, links it from every tab strip, and marks tagged stories', () => {
  const page = read('../api/page.js');
  assert.ok(page.includes("if (req.query.view === 'pqc') {") && page.includes('pqcReport(await store.listPqcStories())') && page.includes('pqcJson(report)'));
  const ics = page.split('<a href="/?view=ics">ICS</a>').length - 1;
  assert.ok(ics >= 8);
  assert.equal(page.split('<a href="/?view=ics">ICS</a><a href="/?view=pqc">PQC</a>').length - 1, ics - 1, 'every strip that links ICS links PQC next to it (the PQC tab\'s own strip shows it as current)');
  assert.ok(page.includes('<span>ICS</span><a href="/?view=pqc">PQC</a>') && page.includes('<a href="/?view=ics">ICS</a><span>PQC</span><a href="/?view=cards">Cards</a>'));
  assert.equal(page.split("(isIcsStory(s) ? ICS_CHIP : '') + (isPqcStory(s) ? PQC_CHIP : '')").length - 1, 2, 'the chip on search results and on the day\'s CISO cards');
  assert.ok(page.includes('pqc: isPqcStory(s),'), 'the agent JSON says which stories are tagged');
  assert.ok(page.includes('GET /?view=pqc&amp;format=json'), 'the API list names the feed');
  assert.ok(!/FULL_CARD_VIEWS = new Set\(\[[^\]]*'pqc'/.test(page), 'the tab links cards; it does not read them in full');
  const rewrites = JSON.parse(read('../vercel.json')).rewrites;
  assert.equal(rewrites.find((r) => r.source === '/pqc')?.destination, '/api/page?view=pqc');
  // the site-load log names the view, and a tagged link to it lands on its short address
  assert.equal(viewOf({ view: 'pqc' }), 'pqc'); assert.equal(cleanLocation({ view: 'pqc', utm_source: 'linkedin' }), '/pqc');
});

test('the extraction prompt asks for the tag, says what does not earn it, and asks that a stated date be kept', () => {
  const prompt = read('../prompts/extract.system.md');
  assert.ok(prompt.includes('Add `pqc` when the story concerns the cryptography transition'));
  assert.ok(prompt.includes('cryptocurrency stories do not get `pqc`'));
  assert.ok(prompt.includes('keep that date in the summary, written out in full'));
});
