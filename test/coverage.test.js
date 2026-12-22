// The automated coverage check: parsers on canned source text, and the lane runner on a fake
// network. No model, no real fetch. Every lane ends in one of the four statuses; a source that
// fails says so rather than reading as "nothing found".

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  nicknameTerms, tenablePlugins,
  feedItems, matchItems, qids, rapid7Flags, redhatSummary, nvdSummary, etSids, coverageTerms,
  checkCoverage, diffCoverage, coverageStale, staleDiscovered, coverageTable, RECHECK_MS, ghFailure, ghTerm, aliases,
  NUCLEI_FOLDERS, nucleiTemplates, NUCLEI_ADVICE, nvdVendorAdvisories,
  nameRule, nameNote, subjectTerms, vendorHost, vendorLink, COVERAGE_V, xpanseRule,
} from '../lib/coverage.js';
import { draftBody } from '../lib/carddraft.js';

const CVE = 'CVE-2026-424242';
const rss = (items) => `<?xml version="1.0"?><rss><channel><title>feed</title>${items.map((i) => `<item><title>${i.title}</title><link>${i.link}</link>${i.date ? `<pubDate>${i.date}</pubDate>` : ''}<description><![CDATA[${i.body || ''}]]></description></item>`).join('')}</channel></rss>`;
const quick = { ghMinGapMs: 0, sleep: async () => {} }; // no real waits between GitHub calls in the lab

test('feed items, matching on CVE or whole-word terms', () => {
  const items = feedItems(rss([{ title: `Emergency rule for ${CVE}`, link: 'https://feed.example.test/1', body: '<p>added two rules</p>' }, { title: 'Weekly roundup', link: 'https://feed.example.test/2', body: 'Widgetry 2.0 and more' }]));
  assert.equal(items.length, 2); assert.equal(items[0].link, 'https://feed.example.test/1'); assert.match(items[0].text, /added two rules/);
  assert.equal(matchItems(items, { cves: [CVE] }).length, 1);
  assert.equal(matchItems(items, { terms: ['Widgetry'] }).length, 1);
  assert.equal(matchItems(items, { terms: ['Widget'] }).length, 0, 'whole words only');
  const atom = feedItems('<feed><entry><title>t</title><link href="https://a.example.test/x"/><content>body</content></entry></feed>');
  assert.equal(atom[0].link, 'https://a.example.test/x');
});

test('parsers: QIDs, Rapid7 flags, Red Hat errata, NVD score, Emerging Threats sids', () => {
  assert.deepEqual(qids('Qualys released QID 389117 and QIDs: 389120 for this'), ['389117', '389120']);
  const page = `<html><title>Vendor: ${CVE}: thing | Rapid7</title><script>{\\"has_rapid7_vm_coverage\\":true,\\"msf_module_count\\":2}</script></html>`;
  assert.deepEqual(rapid7Flags(page, CVE), { vm: true, msf: 2 });
  assert.equal(rapid7Flags('<title>Rapid7 Vulnerability Database</title>', CVE), null, 'a generic page is not an entry');
  assert.deepEqual(redhatSummary({ threat_severity: 'Important', affected_release: [{ advisory: 'RHSA-2026:1' }, { advisory: 'RHSA-2026:1' }], package_state: [{ fix_state: 'Affected' }] }), { errata: ['RHSA-2026:1'], states: ['Affected'], severity: 'Important' });
  assert.deepEqual(nvdSummary({ vulnerabilities: [{ cve: { published: '2026-10-22T14:17:37.190', metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8 } }], cvssMetricV40: [{ cvssData: { baseScore: 9.2 } }] } } }] }), { published: '2026-10-22', cvss: 9.2, cvssVersion: '4.0' });
  assert.equal(nvdSummary({ vulnerabilities: [] }), null);
  const rules = `alert http any any -> any any (msg:"ET EXPLOIT x"; reference:cve,2026-424242; sid:2061234; rev:1;)\nalert http any any -> any any (msg:"other"; sid:2061235;)\n`;
  assert.deepEqual(etSids(rules, CVE), ['2061234']);
});

test('coverage terms: stated names plus product-looking words from the title, never generic ones', () => {
  assert.deepEqual(coverageTerms({ title: 'ConnectWise Cloud Backup supply chain compromise', threat_actor: 'Storm-0940' }), ['Storm-0940', 'ConnectWise', 'Backup']);
  assert.deepEqual(coverageTerms({ title: 'Microsoft October security updates' }), []);
  assert.deepEqual(coverageTerms({ title: 'UAT-11473 exploits Cisco SD-WAN', malware_family: 'KeyDrift (PolyFlame, LittleFilch)' }), ['KeyDrift', 'PolyFlame', 'LittleFilch', 'UAT-11473', 'Cisco', 'SD-WAN'], 'a bracketed alias list becomes one term per alias');
  assert.deepEqual(aliases('Storm-0940 / Water Curse aka Lemon Sandstorm'), ['Storm-0940', 'Water Curse', 'Lemon Sandstorm']);
  assert.equal(ghTerm('KeyDrift (PolyFlame, LittleFilch)'), '"KeyDrift PolyFlame LittleFilch"', 'operators stripped, spaces quoted');
  assert.equal(ghTerm('UAT-11473'), 'UAT-11473'); assert.equal(ghTerm('Node.js'), 'Node.js'); assert.equal(ghTerm('(,)'), '');
});

/** Fake network: a router over the URLs the lanes ask. */
function fakeNet({ nvd = true, rapid7 = 'covered', redhat = 'errata', nuclei = false, et = true, cfHit = true, qualysItems = [], qualysBlogItems = [], qualysBlogDown = false, tenable = 'plugins', s1BlogItems = [], ghLimit = 0, ghStatus = 0 } = {}) {
  const calls = [];
  const impl = async (url, opts = {}) => {
    const u = String(url); calls.push(u);
    const ok = (body, type = 'text/plain') => new Response(body, { status: 200, headers: { 'content-type': type } });
    const miss = () => new Response('nope', { status: 404 });
    if (u.includes('services.nvd.nist.gov')) return nvd ? ok(JSON.stringify({ vulnerabilities: [{ cve: { id: CVE, published: '2026-10-22T00:00:00', metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8 } }] }, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:widgetry:widget_server:*:*:*:*:*:*:*:*', versionEndExcluding: '24.3.1' }] }] }] } }] })) : ok(JSON.stringify({ vulnerabilities: [] }));
    if (u.includes('rapid7.com/db/vulnerabilities')) return rapid7 === 'none' ? ok('<title>Rapid7 Vulnerability Database</title>') : ok(`<title>Thing: ${CVE} | Rapid7</title><script>{\\"has_rapid7_vm_coverage\\":${rapid7 === 'covered'},\\"msf_module_count\\":0}</script>`);
    if (u.includes('access.redhat.com')) return redhat === 'errata' ? ok(JSON.stringify({ threat_severity: 'Important', affected_release: [{ advisory: 'RHSA-2026:7' }] })) : redhat === 'none' ? miss() : ok(JSON.stringify({ package_state: [{ fix_state: 'Affected' }] }));
    if (u.includes('security-tracker.debian.org')) return ok(`<html><title>${CVE}</title><td>fixed</td></html>`);
    if (u.includes('nuclei-templates')) return typeof nuclei === 'function' ? nuclei(u, ok, miss) : nuclei ? ok('id: x') : miss();
    if (u.includes('emergingthreats.net')) return et ? ok(`alert http any any -> any any (msg:"ET EXPLOIT"; reference:cve,${CVE.slice(4)}; sid:2099001;)\n`) : new Response('', { status: 503 });
    if (u.includes('threatprotect.qualys.com')) return ok(rss(qualysItems), 'application/rss+xml');
    if (u.includes('blog.qualys.com')) return qualysBlogDown ? new Response('', { status: 503 }) : ok(rss(qualysBlogItems), 'application/rss+xml');
    if (u.includes('developers.cloudflare.com')) return ok(rss(cfHit ? [{ title: `WAF Release - Emergency - ${CVE}`, link: 'https://developers.cloudflare.com/waf/change-log/2026-10-25/' }] : [{ title: 'WAF Release - routine', link: 'https://developers.cloudflare.com/waf/change-log/x/' }]), 'application/xml');
    if (u.includes('unit42')) return ok(rss([{ title: 'A post about Widgetry', link: 'https://unit42.example.test/w' }]), 'application/rss+xml');
    if (u.includes('api.github.com/search/code')) {
      if (!(opts.headers || {}).Authorization) return new Response('{"message":"Requires authentication"}', { status: 401 });
      if (ghStatus === 422) return new Response(JSON.stringify({ message: 'Validation Failed', errors: [{ message: 'The listed users and repositories cannot be searched either because the resources do not exist or you do not have permission to view them.' }] }), { status: 422 });
      if (ghLimit && calls.filter((x) => x.includes('api.github.com/search/code')).length <= ghLimit) return new Response('{"message":"API rate limit exceeded"}', { status: 403, headers: { 'retry-after': '2' } });
      return ok(JSON.stringify({ total_count: 2, items: [{ path: 'rules/web/x.yml', repository: { full_name: 'SigmaHQ/sigma' } }, { path: 'detections/web/x.yml', repository: { full_name: 'splunk/security_content' } }] }));
    }
    if (u.includes('tenable.com/plugins/search')) return ok(tenable === 'none' ? '<html><p>No results found.</p></html>' : tenable === 'blank' ? '<html><p>loading</p></html>'
      : `<html><table><tr><td><a class="no-break" href="/plugins/nessus/369521">369521</a></td><td>GLSA-202610-02 : Widgetry: Multiple Vulnerabilities</td><td>Nessus</td><td><a href="/plugins/nessus/families/x">Gentoo Local Security Checks</a></td><td>10/21/2026</td></tr><tr><td><a class="no-break" href="/plugins/was/114747">114747</a></td><td>Widgetry &lt; 24.3.1 RCE</td><td>Web App Scanning</td><td>x</td></tr></table></html>`);
    if (u.includes('sentinelone.com/blog/feed')) return ok(rss(s1BlogItems), 'application/rss+xml');
    if (u.startsWith('https://api.shodan.io/api-info')) return ok(JSON.stringify({ plan: 'plus', query_credits: 100 }), 'application/json');
    if (u.startsWith('https://api.shodan.io/')) { const q = new URL(u).searchParams.get('query') || ''; return ok(JSON.stringify({ total: q.startsWith('vuln:') ? 1200 : q.startsWith('product:') ? 48000 : 0, matches: [], facets: {} }), 'application/json'); }
    return miss(); // every other feed: not reachable in the lab
  };
  impl.calls = calls;
  return impl;
}

const byId = (cov, id) => cov.lanes.find((l) => l.id === id);

test('checkCoverage: every lane answers with an honest status; feeds match the CVE, not the product name', async () => {
  const net = fakeNet();
  const kev = new Map([[CVE, { dateAdded: '2026-10-27', dueDate: '2026-11-10' }]]);
  const cov = await checkCoverage({ cves: [CVE], terms: ['Widgetry'], sources: ['https://news.example.test/story', 'https://www.cisa.gov/news-events/alerts/x'], kev, fetchImpl: net, now: Date.parse('2026-10-28T12:00:00Z'), githubToken: '' });
  assert.equal(cov.checked_at, '2026-10-28T12:00:00.000Z');
  assert.equal(byId(cov, 'vendor').status, 'published'); assert.match(byId(cov, 'vendor').detail, /cisa\.gov/);
  assert.equal(byId(cov, `kev:${CVE}`).status, 'published'); assert.match(byId(cov, `kev:${CVE}`).detail, /listed 2026-10-27, federal due 2026-11-10/);
  assert.equal(byId(cov, `nvd:${CVE}`).status, 'published'); assert.match(byId(cov, `nvd:${CVE}`).detail, /CVSS 3\.1 9\.8/);
  assert.equal(byId(cov, `rapid7:${CVE}`).status, 'published'); assert.match(byId(cov, `rapid7:${CVE}`).detail, /InsightVM coverage stated/);
  assert.equal(byId(cov, `tenable:${CVE}`).status, 'published'); assert.match(byId(cov, `tenable:${CVE}`).detail, /^2 plugins: 369521 GLSA-202610-02 : Widgetry: Multiple Vulnerabilities; 114747 Widgetry < 24\.3\.1 RCE$/);
  assert.equal(byId(cov, `qualys:${CVE}`).status, 'nothing found');
  assert.equal(byId(cov, `redhat:${CVE}`).status, 'published'); assert.match(byId(cov, `redhat:${CVE}`).detail, /RHSA-2026:7/);
  assert.equal(byId(cov, `debian:${CVE}`).status, 'published');
  assert.equal(byId(cov, `nuclei:${CVE}`).status, 'nothing found');
  assert.equal(byId(cov, `et:${CVE}`).status, 'published'); assert.match(byId(cov, `et:${CVE}`).detail, /sid 2099001/);
  assert.equal(byId(cov, 'cloudflare_waf').status, 'published'); assert.match(byId(cov, 'cloudflare_waf').detail, /Emergency/);
  assert.equal(byId(cov, 'cloudflare_waf').url, 'https://developers.cloudflare.com/waf/change-log/2026-10-25/', 'the name links to the matching post');
  assert.equal(byId(cov, 'unit42').status, 'nothing found', 'a product-name mention is not a match when the campaign has a CVE');
  assert.equal(byId(cov, 'crowdstrike').status, 'check failed', 'an unreachable feed says so');
  assert.equal(byId(cov, 'sigma').status, 'not checkable'); assert.match(byId(cov, 'sigma').detail, /GITHUB_TOKEN/);
  assert.equal(cov.lanes.filter((l) => !['published', 'nothing found', 'not checkable', 'check failed'].includes(l.status)).length, 0);
  assert.equal(cov.summary.published, 9, JSON.stringify(cov.summary));
  // categories print vendor first
  assert.equal(cov.lanes[0].category, 'Vendor');
  // the three Emerging Threats files were fetched once each, not once per lane
  assert.equal(net.calls.filter((u) => u.includes('emergingthreats')).length, 3);
  // the exposure queries ride on the same check, built from the NVD record it already fetched
  assert.deepEqual(cov.exposure.products, ['widgetry:widget_server']);
  assert.ok(cov.exposure.items.some((i) => i.query === `vuln:${CVE}`));
  assert.ok(cov.exposure.items.some((i) => i.query === 'cpe:"cpe:/a:widgetry:widget_server"'));
  assert.equal(net.calls.filter((u) => u.includes('services.nvd.nist.gov')).length, 1, 'NVD is asked once');
  // without a Shodan key the block says so and asks Shodan nothing
  assert.equal(cov.exposure.shodan.status, 'unset');
  assert.equal(net.calls.filter((u) => u.includes('api.shodan.io')).length, 0);
});

test('checkCoverage: the card\'s title reaches the exposure block, so a flaw in a network service gets its port rows', async () => {
  // nothing but the title names the service here
  const cov = await checkCoverage({ cves: [CVE], title: 'Samba December fixes: no-login memory leak on every server', fetchImpl: fakeNet({ nvd: false }), githubToken: '', ...quick });
  assert.deepEqual(cov.exposure.items.filter((i) => i.kind === 'protocol').map((i) => i.query), ['port:445', 'port:139']);
  const plain = await checkCoverage({ cves: [CVE], named: ['Widgetry'], title: 'Widgetry flaw exploited', summaryText: 'the intruders then moved over SMB', fetchImpl: fakeNet({ nvd: false }), githubToken: '', ...quick });
  assert.ok(plain.exposure.items.every((i) => i.kind !== 'protocol'), 'a passing mention in the summary adds nothing');
});

test('checkCoverage: exposureCves narrows the exposure rows to the CVEs a hand card declares; the lanes still cover the thread', async () => {
  const cov = await checkCoverage({ cves: [CVE], exposureCves: [], fetchImpl: fakeNet(), githubToken: '', ...quick });
  assert.ok(cov.lanes.some((l) => l.id === `nvd:${CVE}` && l.status === 'published'), 'NVD still checked for the thread CVE');
  assert.ok(cov.lanes.some((l) => l.id === `kev:${CVE}`), 'KEV still checked for the thread CVE');
  assert.equal(cov.exposure.items.length, 0); assert.match(cov.exposure.note, /No CVE/);
  assert.ok(!JSON.stringify(cov.exposure).includes('widgetry'), 'the thread CVE puts no product rows on the card');
  const same = await checkCoverage({ cves: [CVE], exposureCves: [CVE], fetchImpl: fakeNet(), githubToken: '', ...quick });
  assert.ok(same.exposure.items.some((i) => i.query === 'product:"Widget Server"'));
  // the default keeps every thread CVE and says where each came from
  const explained = await checkCoverage({ cves: [CVE], cveOrigins: { [CVE]: 'Widgets breached by agents (brief 2026-10-21)', 'CVE-2020-0001': 'elsewhere' }, fetchImpl: fakeNet(), githubToken: '', ...quick });
  assert.ok(explained.exposure.items.some((i) => i.query === 'product:"Widget Server"'));
  assert.deepEqual(explained.exposure.origins, { [CVE]: 'Widgets breached by agents (brief 2026-10-21)' }, 'origins are kept for the CVEs on the card only');
  const { exposureTable } = await import('../lib/exposure.js');
  assert.match(exposureTable(explained.exposure), /Where each CVE comes from: <code>CVE-\d{4}-\d+<\/code> — Widgets breached by agents \(brief 2026-10-21\)\. A product row answers/);
  assert.ok(!exposureTable(same.exposure).includes('Where each CVE comes from'), 'no origins given, no line');
});

test('checkCoverage: with a Shodan key every Shodan query is counted after NVD names the products, the trend is carried from the previous check, and the first counts are a change', async () => {
  const net = fakeNet();
  const now = Date.parse('2026-10-28T12:00:00Z');
  const prev = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet(), githubToken: '', now: now - 3600_000, ...quick });
  const cov = await checkCoverage({ cves: [CVE], fetchImpl: net, githubToken: '', shodanKey: 'test-key-not-real', shodanMinGapMs: 0, prev, now, ...quick });
  const by = (q) => cov.exposure.items.find((i) => i.query === q);
  assert.equal(by(`vuln:${CVE}`).total, 1200); assert.equal(by(`vuln:${CVE}`).check, 'counted');
  assert.equal(by('product:"Widget Server"').total, 48000);
  assert.equal(by('cpe:"cpe:/a:widgetry:widget_server"').check, 'empty');
  assert.equal(cov.exposure.shodan.status, 'ok');
  assert.deepEqual(cov.exposure.trend.map((t) => t.at), ['2026-10-28']);
  assert.ok(!JSON.stringify(cov).includes('test-key-not-real'), 'the key is in no stored text');
  assert.ok(net.calls.some((u) => u.includes('api.shodan.io')) && net.calls.every((u) => !u.includes('api.shodan.io') || u.includes('query=') || u.includes('/api-info')), 'Shodan asked through its API');
  const changes = diffCoverage(prev, cov);
  assert.ok(changes.some((c) => /Shodan counts on \(2 queries counted\)/.test(c)), changes.join('\n'));
  const again = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet(), githubToken: '', shodanKey: 'test-key-not-real', shodanMinGapMs: 0, prev: cov, now: now + 86400_000, ...quick });
  assert.deepEqual(again.exposure.trend.map((t) => t.at), ['2026-10-28', '2026-10-29']);
  assert.equal(diffCoverage(cov, again).length, 0, 'a count moving day to day is not news');
  // a key set after a check ran makes that check stale at once, so the counts arrive at the next tick
  assert.equal(coverageStale(prev, now, { shodanKey: 'k' }), true);
  assert.equal(coverageStale(prev, now, { shodanKey: '' }), false);
  assert.equal(coverageStale(cov, now + 3600_000, { shodanKey: 'k' }), false);
  // a check from before counting existed (no shodan block at all) is stale too once a key is set
  assert.equal(coverageStale({ ...cov, exposure: { ...cov.exposure, shodan: undefined } }, now + 3600_000, { shodanKey: 'k' }), true);
  assert.equal(coverageStale({ ...cov, exposure: { ...cov.exposure, shodan: undefined } }, now + 3600_000, { shodanKey: '' }), false);
  // counted before the vuln: probe existed: stale once; a probe that ran and failed (null) is not
  const { vuln, ...noProbe } = cov.exposure.shodan;
  assert.equal(coverageStale({ ...cov, exposure: { ...cov.exposure, shodan: noProbe } }, now + 3600_000, { shodanKey: 'k' }), true);
  assert.equal(coverageStale({ ...cov, exposure: { ...cov.exposure, shodan: { ...noProbe, vuln: null } } }, now + 3600_000, { shodanKey: 'k' }), false);
  const { aliases, ...noAliases } = cov.exposure.shodan;
  assert.equal(coverageStale({ ...cov, exposure: { ...cov.exposure, shodan: noAliases } }, now + 3600_000, { shodanKey: 'k' }), true, 'counted before banner spellings existed');
  // a discovered spelling the stricter relevance test refuses is re-asked now
  const junk = { ...cov, exposure: { ...cov.exposure, items: [...cov.exposure.items, { engine: 'shodan', kind: 'discovered', for: 'beyondtrust:remote_support', query: 'product:"Remote Desktop Protocol"', check: 'counted', total: 1769388 }] } };
  assert.equal(staleDiscovered(junk.exposure), true); assert.equal(staleDiscovered(cov.exposure), false);
  assert.equal(coverageStale(junk, now + 3600_000, { shodanKey: 'k' }), true); assert.equal(coverageStale(junk, now + 3600_000, { shodanKey: '' }), false);
});

test('checkCoverage: without NVD CPEs the exposure block says so and carries only the CVE query', async () => {
  const cov = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet({ nvd: false }), githubToken: '' });
  assert.deepEqual(cov.exposure.products, []);
  assert.equal(cov.exposure.items.length, 1);
  assert.match(cov.exposure.note, /NVD has not published CPE/);
});

test('checkCoverage: a no-CVE campaign is matched by name; a token unlocks the rule-repo lanes; QIDs are read from Qualys posts', async () => {
  const net = fakeNet({ qualysItems: [{ title: `Widgetry flaw (${CVE})`, link: 'https://threatprotect.qualys.com/2026/10/x/', body: `Qualys customers can scan with QID 389117` }] });
  const noCve = await checkCoverage({ cves: [], terms: ['Widgetry'], fetchImpl: net, githubToken: 'tok', ...quick });
  assert.equal(byId(noCve, 'unit42').status, 'published');
  assert.equal(byId(noCve, 'kev').status, 'not checkable');
  assert.equal(byId(noCve, 'sigma').status, 'published'); assert.match(byId(noCve, 'sigma').detail, /rules\/web\/x\.yml/);
  assert.equal(byId(noCve, 'splunk_escu').status, 'published'); assert.match(byId(noCve, 'splunk_escu').detail, /detections\/web\/x\.yml/);
  assert.equal(byId(noCve, 'elastic_rules').status, 'nothing found', 'one search call covers the three repos; a repo with no hit says so');
  assert.equal(net.calls.filter((u) => u.includes('api.github.com/search/code')).length, 1, 'one code-search call per term, not one per repo');
  assert.ok(!noCve.lanes.some((l) => l.id.startsWith('nvd:')), 'no per-CVE lanes without a CVE');
  const withQid = await checkCoverage({ cves: [CVE], fetchImpl: net, githubToken: '' });
  assert.equal(byId(withQid, `qualys:${CVE}`).status, 'published'); assert.match(byId(withQid, `qualys:${CVE}`).detail, /^QID 389117 · ThreatPROTECT: Widgetry flaw/);
});

test('checkCoverage: QIDs printed on the Qualys Security Blog count too, and the row links the post that prints them', async () => {
  // the knowledge base needs a login; the product blog is where the QIDs for PHP2Shell and Node2Shell were actually printed
  const blog = [
    { title: `Can't patch Widgetry yet? (${CVE})`, link: 'https://blog.qualys.com/product-tech/2026/10/25/stopgap', body: 'Build a stopgap with the controls you own.' },
    { title: `Two Widgetry flaws: find, mitigate, patch (${CVE})`, link: 'https://blog.qualys.com/vulnerabilities-threat-research/2026/10/20/widgetry', body: 'Use QID 45110 for discovery, then QID 389102 and the unauthenticated check, QID 39033. Rescan with QIDs 533086 and 533068.' },
  ];
  const cov = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet({ qualysBlogItems: blog }), githubToken: '' });
  const q = byId(cov, `qualys:${CVE}`);
  assert.equal(q.status, 'published');
  assert.match(q.detail, /^QID 45110, 389102, 39033, 533086, 533068 · Security Blog: Two Widgetry flaws/);
  assert.match(q.detail, /\(\+1 more post\)/);
  assert.equal(q.url, 'https://blog.qualys.com/vulnerabilities-threat-research/2026/10/20/widgetry');
  // one feed down: still 'nothing found' from the other, and the detail says a feed failed
  const half = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet({ qualysBlogDown: true }), githubToken: '' });
  assert.equal(byId(half, `qualys:${CVE}`).status, 'nothing found'); assert.match(byId(half, `qualys:${CVE}`).detail, /one feed failed/);
});

test('nicknameTerms keeps campaign nicknames and product names, drops capitalised plain words', () => {
  assert.deepEqual(nicknameTerms(['PHP2Shell', 'Node.js', 'GitLab', 'BeyondTrust', 'Remote', 'Support', 'LiteLLM', 'ConnectWise', 'Backup', 'Widgetry']), ['PHP2Shell', 'Node.js', 'GitLab', 'BeyondTrust', 'LiteLLM', 'ConnectWise']);
});

test('feed items match on a nickname in the title inside the campaign window, and say the CVE id was not in the feed', async () => {
  // CrowdStrike, Akamai, Wiz and SentinelOne all titled their PHP2Shell posts by the nickname and
  // never printed the CVE id in the feed text: a CVE-only match called every one of them "nothing found"
  const s1 = [
    { title: 'Stopping Widget2Shell: how we protect customers', link: 'https://s1.example.test/stop', date: 'Tue, 21 Oct 2026 10:00:00 GMT', body: 'no cve id here' },
    { title: 'Widget2Shell from 2024, a retrospective', link: 'https://s1.example.test/old', date: 'Mon, 01 Jan 2024 10:00:00 GMT', body: 'old' },
    { title: 'Weekly roundup', link: 'https://s1.example.test/weekly', date: 'Tue, 21 Oct 2026 10:00:00 GMT', body: 'Widget2Shell mentioned in passing in the body only' },
  ];
  const now = Date.parse('2026-10-28T12:00:00Z');
  const cov = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell', 'Remote'], fetchImpl: fakeNet({ s1BlogItems: s1 }), now, githubToken: '' });
  const l = byId(cov, 'sentinelone_blog');
  assert.equal(l.status, 'published');
  assert.equal(l.url, 'https://s1.example.test/stop');
  assert.match(l.detail, /^Stopping Widget2Shell: how we protect customers \(names Widget2Shell in the title; the feed text carries no CVE id\)$/, 'the 2024 post and the body-only mention are not coverage of this campaign');
  // a plain capitalised word from the title never matches by name
  const plain = await checkCoverage({ cves: [CVE], terms: ['Stopping'], fetchImpl: fakeNet({ s1BlogItems: s1 }), now, githubToken: '' });
  assert.equal(byId(plain, 'sentinelone_blog').status, 'nothing found');
  // matchItems: dates are parsed, the window applies to names only, a CVE id matches regardless of date
  const items = feedItems(rss(s1));
  assert.equal(items[0].date, '2026-10-21T10:00:00.000Z');
  assert.deepEqual(matchItems(items, { cves: [], titleTerms: ['Widget2Shell'], since: Date.parse('2026-09-13') }).map((i) => i.how), ['name']);
  assert.deepEqual(matchItems(feedItems(rss([{ title: `x ${CVE}`, link: 'https://s1.example.test/x', date: 'Mon, 01 Jan 2024 10:00:00 GMT' }])), { cves: [CVE], since: now }).map((i) => i.how), ['cve']);
});

test('Tenable: the plugin search page is parsed; "No results found" is a finding; a page without the table is a failed check', async () => {
  assert.deepEqual(tenablePlugins('<p>No results found.</p>'), []);
  assert.equal(tenablePlugins('<html>spinner</html>'), null);
  const none = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet({ tenable: 'none' }), githubToken: '' });
  assert.equal(byId(none, `tenable:${CVE}`).status, 'nothing found');
  const blank = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet({ tenable: 'blank' }), githubToken: '' });
  assert.equal(byId(blank, `tenable:${CVE}`).status, 'check failed'); assert.match(byId(blank, `tenable:${CVE}`).detail, /did not render/);
});

test('GitHub code search: a 403 with retry-after is waited out once and retried; terms are the CVE ids plus the nickname', async () => {
  const waits = [];
  const net = fakeNet({ ghLimit: 1 });
  const cov = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell', 'Remote'], fetchImpl: net, githubToken: 'tok', ghMinGapMs: 0, sleep: async (ms) => { waits.push(ms); } });
  assert.deepEqual(waits, [2000], 'slept for the retry-after the API asked for');
  assert.equal(byId(cov, 'sigma').status, 'published');
  const q = net.calls.filter((u) => u.includes('api.github.com/search/code')).map((u) => decodeURIComponent(u));
  assert.equal(q.length, 3, 'the rate-limited call, its retry, then the CVE term');
  assert.ok(q[0].includes(`Widget2Shell repo:SigmaHQ/sigma repo:elastic/detection-rules repo:splunk/security_content`), 'the nickname is searched first (Splunk and Elastic name rules by the campaign, not the CVE; a three-CVE card must not push it out)');
  assert.ok(q[2].includes(`${CVE} repo:`), q[2]);
  assert.ok(!q.some((u) => u.includes('Remote repo:')), 'a plain word is not searched');
  assert.match(byId(cov, 'sigma').detail, /^1 file names Widget2Shell \/ CVE-2026-424242: rules\/web\/x\.yml$/, 'the detail says which terms found the files');
  assert.match(byId(cov, 'elastic_rules').detail, /^no rule file names Widget2Shell \/ CVE-2026-424242/);
});

test('GitHub code search: a bracketed alias list is split and quoted before it reaches the query parser (whole, it was a 422); at most three terms a card', async () => {
  const net = fakeNet();
  const cov = await checkCoverage({ cves: ['CVE-2026-20127'], terms: coverageTerms({ title: 'UAT-11473 exploits Cisco SD-WAN', malware_family: 'KeyDrift (PolyFlame, LittleFilch)' }), fetchImpl: net, githubToken: 'tok', ...quick });
  const q = net.calls.filter((u) => u.includes('api.github.com/search/code')).map((u) => decodeURIComponent(u).replace(/.*[?&]q=/, '').replace(/&.*/, ''));
  assert.deepEqual(q.map((s) => s.replace(/ repo:.*/, '')), ['KeyDrift', 'CVE-2026-20127'], 'with a CVE: the first name and the CVE id, no second name');
  assert.ok(!q.some((s) => /[(),]/.test(s)), 'no parser operator in any query');
  assert.equal(byId(cov, 'sigma').status, 'published');
  const net2 = fakeNet();
  await checkCoverage({ terms: coverageTerms({ title: 'UAT-11473 exploits Cisco SD-WAN', malware_family: 'KeyDrift (PolyFlame, LittleFilch)' }), fetchImpl: net2, githubToken: 'tok', ...quick });
  const q2 = net2.calls.filter((u) => u.includes('api.github.com/search/code')).map((u) => decodeURIComponent(u).replace(/.*[?&]q=/, '').replace(/&.*/, '').replace(/ repo:.*/, ''));
  assert.deepEqual(q2, ['KeyDrift', 'PolyFlame', 'LittleFilch'], 'with no CVE the aliases are searched, each on its own, three at most');
  assert.ok(!q2.some((s) => /[(),]/.test(s)), 'no parser operator in any query');
});

test('GitHub code search: on a card with a CVE only a file a CVE id found is a rule for the flaw; a name-only match is counted aside, never listed, never "published" (2026-12-09)', async () => {
  // 2026-12-09: the NemesIIS card's Elastic row listed an IIS2Bleed rule, and its Sigma and Splunk rows read "published" on a MOVEit rule and two lookup tables, because each file says "ASP.NET"
  const base = fakeNet();
  const found = {
    Widget2Shell: [['elastic/detection-rules', 'rules/w2s_rce.toml'], ['SigmaHQ/sigma', 'rules/older_flaw_same_product.yml']],
    [CVE]: [['elastic/detection-rules', 'rules/w2s_rce.toml']],
  };
  const asked = [];
  const net = async (url, opts = {}) => {
    const u = String(url);
    if (!u.includes('api.github.com/search/code')) return base(url, opts);
    const term = decodeURIComponent(u).replace(/.*[?&]q=/, '').replace(/ repo:.*/, '');
    asked.push(term);
    return new Response(JSON.stringify({ items: (found[term] || []).map(([full_name, path]) => ({ path, repository: { full_name } })) }), { status: 200 });
  };
  const cov = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell', 'Widgetry.NET'], fetchImpl: net, githubToken: 'tok', ...quick });
  assert.deepEqual(asked, ['Widget2Shell', CVE], 'a second name (the product) is not searched on a card with a CVE');
  assert.equal(byId(cov, 'elastic_rules').status, 'published');
  assert.equal(byId(cov, 'elastic_rules').detail, `1 file names Widget2Shell / ${CVE}: rules/w2s_rce.toml`);
  assert.equal(byId(cov, 'sigma').status, 'nothing found', 'a file only the name found is not coverage of this CVE');
  assert.match(byId(cov, 'sigma').detail, new RegExp(`^no rule file names ${CVE}; 1 file mentions Widget2Shell without the CVE id \\(not counted`));
  assert.ok(!byId(cov, 'sigma').detail.includes('older_flaw_same_product'), 'the uncounted file is not listed');
  assert.match(byId(cov, 'splunk_escu').detail, new RegExp(`^no rule file names Widget2Shell / ${CVE}$`));
  assert.equal(cov.v, 3);
  // a check stored under the old counting is re-asked at once, only where a rule-repository lane read "published" on a card with a CVE
  const now = Date.parse('2026-12-09T20:00:00Z');
  const stored = (o) => ({ v: 2, checked_at: new Date(now - 3600_000).toISOString(), exposure: {}, cves: [CVE], lanes: [{ id: 'sigma', status: 'published' }], ...o });
  assert.equal(coverageStale(stored({}), now, { shodanKey: '' }), true);
  assert.equal(coverageStale(stored({ v: 3 }), now, { shodanKey: '' }), false);
  assert.equal(coverageStale(stored({ lanes: [{ id: 'sigma', status: 'nothing found' }, { id: 'akamai', status: 'published' }] }), now, { shodanKey: '' }), false);
  assert.equal(coverageStale(stored({ cves: [] }), now, { shodanKey: '' }), false, 'a card with no CVE is searched by name: unchanged');
});

test('GitHub code search: a 422 from the parser says so rather than blaming the token', () => {
  assert.match(ghFailure({ status: 422, text: '{"message":"ERROR_TYPE_QUERY_PARSING_FATAL unable to parse query!"}' }), /unable to parse query.*could not parse the query/);
});

test('GitHub code search: a 422 names GitHub\'s reason and the token kind to fix it, on every rule-repo lane', async () => {
  const cov = await checkCoverage({ cves: [CVE], fetchImpl: fakeNet({ ghStatus: 422 }), githubToken: 'tok', ...quick });
  for (const id of ['sigma', 'elastic_rules', 'splunk_escu']) {
    const l = byId(cov, id);
    assert.equal(l.status, 'check failed');
    assert.match(l.detail, /HTTP 422 — Validation Failed; The listed users and repositories cannot be searched/, l.detail);
    assert.match(l.detail, /classic token/, 'says what kind of token code search accepts');
  }
  assert.equal(ghFailure({ status: 403, text: '{"message":"API rate limit exceeded"}' }), 'HTTP 403 — API rate limit exceeded (code search rate limit; re-asked next sweep)');
  assert.equal(ghFailure({ status: 500, text: '<html>' }), 'HTTP 500');
});

test('diff, staleness and the rendered table', () => {
  const a = { checked_at: '2026-10-27T12:00:00Z', lanes: [{ id: 'x', name: 'X', status: 'nothing found', detail: '' }, { id: 'y', name: 'Y', status: 'check failed', detail: '' }, { id: 'z', name: 'Z', status: 'published', detail: '' }] };
  const b = { checked_at: '2026-10-28T12:00:00Z', lanes: [{ id: 'x', name: 'X', status: 'published', detail: 'rule 7' }, { id: 'y', name: 'Y', status: 'nothing found', detail: '' }, { id: 'z', name: 'Z', status: 'published', detail: '' }], summary: { published: 2, nothing: 1, failed: 0, unchecked: 0 } };
  assert.deepEqual(diffCoverage(a, b), ['X: nothing found → published (rule 7)'], 'a lane recovering from a failed check is not a change');
  assert.deepEqual(diffCoverage(null, b), []);
  assert.deepEqual(diffCoverage({ ...a, exposure: { products: [] } }, { ...b, lanes: a.lanes, exposure: { products: ['widgetry:widget_server'] } }), ['Exposure queries: NVD now names widgetry:widget_server (Shodan and Censys product queries added)']);
  assert.equal(coverageStale(null), true);
  assert.equal(coverageStale(b, Date.parse('2026-10-28T13:00:00Z')), true, 'a check stored before the exposure block existed is re-asked');
  assert.equal(coverageStale({ ...b, exposure: null }, Date.parse('2026-10-28T13:00:00Z')), false);
  assert.equal(coverageStale({ ...b, exposure: null }, Date.parse('2026-10-28T12:00:00Z') + RECHECK_MS), true);
  const html = coverageTable({ ...b, lanes: [{ id: 'x', category: 'WAF / edge', name: 'Cloudflare', status: 'published', detail: 'rule <7>', url: 'https://cf.example.test/' }, { id: 'q', category: 'VM scanners', name: 'Qualys', status: 'nothing found', detail: 'none', url: 'https://q.example.test/' }] });
  assert.match(html, /<a href="https:\/\/cf\.example\.test\/">Cloudflare<\/a>/);
  assert.match(html, /rule &lt;7&gt;/);
  assert.doesNotMatch(html, /<a href="https:\/\/q\.example\.test\/">/, '"nothing found" rows stay unlinked');
  assert.match(html, /2 published, 1 nothing found/);
});

// ---- Nuclei templates: every CVE folder, and what a card does with one -------------------------

const nucleiLane = async (nuclei) => {
  const net = fakeNet({ nuclei });
  const cov = await checkCoverage({ cves: [CVE], fetchImpl: net, githubToken: '', ...quick });
  return { cov, lane: byId(cov, `nuclei:${CVE}`), asked: net.calls.filter((u) => u.includes('nuclei-templates')) };
};
const inFolder = (folder) => (u, ok, miss) => (u.includes(`/main/${folder}/2026/${CVE}.yaml`) ? ok('id: x') : miss());

test('Nuclei: the http folder is asked first and alone when it has the template; a template in any other CVE folder is found', async () => {
  assert.deepEqual(NUCLEI_FOLDERS.map((f) => f.folder), ['http/cves', 'network/cves', 'javascript/cves', 'code/cves', 'headless/cves', 'dast/cves', 'websocket/cves', 'http/javascript/cves']);
  const http = await nucleiLane(inFolder('http/cves'));
  assert.deepEqual([http.lane.status, http.lane.detail, http.lane.url], ['published', 'template in nuclei-templates (main): http/cves', `https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml`]);
  assert.deepEqual(http.asked, [`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2026/${CVE}.yaml`], 'one request when the usual folder has it');
  for (const { folder } of NUCLEI_FOLDERS.slice(1)) {
    const r = await nucleiLane(inFolder(folder));
    assert.deepEqual([r.lane.status, r.lane.detail, r.lane.url], ['published', `template in nuclei-templates (main): ${folder}`, `https://github.com/projectdiscovery/nuclei-templates/blob/main/${folder}/2026/${CVE}.yaml`], folder);
    assert.equal(r.asked.length, NUCLEI_FOLDERS.length); assert.ok(r.asked[0].includes('/main/http/cves/'), 'http first');
  }
  const none = await nucleiLane(false);
  assert.equal(none.lane.status, 'nothing found'); assert.equal(none.asked.length, NUCLEI_FOLDERS.length, 'nothing found only after every folder said so');
  assert.match(none.lane.detail, /^no template in any CVE folder \(http, network, javascript, code, headless, dast, websocket, http\/javascript\)$/);
});

test('Nuclei: a folder that cannot be read is a failed check, never "nothing found"; a template found elsewhere still counts', async () => {
  const down = (folder, hit = null) => (u, ok, miss) => (u.includes(`/main/${folder}/`) ? new Response('', { status: 503 }) : hit && u.includes(`/main/${hit}/`) ? ok('id: x') : miss());
  const first = await nucleiLane(down('http/cves'));
  assert.deepEqual([first.lane.status, first.lane.detail, first.asked.length], ['check failed', 'HTTP 503 for http/cves', 1]);
  const later = await nucleiLane(down('code/cves'));
  assert.deepEqual([later.lane.status, later.lane.detail], ['check failed', 'HTTP 503 for code/cves']);
  const found = await nucleiLane(down('code/cves', 'network/cves'));
  assert.equal(found.lane.status, 'published'); assert.match(found.lane.url, /\/blob\/main\/network\/cves\//);
  const thrown = await nucleiLane((u, ok, miss) => { if (u.includes('/main/dast/cves/')) throw new Error('socket hang up'); return miss(); });
  assert.deepEqual([thrown.lane.status, thrown.lane.detail], ['check failed', 'socket hang up for dast/cves']);
});

test('Nuclei: a found template becomes a check for the reader\'s own hosts, with the flag its kind needs and a placeholder for the hosts', async () => {
  const of = async (folder) => nucleiTemplates((await nucleiLane(inFolder(folder))).cov);
  assert.deepEqual(await of('http/cves'), [{ cve: CVE, path: `http/cves/2026/${CVE}.yaml`, url: `https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml`, flag: '', command: `nuclei -t http/cves/2026/${CVE}.yaml -l <your-hosts.txt>` }]);
  assert.equal((await of('network/cves'))[0].command, `nuclei -t network/cves/2026/${CVE}.yaml -l <your-hosts.txt>`);
  assert.equal((await of('http/javascript/cves'))[0].command, `nuclei -t http/javascript/cves/2026/${CVE}.yaml -l <your-hosts.txt>`);
  assert.equal((await of('code/cves'))[0].command, `nuclei -t code/cves/2026/${CVE}.yaml -code -l <your-hosts.txt>`);
  assert.equal((await of('headless/cves'))[0].command, `nuclei -t headless/cves/2026/${CVE}.yaml -headless -l <your-hosts.txt>`);
  assert.equal((await of('dast/cves'))[0].command, `nuclei -t dast/cves/2026/${CVE}.yaml -dast -l <your-hosts.txt>`);
  assert.deepEqual(nucleiTemplates((await nucleiLane(false)).cov), [], 'nothing found: nothing to run');
  assert.deepEqual(nucleiTemplates(null), []);
  // a check stored before the folder was named reads the same; a link that is not a template path is not run
  const stored = (url, status = 'published') => ({ lanes: [{ id: `nuclei:${CVE}`, status, detail: 'template in nuclei-templates (main)', url }] });
  assert.equal(nucleiTemplates(stored(`https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml`))[0].path, `http/cves/2026/${CVE}.yaml`);
  assert.deepEqual(nucleiTemplates(stored('https://github.com/projectdiscovery/nuclei-templates/tree/main/http/cves/2026')), []);
  assert.deepEqual(nucleiTemplates(stored(`https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml; rm -rf x`)), [], 'nothing after the file name reaches a command');
  assert.deepEqual(nucleiTemplates(stored(`https://github.com/someone-else/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml`)), [], 'only the project\'s own repository');
  assert.deepEqual(nucleiTemplates(stored(`https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/${CVE}.yaml`, 'check failed')), []);
  assert.match(NUCLEI_ADVICE, /only against systems you own or are authorised to test/); assert.match(NUCLEI_ADVICE, /read the template first/); assert.match(NUCLEI_ADVICE, /anyone can run the same check/);
});

test('Nuclei: a template appearing is said with what it means; an AI card page says what to do with it, and says nothing without one', async () => {
  const before = (await nucleiLane(false)).cov; const after = (await nucleiLane(inFolder('javascript/cves'))).cov;
  assert.deepEqual(diffCoverage(before, after).filter((x) => x.includes('Nuclei')), [`Nuclei template · ${CVE}: nothing found → published (template in nuclei-templates (main): javascript/cves). Anyone can now scan for this: check your own hosts first (Exposure tab)`]);
  assert.deepEqual(diffCoverage(after, after), []);
  const row = (coverage) => ({ id: 'd1', version: 1, status: 'promoted', promoted_slug: 'widgetry-2026', score: 9, reasons: [], created_at: '2026-10-28T13:00:00Z', title: 'Widgetry RCE', draft: { title: 'Widgetry RCE', lane: 'Patch now', verdict: 'Patch today.', cves: [CVE], coverage } });
  const page = draftBody(row(after), { published: true });
  const at = page.indexOf('<h3>Check your own hosts</h3>');
  assert.ok(at > 0 && at < page.indexOf('<h3>Detection coverage — checked automatically</h3>'), 'above the coverage table');
  assert.ok(page.includes(`A public Nuclei template exists for <a href="https://github.com/projectdiscovery/nuclei-templates/blob/main/javascript/cves/2026/${CVE}.yaml">${CVE}</a>.`));
  assert.ok(page.includes(`<pre>nuclei -t javascript/cves/2026/${CVE}.yaml -l &lt;your-hosts.txt&gt;</pre>`), 'the placeholder is escaped, not a tag');
  assert.ok(page.includes('Run it only against systems you own or are authorised to test'));
  assert.ok(!draftBody(row(before), { published: true }).includes('Check your own hosts'));
  assert.ok(!draftBody(row(null), { published: true }).includes('Check your own hosts'));
});

// ---- the Vendor row: the advisory the CVE's own record points to ----------------------------------------
const nvdRecord = (over = {}) => ({ vulnerabilities: [{ cve: { id: CVE, published: '2026-10-22T00:00:00', sourceIdentifier: 'productcert@vendor.example.test', references: [], ...over } }] });

test('vendor advisories from a CVE record: the assigner\'s own page or one NVD tagged, never NVD itself, a file or a stranger\'s page', () => {
  const own = { url: 'https://cert.vendor.example.test/advisories/a-1.html', source: 'productcert@vendor.example.test' };
  assert.deepEqual(nvdVendorAdvisories(nvdRecord({ references: [own] })), [{ url: own.url, by: 'listed in the CVE record by its assigner (vendor.example.test)' }]);
  const tagged = { url: 'https://other.example.test/bulletin/7', source: 'cve@mitre.example.test', tags: ['Vendor Advisory'] };
  assert.deepEqual(nvdVendorAdvisories(nvdRecord({ references: [own, tagged] })).map((a) => a.by), ['tagged a vendor advisory by NVD', 'listed in the CVE record by its assigner (vendor.example.test)'], 'NVD\'s own tag comes first');
  for (const [why, ref] of [
    ['a machine-readable copy', { ...own, url: 'https://cert.vendor.example.test/csaf/a-1.json' }],
    ['a PDF', { ...own, url: 'https://cert.vendor.example.test/a-1.pdf' }],
    ['plain http', { ...own, url: 'http://cert.vendor.example.test/a-1.html' }],
    ['a page on another domain, untagged', { ...own, url: 'https://news.example.test/story' }],
    ['a look-alike domain', { ...own, url: 'https://evilvendor.example.test.attacker.example.test/a' }],
    ['a reference someone else added on the vendor\'s domain', { ...own, source: 'someone@else.example.test' }],
    ['NVD itself, even tagged', { url: `https://nvd.nist.gov/vuln/detail/${CVE}`, source: 'x', tags: ['Vendor Advisory'] }],
    ['not a URL', { ...own, url: 'see the vendor' }],
  ]) assert.deepEqual(nvdVendorAdvisories(nvdRecord({ references: [ref] })), [], why);
  assert.deepEqual(nvdVendorAdvisories(nvdRecord({ sourceIdentifier: '134c704f-9b21-4f2e-91b3-4a467353bcc0', references: [own] })), [], 'an assigner with no domain: only a tag counts');
  assert.equal(nvdVendorAdvisories(nvdRecord({ references: [1, 2, 3].map((n) => ({ ...own, url: `https://cert.vendor.example.test/a-${n}.html` })) })).length, 2, 'at most two a CVE');
  assert.deepEqual(nvdVendorAdvisories(null), []); assert.deepEqual(nvdVendorAdvisories({}), []);
});

test('the Vendor row links the advisory the CVE record points to; NVD among the sources is never the vendor', async () => {
  const withRecord = (record) => { const base = fakeNet(); const impl = async (url, opts) => (String(url).includes('services.nvd.nist.gov') ? new Response(JSON.stringify(record), { status: 200 }) : base(url, opts)); return impl; };
  const adv = 'https://cert.vendor.example.test/advisories/a-1.html';
  const record = nvdRecord({ references: [{ url: adv, source: 'productcert@vendor.example.test' }] });
  const nvdPage = `https://nvd.nist.gov/vuln/detail/${CVE.toLowerCase()}`;
  // the case that prompted it: press coverage and NVD among the sources, the vendor's page only in the record
  const cov = await checkCoverage({ cves: [CVE], sources: ['https://news.example.test/story', nvdPage], fetchImpl: withRecord(record), githubToken: '', ...quick });
  assert.deepEqual([byId(cov, 'vendor').status, byId(cov, 'vendor').url], ['published', adv]);
  assert.equal(byId(cov, 'vendor').detail, `${CVE}: listed in the CVE record by its assigner (vendor.example.test); not among the thread's sources`);
  assert.deepEqual(cov.vendor_advisories, [{ url: adv, by: 'listed in the CVE record by its assigner (vendor.example.test)', cve: CVE, known: false }]);
  // the brief linked it already
  const known = await checkCoverage({ cves: [CVE], sources: [`${adv}?utm=x`], fetchImpl: withRecord(record), githubToken: '', ...quick });
  assert.match(byId(known, 'vendor').detail, /; among the thread's sources$/); assert.equal(known.vendor_advisories[0].known, true);
  // a record that lists none: NVD among the sources no longer fills the row; a CERT page still does
  const none = await checkCoverage({ cves: [CVE], sources: ['https://news.example.test/story', nvdPage], fetchImpl: withRecord(nvdRecord()), githubToken: '', ...quick });
  assert.equal(byId(none, 'vendor').status, 'nothing found'); assert.equal(none.vendor_advisories, undefined);
  const cert = await checkCoverage({ cves: [CVE], sources: [nvdPage, 'https://www.cisa.gov/news-events/alerts/x'], fetchImpl: withRecord(nvdRecord()), githubToken: '', ...quick });
  assert.deepEqual([byId(cert, 'vendor').status, byId(cert, 'vendor').url], ['published', 'https://www.cisa.gov/news-events/alerts/x']);
  // NVD unreachable: the row falls back to the sources and nothing throws
  const down = await checkCoverage({ cves: [CVE], sources: ['https://www.cisa.gov/news-events/alerts/x'], fetchImpl: fakeNet({ nvd: false }), githubToken: '', ...quick });
  assert.equal(byId(down, 'vendor').url, 'https://www.cisa.gov/news-events/alerts/x');
});

// ---- a campaign with no CVE: matched by its own name (2026-12-08) ---------------------------------

const D1 = 'Mon, 07 Dec 2026 10:00:00 GMT';
const nameHits = (terms, posts, now = Date.parse('2026-12-08T15:00:00Z')) => matchItems(feedItems(rss(posts.map((p, i) => ({ link: `https://s1.example.test/${i}`, date: D1, ...p })))), { cves: [], ...nameRule(terms), since: now - 45 * 86400_000 })
  .map((h) => [Number(h.link.split('/').pop()), h.where, h.named.join('+')]);

test('no CVE: a platform word met in passing is not coverage; the campaign\'s own name in a title, or two of its terms in the text, is', () => {
  const T = ['Widgetry', 'GitHub'];
  assert.deepEqual(subjectTerms(T), ['Widgetry']); assert.deepEqual(subjectTerms(['GitHub']), ['GitHub'], 'a platform name is the subject when there is no other');
  assert.deepEqual(nameHits(T, [
    { title: 'What defenders need to know about an agent framework', body: 'The framework is published on GitHub.' },      // 0: the post that filled the table
    { title: 'What still works against GitHub Actions', body: 'Pull request triggers.' },                               // 1: the platform in a title
    { title: 'Widgetry build systems breached', body: 'Bot accounts pushed workflows.' },                               // 2: its own name in a title
    { title: 'Week in review', body: 'Widgetry said two of its GitHub bot accounts were hijacked.' },                   // 3: both terms in the text
    { title: 'Secrets managers compared', body: 'Widgetry Vault is one option among several.' },                        // 4: its name alone, in passing
    { title: 'Widgetry year in review', body: 'An older post.', date: 'Mon, 01 Jan 2024 10:00:00 GMT' },                // 5: before the campaign
  ]), [[2, 'title', 'Widgetry'], [3, 'text', 'Widgetry+GitHub']]);
  // a name shaped like a name carries a title on its own beside plain words; plain words need each other
  assert.deepEqual(nameHits(['Widget2Shell', 'Backup', 'Remote'], [
    { title: 'Why plans fail', body: 'Backup and remote work.' },
    { title: 'Widget2Shell in the wild', body: '' },
    { title: 'Remote Backup appliances under attack', body: '' },
    { title: 'A roundup', body: 'Widget2Shell hit Backup servers.' },
  ]), [[1, 'title', 'Widget2Shell'], [2, 'title', 'Backup+Remote'], [3, 'text', 'Widget2Shell+Backup']]);
  // plain words somewhere in a long post are not the campaign, unless the title is about one of them
  assert.deepEqual(nameHits(['Teams', 'Quick', 'Assist'], [
    { title: 'Answering the post-quantum call', body: 'Security teams want quick wins; Teams can help.' },
    { title: 'Quick Assist abused after Teams calls', body: '' },
    { title: 'Help-desk scams on Teams', body: 'The caller asks the user to open Quick Assist.' },
  ]), [[1, 'title', 'Teams+Quick+Assist'], [2, 'text', 'Teams+Quick+Assist']]);
  // one term: matched by it, title or text; known only by a platform's name: titles alone
  assert.deepEqual(nameHits(['Widgetry'], [{ title: 'Notes', body: 'Widgetry was breached.' }, { title: 'Widgetry breach', body: '' }]), [[0, 'text', 'Widgetry'], [1, 'title', 'Widgetry']]);
  assert.deepEqual(nameHits(['GitHub'], [{ title: 'Notes', body: 'The tool is on GitHub.' }, { title: 'GitHub accounts hijacked', body: '' }]), [[1, 'title', 'GitHub']]);
  // the words a headline opens with are never terms
  assert.deepEqual(coverageTerms({ title: 'Hijacked Widgetry accounts push Malicious workflows; Public exploit Suspected' }), ['Widgetry']);
});

test('no CVE: the row says which name was found and where; it no longer claims a title it did not read', () => {
  const hit = (where, named) => ({ how: 'name', where, named });
  assert.equal(nameNote([hit('title', ['Widgetry'])]), 'names Widgetry in the title; matched by name: the campaign has no CVE');
  assert.equal(nameNote([hit('text', ['Widgetry', 'GitHub'])]), 'mentions Widgetry and GitHub in its text; matched by name: the campaign has no CVE');
  assert.equal(nameNote([hit('title', ['Widgetry']), hit('text', ['Widgetry', 'GitHub'])]), 'names Widgetry in the title or mentions Widgetry and GitHub in its text; matched by name: the campaign has no CVE');
  assert.equal(nameNote([hit('title', ['Widget2Shell'])], { cve: true }), 'names Widget2Shell in the title; the feed text carries no CVE id');
});

test('no CVE: end to end, an unrelated post is "nothing found", the platform is not searched in the rule repositories, and the check carries its version', async () => {
  const post = (title, body) => [{ title, link: 'https://www.sentinelone.com/blog/x', date: new Date().toUTCString(), body }];
  const net = fakeNet({ s1BlogItems: post('An agent framework unmasked', 'Its code is on GitHub.') });
  const cov = await checkCoverage({ cves: [], terms: ['Widgetry', 'GitHub'], fetchImpl: net, githubToken: 'tok', ...quick });
  assert.equal(cov.v, COVERAGE_V);
  assert.equal(byId(cov, 'sentinelone_blog').status, 'nothing found');
  assert.equal(byId(cov, 'unit42').status, 'published'); assert.match(byId(cov, 'unit42').detail, /^A post about Widgetry \(names Widgetry in the title; matched by name: the campaign has no CVE\)$/);
  const q = net.calls.filter((u) => u.includes('api.github.com/search/code')).map((u) => decodeURIComponent(u).replace(/.*[?&]q=/, '').replace(/ repo:.*/, ''));
  assert.deepEqual(q, ['Widgetry'], '"GitHub" alone found every rule about GitHub');
  const both = await checkCoverage({ cves: [], terms: ['Widgetry', 'GitHub'], fetchImpl: fakeNet({ s1BlogItems: post('Week in review', 'Widgetry said its GitHub bot accounts were hijacked.') }), githubToken: '', ...quick });
  assert.match(byId(both, 'sentinelone_blog').detail, /^Week in review \(mentions Widgetry and GitHub in its text; matched by name: the campaign has no CVE\)$/);
  // a stored check of a no-CVE campaign from before the rule is asked again at once; one with a CVE, or already on the rule, waits its day
  const now = Date.now();
  const old = { checked_at: new Date(now - 3600_000).toISOString(), cves: [], terms: ['Widgetry', 'GitHub'], lanes: [], summary: {}, exposure: null };
  assert.equal(coverageStale(old, now, { shodanKey: '' }), true);
  assert.equal(coverageStale({ ...old, v: COVERAGE_V }, now, { shodanKey: '' }), false);
  assert.equal(coverageStale({ ...old, cves: [CVE] }, now, { shodanKey: '' }), false);
  assert.equal(coverageStale({ ...old, terms: [] }, now, { shodanKey: '' }), false);
});

test('the vendor row: the affected vendor\'s own site is told by its name in the host, and its statement is preferred to its product pages', async () => {
  const T = ['Widgetry', 'GitHub'];
  assert.equal(vendorHost('https://discuss.widgetry.example.test/t/bulletin/1', T), true);
  assert.equal(vendorHost('https://github.com/widgetry/server', T), false, 'the platform is not the vendor');
  assert.equal(vendorHost('https://github.com/x', ['GitHub']), true, 'unless the campaign is about the platform itself');
  assert.equal(vendorHost('https://news.example.test/widgetry-breach', T), false, 'the name in a path is some outlet writing about it');
  assert.equal(vendorHost('javascript:alert(1)', T), false); assert.equal(vendorHost('https://abc.example.test/', ['Abc']), false, 'too short to tell');
  const now = Date.parse('2026-12-08T15:00:00Z');
  const links = ['https://developer.widgetry.example.test/docs/lock-files', 'https://discuss.widgetry.example.test/t/security-notice-2021-12-key-exposure/23512',
    'https://discuss.widgetry.example.test/t/security-update-2026-64-regarding-ci-systems/78844', 'https://research.example.test/blog/stolen-widgetry-keys'];
  assert.equal(vendorLink(links, T, { now }), links[2], 'a security path with this year in it');
  assert.equal(vendorLink(links, T, { now, skip: [links[2]] }), links[1]);
  assert.equal(vendorLink([links[0], 'https://www.widgetry.example.test/', 'https://www.widgetry.example.test/tag/news/'], T, { now }), null, 'a product page is not a statement');
  // in the table: its own page among the card's sources outranks "nothing found" and any research host
  const none = await checkCoverage({ cves: [], terms: T, sources: ['https://news.example.test/a'], fetchImpl: fakeNet(), githubToken: '', now, ...quick });
  assert.equal(byId(none, 'vendor').status, 'nothing found');
  const cov = await checkCoverage({ cves: [], terms: T, sources: ['https://news.example.test/a', 'https://www.cisa.gov/news-events/alerts/x', links[0], links[2]], fetchImpl: fakeNet(), githubToken: '', now, ...quick });
  assert.deepEqual([byId(cov, 'vendor').status, byId(cov, 'vendor').url], ['published', links[2]]);
  assert.match(byId(cov, 'vendor').detail, /^the vendor's own page among the card's sources: /);
});

test('Cortex Xpanse: the row reads the Attack Surface Rule from the Unit 42 post that names the campaign; the product in a page menu is not a finding; a rule once read stays (2026-12-09)', async () => {
  const menu = '<nav><a>Cortex XDR</a><a>Cortex Xpanse</a></nav>';
  const brief = `<html>${menu}<script>var x = "the Wrong Thing Attack Surface Rule";</script><p>Customers can enable alerting on this risk by ensuring that the <b>Widgetry&nbsp;Web Server</b> Attack Surface Rule is enabled in Cortex Xpanse.</p></html>`;
  assert.equal(xpanseRule(brief), 'Widgetry Web Server');
  assert.equal(xpanseRule(`<html>${menu}<p>Cortex Xpanse counted 1,200 exposed servers.</p></html>`), null, 'the product named without a rule');
  assert.equal(xpanseRule(`${menu}<p>ensure that the Widgetry Gateway and Widgetry VPN Attack Surface Rules are enabled</p>`), 'Widgetry Gateway and Widgetry VPN');
  assert.equal(xpanseRule(`${menu}<p>An Attack Surface Rule for this exists.</p>`), '', 'a rule stated in a shape this cannot read');
  assert.equal(xpanseRule(''), null);

  const base = fakeNet();
  const post = 'https://unit42.paloaltonetworks.com/widget2shell/';
  const world = ({ feed = [{ title: `Threat Brief: Widget2Shell (${CVE})`, link: post }], page = brief, pageStatus = 200 } = {}) => {
    const asked = [];
    const net = async (url, opts = {}) => {
      const u = String(url);
      if (u === post) { asked.push(u); return new Response(page, { status: pageStatus, headers: { 'content-type': 'text/html' } }); }
      if (u.includes('unit42')) return new Response(rss(feed), { status: 200, headers: { 'content-type': 'application/rss+xml' } });
      return base(url, opts);
    };
    return { net, asked };
  };
  const a = world();
  const cov = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell'], fetchImpl: a.net, githubToken: '' });
  const row = byId(cov, 'xpanse');
  assert.equal(row.status, 'published'); assert.equal(row.category, 'Attack surface'); assert.equal(row.name, 'Palo Alto Cortex Xpanse'); assert.equal(row.url, post);
  assert.equal(row.detail, `Attack Surface Rule "Widgetry Web Server", named in the Unit 42 post: Threat Brief: Widget2Shell (${CVE})`);
  assert.deepEqual(a.asked, [post], 'one page, the matching post');
  const lanes = cov.lanes.map((l) => l.category);
  assert.ok(lanes.indexOf('Attack surface') > lanes.indexOf('VM scanners') && lanes.indexOf('Attack surface') < lanes.lastIndexOf('EDR / endpoint VM'), 'listed after the scanners');

  // a post that names the campaign and no rule: nothing found, and it says which post was read
  const none = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell'], fetchImpl: world({ page: `<html>${menu}<p>Patch now.</p></html>` }).net, githubToken: '' });
  assert.equal(byId(none, 'xpanse').status, 'nothing found'); assert.match(byId(none, 'xpanse').detail, /^the Unit 42 post names no Xpanse Attack Surface Rule: Threat Brief/);
  // no post at all: no page is fetched
  const b = world({ feed: [{ title: 'Something else', link: 'https://unit42.paloaltonetworks.com/else/' }] });
  const quiet = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell'], fetchImpl: b.net, githubToken: '' });
  assert.equal(byId(quiet, 'xpanse').status, 'nothing found'); assert.match(byId(quiet, 'xpanse').detail, /^no Unit 42 post names it among the feed's 1 newest items/); assert.deepEqual(b.asked, []);
  // the brief has left the 15-post feed: the rule read earlier stays, and nothing reports a change
  const later = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell'], fetchImpl: b.net, githubToken: '', prev: cov });
  assert.deepEqual(byId(later, 'xpanse'), row);
  assert.ok(!diffCoverage(cov, later).some((x) => /Xpanse/.test(x)));
  // the post could not be read: a failed check, not a finding
  const down = await checkCoverage({ cves: [CVE], terms: ['Widget2Shell'], fetchImpl: world({ pageStatus: 503 }).net, githubToken: '' });
  assert.equal(byId(down, 'xpanse').status, 'check failed'); assert.equal(byId(down, 'xpanse').detail, 'Unit 42 post: HTTP 503');
  // a link off Unit 42's site is not fetched
  const off = await checkCoverage({ terms: ['Widgetry'], fetchImpl: fakeNet(), githubToken: '' });
  assert.equal(byId(off, 'unit42').status, 'published'); assert.equal(byId(off, 'xpanse').status, 'not checkable');
  // a row that is new on a card is not announced as a change
  assert.deepEqual(diffCoverage({ ...cov, lanes: cov.lanes.filter((l) => l.id !== 'xpanse') }, cov).filter((x) => /Xpanse/.test(x)), []);
});
