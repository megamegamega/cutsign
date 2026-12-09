import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findUpdatedStory, isNovelBehavior, fingerprint, linkSiblings, actorNames, titleNames, specificIocIds, SHARED_IOC_MAX_SEEN, subjectCves } from '../lib/diff.js';
import { relinkUnlinked, LINK_RULE } from '../lib/pipeline.js';
import { memoryStore } from '../lib/store-memory.js';
import { intake } from '../lib/intake.js';
import { driveRuns } from '../lib/pipeline.js';
import { fixtureMessage, withHeaders, fakeFetch, installFakeLLM, defaultResponder, captureOutputs, NETSCALER_EXTRACTION, emptyExtraction } from './helpers.js';

const prior = (o) => ({ story: { id: o.id, created_at: o.at || '2026-10-18T12:00:00Z', cves: [], threat_actor: null, malware_family: null, ...o }, iocIds: new Set(o.iocs || []) });

test('update matching: shared CVE, specific malware, or actor + shared IoC', () => {
  const today = { cves: ['CVE-2026-88779'], threat_actor: 'APT28', malware_family: 'Hookedge' };
  assert.equal(findUpdatedStory(today, new Set(), [prior({ id: 'a', cves: ['cve-2026-88779'] })])?.id, 'a');
  assert.equal(findUpdatedStory({ malware_family: 'Hookedge' }, new Set(), [prior({ id: 'b', malware_family: 'HookEdge' })])?.id, 'b');
  // actor alone is not enough…
  assert.equal(findUpdatedStory({ threat_actor: 'APT28' }, new Set(['x']), [prior({ id: 'c', threat_actor: 'apt28' })]), null);
  // …actor plus a shared IoC is
  assert.equal(findUpdatedStory({ threat_actor: 'APT28' }, new Set(['x']), [prior({ id: 'd', threat_actor: 'APT28', iocs: ['x'] })])?.id, 'd');
  // generic malware names never match
  assert.equal(findUpdatedStory({ malware_family: 'XMRig' }, new Set(), [prior({ id: 'e', malware_family: 'xmrig' })]), null);
  // most recent wins
  const two = [prior({ id: 'old', cves: ['CVE-1-1'], at: '2026-10-10T00:00:00Z' }), prior({ id: 'new', cves: ['CVE-1-1'], at: '2026-10-19T00:00:00Z' })];
  assert.equal(findUpdatedStory({ cves: ['CVE-1-1'] }, new Set(), two).id, 'new');
  assert.equal(fingerprint({ cves: ['CVE-2026-1'], threat_actor: 'UNC5820', malware_family: 'ransomware' }), 'cve:CVE-2026-1|actor:unc5820');
});

test('same-brief siblings: the later item updates the earlier, the group takes its strongest priority, unrelated items untouched', () => {
  const row = (id, o) => ({ id, ordinal: 0, created_at: '2026-10-29T11:30:00Z', cves: [], threat_actor: null, malware_family: null, priority: 3, priority_reason: 'r', first_published_at: null, updates_story_id: null, ...o });
  // two outlets' takes on one campaign: the one published first is the original, whatever the brief order
  const thn = row('thn', { ordinal: 2, cves: ['CVE-2026-41709'], threat_actor: 'Warp Panda', priority: 1, first_published_at: '2026-10-29' });
  const sw = row('sw', { ordinal: 7, cves: ['CVE-2026-41709', 'CVE-2026-59309'], threat_actor: 'Warp Panda', priority: 2, priority_reason: 'no huntable patterns', first_published_at: '2026-10-29' });
  const other = row('other', { ordinal: 4, cves: ['CVE-2026-1'], priority: 2 });
  const p = linkSiblings([sw, other, thn]);
  assert.deepEqual(p.get('sw'), { updates_story_id: 'thn', priority: 1, priority_reason: 'no huntable patterns (raised to P1: the same brief carries a P1 item on this campaign)' }, 'brief order breaks the tie on the same publication day');
  assert.equal(p.has('thn'), false, 'the original keeps its row');
  assert.equal(p.has('other'), false);
  // a third item chains to the nearest earlier sibling; an item that already updates yesterday's row keeps that link only when no sibling precedes it
  const late = row('late', { ordinal: 9, cves: ['CVE-2026-59309'], first_published_at: '2026-10-29', updates_story_id: 'yesterday' });
  const q = linkSiblings([thn, sw, late]);
  assert.equal(q.get('late').updates_story_id, 'sw', 'links to the sibling it shares a CVE with, keeping the chain linear');
  assert.equal(q.get('late').priority, 1, 'the whole chain is one group');
  // actor alone never links siblings either
  assert.equal(linkSiblings([row('a', { threat_actor: 'APT28' }), row('b', { ordinal: 1, threat_actor: 'APT28' })]).size, 0);
  // level priorities: nothing to change (a second pass is a no-op)
  assert.equal(linkSiblings([thn, { ...sw, priority: 1 }]).get('sw').priority, undefined);
});

test('two items in one brief on one campaign: linked, labelled, and the P2 rises to its sibling\'s P1', async () => {
  const out = captureOutputs();
  const store = memoryStore();
  // the retailer item is a second outlet's take on the NetScaler campaign (shares the CVE), rated P2 on its own
  installFakeLLM((user, n, req) => /Some retailer/.test(user) && req?.schemaName !== 'proposal'
    ? { ...emptyExtraction('Retailer outlet on the NetScaler campaign', 2), story: { ...emptyExtraction('x', 2).story, title: 'Retailer outlet on the NetScaler campaign', cves: ['CVE-2026-88779'], earliest_published: '2026-10-21' } }
    : defaultResponder(user, n, req));
  await intake(store, { messages: [fixtureMessage('netscaler-style.eml')] });
  await driveRuns(store, { fetchImpl: fakeFetch() });
  const t = store._tables;
  const ns = t.stories.find((s) => s.title.startsWith('NetScaler'));
  const rt = t.stories.find((s) => s.title.startsWith('Retailer outlet'));
  assert.equal(rt.updates_story_id, ns.id, 'the later-published item updates the earlier one');
  assert.equal(ns.updates_story_id, null);
  assert.equal(rt.priority, 1, 'takes the sibling\'s P1');
  assert.match(rt.priority_reason, /raised to P1: the same brief carries a P1 item/);
  assert.equal(t.runs[0].counts.story_siblings, 1);
  assert.match(out.emails[0].html, /continues an earlier item in today's brief/, 'labelled as a same-brief continuation, not as an update to today\'s date');
});

test('behavior novelty tolerates small changes in the command list', () => {
  const was = { pattern_kind: 'discovery_burst', parent: 'nsppe', children: ['whoami', 'id', 'uname -a', 'cat /etc/passwd'] };
  assert.equal(isNovelBehavior({ ...was, children: ['whoami', 'id', 'uname -a'] }, [was]), false);
  assert.equal(isNovelBehavior({ ...was, parent: 'httpd' }, [was]), true);
  assert.equal(isNovelBehavior({ ...was, pattern_kind: 'download_cradle' }, [was]), true);
  assert.equal(isNovelBehavior({ ...was, children: ['net user', 'nltest'] }, [was]), true);
});

test('day two of the same campaign: marked as an update, restated IoCs and known behaviors folded', async () => {
  const out = captureOutputs();
  const store = memoryStore();
  // day 2 adds one new IoC and one new behavior to the same story
  const day2 = structuredClone(NETSCALER_EXTRACTION);
  day2.iocs.push({ type: 'domain', value: 'fresh-c2[.]org', role: 'c2', confidence: 'vendor_stated', context: 'new callback' });
  day2.behaviors.push({ attack_technique: 'T1053.003', pattern_kind: 'persistence_artifact', parent: 'nsppe', children: ['crontab'],
    log_source: 'cron log', time_window: null, vendor_stated: true, source_quote_ref: 'S1: "added a cron entry"' });
  let day = 1;
  installFakeLLM((user) => (/nsppe/.test(user) ? (day === 1 ? NETSCALER_EXTRACTION : day2) : { ...defaultResponder(user) }));

  await intake(store, { messages: [fixtureMessage('netscaler-style.eml')] });
  await driveRuns(store, { fetchImpl: fakeFetch() });
  const first = out.emails[0].html;
  assert.match(first, /<b>New today:<\/b> 2 IoCs · 2 never-seen behaviors/);
  assert.match(first, /★ NEW/);
  assert.doesNotMatch(first, /update to/);

  day = 2;
  await intake(store, { messages: [withHeaders('netscaler-style.eml', { 'Message-ID': '<d2@x>', Subject: '[PIPELINE] Cyber Threat Brief - 2026-10-22' })] });
  await driveRuns(store, { fetchImpl: fakeFetch() });
  const t = store._tables;
  const ns2 = t.stories.find((s) => s.run_id === t.runs[1].id && s.title.startsWith('NetScaler'));
  const ns1 = t.stories.find((s) => s.run_id === t.runs[0].id && s.title.startsWith('NetScaler'));
  assert.equal(ns2.updates_story_id, ns1.id, 'linked to yesterday\'s story via the shared CVE');
  assert.equal(t.runs[1].counts.story_updates >= 1, true);
  const second = out.emails[1].html;
  assert.match(second, /update to 2026-10-21's story/, 'labelled with the earlier brief\'s date');
  assert.match(second, /<b>New today:<\/b> 1 IoCs · 1 never-seen behaviors/);
  assert.match(second, /<b>Restated:<\/b> 2 IoCs/);
  assert.match(second, /fresh-c2\[\.\]org/, 'the new IoC is shown');
  assert.match(second, /Behaviors already reported \(2\)/, 'yesterday\'s behaviors fold away');
  assert.match(second, /★ NEW<\/span>Persistence/, 'the new behavior shows with its readable label');
});

test('update matching: one actor under different alias lists is the same actor; an IoC in common is still required', () => {
  const day1 = prior({ id: 'd1', threat_actor: 'TGR-STA-1128 (CyberAv3ngers, Storm-0784)', iocs: ['ip1', 'ip2'] });
  const day4 = { threat_actor: 'TGR-STA-1128 (Cyber Av3ngers)' };
  assert.equal(findUpdatedStory(day4, new Set(['ip1']), [day1])?.id, 'd1', 'the case that prompted it');
  assert.equal(findUpdatedStory(day4, new Set(['other']), [day1]), null, 'no IoC in common: not linked');
  assert.equal(findUpdatedStory({ threat_actor: 'Storm-0784' }, new Set(['ip2']), [day1])?.id, 'd1', 'an alias alone');
  assert.equal(findUpdatedStory({ threat_actor: 'APT28 aka Fancy Bear' }, new Set(['x']), [prior({ id: 'p', threat_actor: 'Fancy Bear / Forest Blizzard', iocs: ['x'] })])?.id, 'p');
  assert.equal(findUpdatedStory({ threat_actor: 'Storm-0785' }, new Set(['ip2']), [day1]), null, 'a different designator');
  assert.equal(findUpdatedStory({ threat_actor: 'Unknown (state-sponsored)' }, new Set(['ip1']), [prior({ id: 'u', threat_actor: 'unknown threat actors (state-sponsored)', iocs: ['ip1'] })])?.id ?? null, null, 'words that name no one match nothing');
  assert.equal(findUpdatedStory({ threat_actor: 'UNC1 (Abc)' }, new Set(['x']), [prior({ id: 's', threat_actor: 'UNC2 (Abc)', iocs: ['x'] })]), null, 'names under four characters are not names');
  assert.deepEqual([...actorNames('TGR-STA-1128 (Cyber Av3ngers, Storm-0784)')], ['tgrsta1128', 'cyberav3ngers', 'storm0784']);
  assert.deepEqual([...actorNames(null)], []); assert.deepEqual([...actorNames('unknown')], []);
});

test('titleNames: what a title calls its subject; acronyms, CVE ids, months, places and product-name filler are not names', () => {
  const names = (t) => [...titleNames(t)];
  assert.deepEqual(names('Example.Net CloudLink abused to run root commands on routers and KVMs'), ['example.net', 'cloudlink']);
  assert.deepEqual(names('Example.Net admits its own team opened reverse shells during November breach response'), ['example.net']);
  assert.deepEqual(names('Attackers abuse Acme Teams to deliver malware'), ['acme'], 'the first word is capitalised for being first');
  assert.deepEqual(names('Ransomware crews exploit Veeam Backup flaw CVE-2026-1234 in November'), ['veeam']);
  assert.deepEqual(names('Iran-linked TGR-EX-1128 (Example Av3ngers) targets exposed PLCs at US/UK water utilities'), ['tgr-ex-1128', 'example', 'av3ngers']);
  assert.deepEqual(names('Researchers say Chinese state hackers breached United States telecoms'), []);
  assert.deepEqual(names("Flow editor flaw in Widgetry's IoT2050 gateway and Node-RED exploited"), ['widgetry', 'iot2050', 'node-red']);
  assert.deepEqual(names(''), []); assert.deepEqual(names(null), []);
});

test('update matching: a shared specific indicator plus a shared name in the titles links a follow-up that has no CVE, actor or family', () => {
  const first = prior({ id: 'first', title: 'Example.Net CloudLink abused to run root commands on routers and KVMs', iocs: ['ip', 'file', 'common'] });
  const follow = { title: 'Example.Net admits its own team opened reverse shells during November breach response' };
  const iocs = [{ id: 'ip', type: 'ipv4', seen_count: 2 }, { id: 'file', type: 'filename', seen_count: 2 }, { id: 'common', type: 'domain', seen_count: SHARED_IOC_MAX_SEEN + 1 }, { id: 'hash', type: 'sha256' }, null];
  const specific = specificIocIds(iocs);
  assert.deepEqual([...specific].sort(), ['hash', 'ip'], 'network indicators and hashes seen in few briefs; never a file name or a host half the corpus shares');
  assert.equal(findUpdatedStory(follow, new Set(['ip']), [first], { specific })?.id, 'first', 'the case that prompted it');
  assert.equal(findUpdatedStory(follow, new Set(['ip']), [first]), null, 'a caller that does not say which indicators are specific gets the old rules only');
  assert.equal(findUpdatedStory(follow, new Set(['file']), [first], { specific }), null, 'a shared file name ties nothing');
  assert.equal(findUpdatedStory(follow, new Set(['common']), [first], { specific }), null, 'nor does shared infrastructure');
  assert.equal(findUpdatedStory(follow, new Set(['other']), [first], { specific }), null, 'the name alone is not enough');
  assert.equal(findUpdatedStory({ title: 'Other vendor Widgetry reports reverse shells' }, new Set(['ip']), [first], { specific }), null, 'the indicator alone is not enough');
  assert.equal(findUpdatedStory({ title: 'Attackers hit routers and KVMs again' }, new Set(['ip']), [first], { specific }), null, 'acronyms and common words are not a shared name');
  // same-brief siblings take the rule too
  const row = (id, o) => ({ id, ordinal: 0, priority: 2, cves: [], threat_actor: null, malware_family: null, created_at: '2026-12-07T12:00:00Z', ...o });
  const sibs = [row('a', { title: first.story.title }), row('b', { ordinal: 1, title: follow.title })];
  const iocsOf = (id) => new Set(['ip']);
  assert.equal(linkSiblings(sibs, iocsOf, { specific }).get('b')?.updates_story_id, 'a');
  assert.equal(linkSiblings(sibs, iocsOf).size, 0);
});

test('a brief linked under older rules is looked at once more under the current ones: only stories that continue nothing, only earlier stories, existing links untouched', async () => {
  const store = memoryStore();
  const t = store._tables;
  const mk = async (date, counts) => { const brief = await store.insertBrief({ message_id: `m-${date}`, brief_date: date, subject: 'b', received_at: `${date}T11:00:00Z` }); return store.insertRun({ brief_id: brief.id, stage: 'sent', started_at: `${date}T11:30:00Z`, ...(counts ? { counts } : {}) }); };
  const day = (d) => new Date(Date.now() - d * 86400000).toISOString();
  const old = await mk(day(10).slice(0, 10)); const today = await mk(day(0).slice(0, 10)); const tomorrow = await mk(day(-1).slice(0, 10));
  const st = (id, run, at, over = {}) => ({ id, run_id: run.id, ordinal: 1, status: 'extracted', title: 'Story', summary: '', priority: 2, cves: [], threat_actor: null, malware_family: null, raw_iocs: {}, source_urls: [], updates_story_id: null, created_at: at, ...over });
  t.stories.push(st('first', old, day(10), { title: 'Example.Net CloudLink abused to run root commands on routers' }),
    st('cve-prior', old, day(10), { ordinal: 2, title: 'Widgetry flaw exploited', cves: ['CVE-2026-700700'] }),
    st('follow', today, day(0), { title: 'Example.Net admits its own team opened reverse shells' }),
    st('linked', today, day(0), { ordinal: 2, title: 'Example.Net CloudLink advisory revised', updates_story_id: 'cve-prior' }),
    st('alone', today, day(0), { ordinal: 3, title: 'Unrelated Acme story' }),
    st('later', tomorrow, day(-1), { title: 'Example.Net CloudLink abused again' }));
  t.iocs.push({ id: 'ip', type: 'ipv4', value: '203.0.113.9', value_norm: '203.0.113.9', seen_count: 2 });
  for (const sid of ['first', 'follow', 'linked', 'later']) t.story_iocs.push({ story_id: sid, ioc_id: 'ip', role: 'c2' });
  const r = await relinkUnlinked(store, today);
  assert.deepEqual(r, { relinked: 1, ids: ['follow'] });
  assert.equal((await store.getStory('follow')).updates_story_id, 'first', 'linked to the earlier story, not to tomorrow\'s');
  assert.equal((await store.getStory('linked')).updates_story_id, 'cve-prior', 'a link that exists is never changed');
  assert.equal((await store.getStory('alone')).updates_story_id, null);
  assert.equal((await store.getRun(today.id)).counts.link_rule, LINK_RULE);
  // once: marked, the next call reads nothing
  const dead = { ...store, listStories: async () => { throw new Error('no read is expected'); } };
  assert.deepEqual(await relinkUnlinked(dead, await store.getRun(today.id)), { relinked: 0, ids: [] });
  assert.deepEqual(await relinkUnlinked(dead, { id: 'x', counts: { link_rule: LINK_RULE } }), { relinked: 0, ids: [] }, 'a run the pipeline linked under the current rules');
  assert.deepEqual(await relinkUnlinked(dead, null), { relinked: 0, ids: [] });
});

// The four P1 items of the 2026-12-09 brief that were chained into one thread, as the brief carried them
// (public reporting; titles and CVE lists as extracted), and the two earlier days of the Exchange story.
const DEC9 = {
  ex7: { id: 'ex7', cves: ['CVE-2026-145693', 'CVE-2026-42897'], title: 'Microsoft Exchange OWA zero-day CVE-2026-145693 confirmed exploited in the wild per CISA KEV, no permanent patch' },
  ex8: { id: 'ex8', cves: ['CVE-2026-145693'], title: 'CISA adds actively exploited Exchange OWA XSS zero-day CVE-2026-145693 to KEV; no permanent fix yet' },
  ex9: { id: 'ex9', ordinal: 0, first_published_at: '2026-12-08', priority: 1, cves: ['CVE-2026-145693', 'CVE-2026-42897'], title: 'Microsoft Exchange CVE-2026-145693 spoofing flaw exploited with no security update; attempts to deliver script via crafted email unconfirmed' },
  nemesiis: { id: 'nemesiis', ordinal: 1, first_published_at: '2026-12-09', priority: 1, cves: ['CVE-2026-142748'], title: 'NemesIIS (CVE-2026-142748) unauthenticated RCE in IIS/ASP.NET Web Forms; PoC public, no confirmed exploitation in source 1' },
  roundup: { id: 'roundup', ordinal: 2, first_published_at: '2026-12-08', priority: 1, cves: ['CVE-2026-139934', 'CVE-2026-135312', 'CVE-2026-20961', 'CVE-2026-145693', 'CVE-2026-142748'],
    title: 'Microsoft December 2026 Patch Tuesday fixes 1,541 flaws, including exploited Azure API Management zero-day CVE-2026-139934', summary: 'Also lists CVE-2026-20961, CVE-2026-135312, CVE-2026-145693 and CVE-2026-142748.' },
  iis2bleed: { id: 'iis2bleed', ordinal: 21, first_published_at: '2026-12-09', priority: 2, priority_reason: 'Patch-worthy, no exploitation reported.', cves: ['CVE-2026-145705', 'CVE-2026-142748'],
    title: 'IIS2Bleed: HTTP.sys memory disclosure (CVE-2026-145705) chainable to unauthenticated RCE on IIS; no known exploitation', summary: 'Microsoft patched CVE-2026-145705 in HTTP.sys.' },
};

test('subjectCves: the CVEs a story is about are the ones its headline names; a short list stands in for a headline that names none; a roundup is about none', () => {
  const of = (o, opt) => [...subjectCves(o, opt)].sort();
  assert.deepEqual(of(DEC9.iis2bleed), ['CVE-2026-145705'], 'the flaw it mentions as a separate issue is not its subject');
  assert.deepEqual(of(DEC9.roundup), ['CVE-2026-139934'], 'a roundup: only the flaw its headline leads with');
  assert.deepEqual(of(DEC9.ex9), ['CVE-2026-145693']);
  assert.deepEqual(of({ title: 'Vendor zero-day exploited', cves: ['cve-2026-700701'] }), ['CVE-2026-700701'], 'no CVE in the headline: the list of one');
  assert.deepEqual(of({ title: 'Two flaws chained', summary: 'Attackers chain CVE-2026-700701 with a second flaw.', cves: ['CVE-2026-700701', 'CVE-2026-700702'] }), ['CVE-2026-700701'], 'a list of two: the one the summary names');
  assert.deepEqual(of({ title: 'Two flaws chained', summary: 'No ids here.', cves: ['CVE-2026-700701', 'CVE-2026-700702'] }), ['CVE-2026-700701', 'CVE-2026-700702']);
  const recap = { title: 'Week in review', summary: 'Covers CVE-2026-700701.', cves: ['CVE-2026-700701', 'CVE-2026-700702', 'CVE-2026-700703'] };
  assert.deepEqual(of(recap), [], 'three or more listed and none in the headline: tied to nothing by CVE');
  assert.deepEqual(of(recap, { orAll: true }), ['CVE-2026-700701', 'CVE-2026-700702', 'CVE-2026-700703'], 'a caller that must not lose a flaw gets the list');
  assert.deepEqual(of({}), []); assert.deepEqual(of(null), []);
});

test('update matching: a CVE one story only lists does not tie it to the story about that CVE (2026-12-09: Exchange, a roundup, NemesIIS and IIS2Bleed in one thread)', () => {
  const at = (o, d) => ({ story: { created_at: d, threat_actor: null, malware_family: null, ...o }, iocIds: new Set() });
  const earlier = [at(DEC9.ex7, '2026-12-07T12:15:00Z'), at(DEC9.ex8, '2026-12-08T12:16:00Z')];
  assert.equal(findUpdatedStory(DEC9.ex9, new Set(), earlier)?.id, 'ex8', 'day three of the Exchange story still continues day two');
  for (const k of ['nemesiis', 'roundup', 'iis2bleed']) assert.equal(findUpdatedStory(DEC9[k], new Set(), earlier), null, k);
  // in the brief itself: no item continues another, and nothing is raised to a sibling's priority
  const row = (o) => ({ created_at: '2026-12-09T12:16:00Z', threat_actor: null, malware_family: null, priority_reason: 'r', updates_story_id: null, ...o });
  assert.equal(linkSiblings([DEC9.ex9, DEC9.nemesiis, DEC9.roundup, DEC9.iis2bleed].map(row)).size, 0);
  // the roundup still continues a story about the flaw its headline names, and a follow-up on IIS2Bleed still continues IIS2Bleed
  assert.equal(findUpdatedStory(DEC9.roundup, new Set(), [at({ id: 'apim', cves: ['CVE-2026-139934'], title: 'Azure API Management zero-day exploited' }, '2026-12-08T09:00:00Z')])?.id, 'apim');
  assert.equal(findUpdatedStory({ cves: ['CVE-2026-145705'], title: 'HTTP.sys leak CVE-2026-145705 now exploited' }, new Set(), [at(DEC9.iis2bleed, '2026-12-09T12:16:00Z'), at(DEC9.nemesiis, '2026-12-09T12:16:00Z')])?.id, 'iis2bleed');
});

test('a brief linked when any listed CVE tied two stories: the links only that made are taken back, the item raised through one goes back down, and the card rewritten from the wrong thread gets its last good version back', async () => {
  const out = captureOutputs();
  const store = memoryStore();
  const t = store._tables;
  const mk = async (date, counts) => { const brief = await store.insertBrief({ message_id: `m-${date}`, brief_date: date, subject: 'b', received_at: `${date}T11:00:00Z` }); return store.insertRun({ brief_id: brief.id, stage: 'sent', started_at: `${date}T11:30:00Z`, ...(counts ? { counts } : {}) }); };
  const day = (d) => new Date(Date.now() - d * 86400000).toISOString();
  const r7 = await mk(day(2).slice(0, 10), { link_rule: 2 }); const r8 = await mk(day(1).slice(0, 10), { link_rule: 2 }); const r9 = await mk(day(0).slice(0, 10), { link_rule: 2 });
  const st = (o, run, at, over = {}) => ({ run_id: run.id, status: 'extracted', summary: '', priority: 1, priority_reason: 'own rating', threat_actor: null, malware_family: null, raw_iocs: {}, source_urls: [], updates_story_id: null, created_at: at, ordinal: 0, ...o, ...over });
  const RAISED = ' (raised to P1: the same brief carries a P1 item on this campaign)';
  t.stories.push(st(DEC9.ex7, r7, day(2)), st(DEC9.ex8, r8, day(1), { updates_story_id: 'ex7' }),
    // as the old rule chained the brief: Exchange ← roundup ← NemesIIS ← IIS2Bleed
    st(DEC9.ex9, r9, day(0), { updates_story_id: 'ex8' }),
    st(DEC9.roundup, r9, day(0), { updates_story_id: 'ex9' }),
    st(DEC9.nemesiis, r9, day(0), { updates_story_id: 'roundup' }),
    st(DEC9.iis2bleed, r9, day(0), { updates_story_id: 'nemesiis', priority: 1, priority_reason: `${DEC9.iis2bleed.priority_reason}${RAISED}` }),
    // a link nothing in the rules explains (made some other way) is not this pass's to judge
    st({ id: 'odd', title: 'Unrelated story with a link of its own', cves: [], ordinal: 30 }, r9, day(0), { updates_story_id: 'ex7' }));
  const text = (n) => ({ title: `Card text v${n}`, verdict: 'v', cves: ['CVE-2026-145693', 'CVE-2026-42897'], contain: ['c'] });
  const v5 = await store.insertCardDraft({ story_id: 'ex8', thread_ids: ['ex7', 'ex8'], title: 'Exchange OWA XSS CVE-2026-145693 exploited per CISA KEV', score: 9, reasons: ['P1 +2'], draft: { ...text(5), subscribers_mailed: day(1).slice(0, 10) },
    model: 'm', cost_usd: 0.05, version: 5, supersedes: null, fingerprint: JSON.stringify({ v: 2, facts: ['kev:CVE-2026-145693'] }), surfaced_at: day(1), status: 'superseded', promoted_slug: 'exchange-owa-zero-day-exploited-2026' });
  const v6 = await store.insertCardDraft({ story_id: 'iis2bleed', thread_ids: ['ex7', 'ex8', 'ex9', 'roundup', 'nemesiis', 'iis2bleed'], title: 'IIS2Bleed: HTTP.sys leak CVE-2026-145705 chainable to RCE in lab', score: 11, reasons: ['P1 +2'],
    draft: { ...text(6), cves: ['CVE-2026-145693', 'CVE-2026-145705'], subscribers_mailed: day(0).slice(0, 10) }, model: 'm', cost_usd: 0.05, version: 6, supersedes: v5.id,
    fingerprint: JSON.stringify({ v: 2, facts: ['kev:CVE-2026-145693', 'fix:x'] }), surfaced_at: day(0), status: 'promoted', promoted_slug: 'exchange-owa-zero-day-exploited-2026' });
  // an unrelated card is not touched
  const other = await store.insertCardDraft({ story_id: 'odd', thread_ids: ['odd'], title: 'Other', score: 7, reasons: [], draft: text(1), version: 1, supersedes: null, status: 'promoted', promoted_slug: 'other-2026' });

  const r = await relinkUnlinked(store, await store.getRun(r9.id));
  assert.deepEqual([r.relinked, r.unlinked, r.cards], [3, 3, { restored: 1, narrowed: 0 }], JSON.stringify(r));
  const link = async (id) => (await store.getStory(id)).updates_story_id;
  assert.deepEqual([await link('ex9'), await link('roundup'), await link('nemesiis'), await link('iis2bleed'), await link('odd')], ['ex8', null, null, null, 'ex7']);
  const iis = await store.getStory('iis2bleed');
  assert.equal(iis.priority, 2, 'no longer carried to P1 by the NemesIIS item');
  assert.equal(iis.priority_reason, 'Patch-worthy, no exploitation reported. (P2: the link to another item of the brief that had raised it to P1 was removed; its own rating was not kept)');
  assert.equal((await store.getStory('nemesiis')).priority_reason, 'own rating', 'an item rated P1 on its own is left as it was');
  // the card: version 5's text is back as version 7, published at the same address; version 6 is history
  const rows = await store.listCardDrafts({ slug: 'exchange-owa-zero-day-exploited-2026', limit: 10 });
  const v7 = rows.find((x) => x.version === 7);
  assert.deepEqual([v7.status, v7.story_id, v7.thread_ids, v7.title, v7.supersedes, v7.cost_usd, v7.fingerprint], ['promoted', 'ex8', ['ex7', 'ex8'], v5.title, v6.id, 0, v5.fingerprint]);
  assert.equal(v7.draft.title, 'Card text v5');
  assert.match(v7.draft.changes_since_prior[0], /^Version 6 was written from a different story \("IIS2Bleed: HTTP\.sys leak.*linked to this card by mistake, and is withdrawn\. This is the text of version 5, restored unchanged\.$/);
  assert.deepEqual(v7.draft.restored, { from_version: 5, dropped_version: 6, on: new Date().toISOString().slice(0, 10) });
  assert.equal(v7.draft.subscribers_mailed, day(0).slice(0, 10), 'nobody is mailed about it today');
  const old6 = await store.getCardDraft(v6.id);
  assert.deepEqual([old6.status, old6.thread_ids], ['superseded', ['ex7', 'ex8']], 'the dropped version stays in the card\'s history and lets go of the other stories');
  assert.equal(rows.filter((x) => x.status === 'promoted').length, 1);
  // each unlinked story now finds no card, so the card loop writes it one under the usual rules; the Exchange item finds its own
  for (const id of ['roundup', 'nemesiis', 'iis2bleed']) assert.equal((await store.listCardDrafts({ storyIds: [id] })).length, 0, id);
  assert.equal((await store.listCardDrafts({ storyIds: ['ex7', 'ex8', 'ex9'] })).find((x) => x.status === 'promoted').id, v7.id);
  assert.deepEqual(await store.getCardDraft(other.id), other);
  // written on the run, said once
  const counts = (await store.getRun(r9.id)).counts;
  assert.equal(counts.link_rule, LINK_RULE);
  assert.deepEqual(counts.relink.undone, [{ id: 'nemesiis', was: 'roundup', now: null }, { id: 'roundup', was: 'ex9', now: null }, { id: 'iis2bleed', was: 'nemesiis', now: null, priority: 2 }]);
  assert.deepEqual(counts.relink.cards, { restored: [v7.id], narrowed: [] });
  const said = out.discord.filter((l) => l.startsWith('Cutsign ⚠ story links re-checked'));
  assert.equal(said.length, 1);
  assert.match(said[0], /3 link\(s\) removed/); assert.match(said[0], /"IIS2Bleed: HTTP\.sys memory disclosure.*no longer continues "NemesIIS.*\(now P2\)/);
  assert.match(said[0], /AI card exchange-owa-zero-day-exploited-2026: version 6 .* was written from a story linked by mistake; version 5's text is back as version 7 at .*\/cards\/exchange-owa-zero-day-exploited-2026\. Nobody was mailed\./);
  // once
  const dead = { ...store, listStories: async () => { throw new Error('no read is expected'); } };
  assert.deepEqual(await relinkUnlinked(dead, await store.getRun(r9.id)), { relinked: 0, ids: [] });
  // the earlier briefs hold nothing to take back
  assert.deepEqual(await relinkUnlinked(store, await store.getRun(r8.id)), { relinked: 0, ids: [] });
  assert.equal(await link('ex8'), 'ex7');
});

test('relink: a pass that stops after the links and before the cards finishes the cards the next time; a card first written from the wrong thread keeps its own story and is flagged', async () => {
  const out = captureOutputs();
  const store = memoryStore();
  const t = store._tables;
  const today = new Date().toISOString();
  const brief = await store.insertBrief({ message_id: 'm', brief_date: today.slice(0, 10), subject: 'b', received_at: today });
  const run = await store.insertRun({ brief_id: brief.id, stage: 'sent', started_at: today, counts: { link_rule: 2 } });
  const st = (o, over = {}) => ({ run_id: run.id, status: 'extracted', summary: '', priority: 1, priority_reason: 'own rating', threat_actor: null, malware_family: null, raw_iocs: {}, source_urls: [], updates_story_id: null, created_at: today, ...o, ...over });
  t.stories.push(st(DEC9.nemesiis), st(DEC9.iis2bleed, { updates_story_id: 'nemesiis', priority: 2 }));
  const v1 = await store.insertCardDraft({ story_id: 'iis2bleed', thread_ids: ['nemesiis', 'iis2bleed'], title: 'IIS2Bleed and NemesIIS', score: 8, reasons: [], draft: { title: 'x' }, version: 1, supersedes: null, status: 'promoted', promoted_slug: 'iis2bleed-2026' });
  let fail = true;
  const flaky = { ...store, listCardDrafts: async (...a) => { if (fail) throw new Error('database away'); return store.listCardDrafts(...a); } };
  await assert.rejects(relinkUnlinked(flaky, await store.getRun(run.id)), /database away/);
  assert.equal((await store.getStory('iis2bleed')).updates_story_id, null, 'the link is already taken back');
  const mid = (await store.getRun(run.id)).counts;
  assert.equal(mid.link_rule, 2, 'not marked: the cards are still owed');
  assert.deepEqual(mid.relink.undone, [{ id: 'iis2bleed', was: 'nemesiis', now: null }]);
  assert.equal(out.discord.length, 0);
  fail = false;
  const r = await relinkUnlinked(flaky, await store.getRun(run.id));
  assert.deepEqual(r, { relinked: 0, ids: [], unlinked: 1, cards: { restored: 0, narrowed: 1 } });
  assert.deepEqual((await store.getCardDraft(v1.id)).thread_ids, ['iis2bleed'], 'no earlier version to go back to: the card keeps its head story');
  assert.equal((await store.getCardDraft(v1.id)).status, 'promoted');
  assert.equal((await store.listCardDrafts({ storyIds: ['nemesiis'] })).length, 0);
  assert.match(out.discord.at(-1), /AI card iis2bleed-2026 was first written while unrelated stories were linked to its story: it keeps its own story only, and its text may still draw on the others\. Check it\./);
  assert.equal((await store.getRun(run.id)).counts.link_rule, LINK_RULE);
});
