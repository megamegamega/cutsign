// Exposure queries: the generic half of an EASM alert, built from the CVE ids and NVD's CPE
// configurations. No model, no network. The scope half (ranges, org, domains) is never generated:
// the only scope the output ever carries is a placeholder.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nvdCpes, productName, exposureQueries, exposureTable, namedProducts, countHtml, SCOPE_NOTE, icsProtocols, ICS_PROTOCOLS, MAX_PROTOCOLS, serviceProtocols, SERVICE_PROTOCOLS, MAX_SERVICE_PORTS } from '../lib/exposure.js';

const CVE = 'CVE-2026-424242';
const nvd = (cpeMatch) => ({ vulnerabilities: [{ cve: { id: CVE, configurations: [{ nodes: [{ operator: 'OR', cpeMatch }] }] } }] });

test('nvdCpes: vulnerable products with their version ranges, one entry per vendor:product', () => {
  const cpes = nvdCpes(nvd([
    { vulnerable: true, criteria: 'cpe:2.3:a:widgetry:widget_server:*:*:*:*:*:*:*:*', versionStartIncluding: '22.0.0', versionEndExcluding: '22.9.1' },
    { vulnerable: true, criteria: 'cpe:2.3:a:widgetry:widget_server:*:*:*:*:*:*:*:*', versionStartIncluding: '24.0.0', versionEndExcluding: '24.3.1' },
    { vulnerable: true, criteria: 'cpe:2.3:a:widgetry:widget_server:25.0.0:*:*:*:*:*:*:*' },
    { vulnerable: false, criteria: 'cpe:2.3:o:widgetry:widget_os:-:*:*:*:*:*:*:*' },
    { vulnerable: true, criteria: 'cpe:2.3:a:other:thing\\:colon:*:*:*:*:*:*:*:*' },
  ]));
  assert.equal(cpes.length, 2, 'the non-vulnerable platform entry is skipped');
  assert.deepEqual(cpes[0], { part: 'a', vendor: 'widgetry', product: 'widget_server', cpe23: 'cpe:2.3:a:widgetry:widget_server', ranges: ['>= 22.0.0 < 22.9.1', '>= 24.0.0 < 24.3.1', '= 25.0.0'] });
  assert.equal(cpes[1].product, 'thing:colon', 'escaped colons are unescaped');
  assert.deepEqual(nvdCpes({ vulnerabilities: [] }), []);
  assert.deepEqual(nvdCpes(null), []);
  assert.equal(productName('node.js'), 'Node.js');
  assert.equal(productName('widget_server'), 'Widget Server');
});

test('exposureQueries: a CVE query per CVE, three product queries per CPE, a scope placeholder and never a range', () => {
  const ex = exposureQueries({ cves: [CVE, 'not-a-cve'], cpes: nvdCpes(nvd([{ vulnerable: true, criteria: 'cpe:2.3:a:widgetry:widget_server:*:*:*:*:*:*:*:*', versionEndExcluding: '24.3.1' }])), now: Date.parse('2026-10-28T12:00:00Z') });
  assert.equal(ex.built_at, '2026-10-28T12:00:00.000Z');
  assert.deepEqual(ex.products, ['widgetry:widget_server']);
  assert.equal(ex.note, null);
  assert.deepEqual(ex.items.map((i) => [i.engine, i.query]), [
    ['shodan', `vuln:${CVE}`],
    ['shodan', 'cpe:"cpe:/a:widgetry:widget_server"'],
    ['shodan', 'product:"Widget Server"'],
    ['censys', 'host.services: (software.product = "Widget Server")'],
  ]);
  assert.match(ex.items[1].note, /Affected per NVD: < 24\.3\.1/);
  assert.equal(ex.items[0].url, `https://www.shodan.io/search?query=${encodeURIComponent(`vuln:${CVE}`)}`);
  const text = JSON.stringify(ex);
  assert.doesNotMatch(text, /\b(net|org|hostname):(?!<)/, 'no scope filter is ever generated');
  assert.doesNotMatch(text, /\d{1,3}(\.\d{1,3}){3}/, 'no IP address');

  // NVD lists the library first and every embedder after it: the product the campaign names leads, platforms are skipped, four at most
  const many = nvdCpes(nvd([
    { vulnerable: true, criteria: 'cpe:2.3:a:lib:brotlish:*:*:*:*:*:*:*:*' },
    { vulnerable: true, criteria: 'cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*' },
    { vulnerable: true, criteria: 'cpe:2.3:a:widgetry:widget_server:*:*:*:*:*:*:*:*', versionEndExcluding: '24.3.1' },
    { vulnerable: true, criteria: 'cpe:2.3:a:v3:embedder_three:*:*:*:*:*:*:*:*' },
    { vulnerable: true, criteria: 'cpe:2.3:a:v4:embedder_four:*:*:*:*:*:*:*:*' },
    { vulnerable: true, criteria: 'cpe:2.3:a:v5:embedder_five:*:*:*:*:*:*:*:*' },
  ]));
  const ranked = exposureQueries({ cves: [CVE], cpes: many, terms: ['Widget-Server', 'Nothing'] });
  assert.deepEqual(ranked.products, ['widgetry:widget_server'], 'the named product alone; embedders are not padded in beside it');
  assert.match(ranked.note, /4 more affected products \(/);
  assert.ok(!JSON.stringify(ranked).includes('debian'), 'operating systems are the platform, not the service');
  // nothing named: NVD's order, the library first, four at most, distributions never
  const unnamed = exposureQueries({ cves: [CVE], cpes: many.concat(nvdCpes(nvd([{ vulnerable: true, criteria: 'cpe:2.3:a:redhat:enterprise_linux_server_update_services_for_sap_solutions:*:*:*:*:*:*:*:*' }]))), terms: ['Nothing'] });
  assert.deepEqual(unnamed.products, ['lib:brotlish', 'widgetry:widget_server', 'v3:embedder_three', 'v4:embedder_four']);
  assert.ok(!JSON.stringify(unnamed).includes('redhat'), 'a distribution re-shipping the library is not an internet service');

  const noCpe = exposureQueries({ cves: [CVE], cpes: [] });
  assert.equal(noCpe.items.length, 1); assert.match(noCpe.note, /NVD has not published CPE/);
  // no CPE but the campaign names the software: product + http.component + Censys rows under the name, with the card's own affected text
  const named = exposureQueries({ cves: [CVE], cpes: [], named: ['Drupal', 'Commerce', 'Third'], affected: ['Drupal Commerce Core 8.x-2.x before 2.40', 'Drupal 10.x and 11.x sites with Commerce'] });
  assert.deepEqual(named.items.map((i) => i.query), [`vuln:${CVE}`, 'product:"Drupal"', 'http.component:"Drupal"', 'host.services: (software.product = "Drupal")', 'product:"Commerce"', 'http.component:"Commerce"', 'host.services: (software.product = "Commerce")']);
  assert.ok(named.items.slice(1).every((i) => i.kind === 'named' && i.for.startsWith('named:') && /Affected per the card: Drupal Commerce Core 8\.x-2\.x before 2\.40; Drupal 10/.test(i.note)));
  assert.match(named.note, /name the campaign gives \(Drupal, Commerce\)/);
  assert.deepEqual(named.products, [], 'named rows are not NVD products');
  // with a CPE the names are not used (NVD's spelling wins), and a name that is not a word is dropped
  assert.ok(!exposureQueries({ cves: [CVE], cpes: many.slice(0, 1), named: ['Drupal'] }).items.some((i) => i.kind === 'named'));
  assert.equal(exposureQueries({ cves: [CVE], cpes: [], named: ['a', 'x"y', 'UAT-11473'] }).items.filter((i) => i.kind === 'named').length, 3, 'UAT-11473 is a word by shape; the caller strips actor names');
  const noCve = exposureQueries({ cves: [], cpes: [] });
  assert.equal(noCve.items.length, 0); assert.match(noCve.note, /No CVE/);
});

test('exposureTable: queries rendered verbatim, escaped, with the scope note', () => {
  const html = exposureTable(exposureQueries({ cves: [CVE], cpes: [{ part: 'a', vendor: 'v', product: 'p<x>', cpe23: 'cpe:2.3:a:v:p<x>', ranges: [] }], now: Date.parse('2026-10-28T12:00:00Z') }));
  assert.match(html, /<pre style="margin:4px 0">vuln:CVE-2026-424242<\/pre>/);
  assert.ok(!/<table>/.test(html), 'queries are blocks, not table cells (a pre in a cell collapses on a phone)');
  assert.match(html, /product:&quot;P&lt;x&gt;&quot;/);
  assert.match(html, /your_ranges/);
  assert.match(html, /2026-10-28 12:00Z/);
  assert.match(SCOPE_NOTE, /never in a shared document/);
  assert.match(exposureTable(null), /No exposure query/);
});

test('namedProducts: the card\'s affected lines first, then capitalised runs in the title; never a headline\'s first word for being first, an actor, a quoted name or a stop word', () => {
  // the Oracle EBS card: "Attackers" opened the story title and became product:"Attackers"
  assert.deepEqual(namedProducts({ title: 'Attackers probe patched Oracle EBS flaw CVE-2026-101767 on decoys', affected: ['Oracle E-Business Suite: Application Object Library component per SecurityWeek [S3]', 'Thin Client Framework servlet per BleepingComputer [S1]'] }),
    ['Oracle E-Business Suite', 'Thin Client Framework']);
  assert.deepEqual(namedProducts({ title: 'Attackers probe patched Oracle EBS flaw CVE-2026-101767 on decoys' }), ['Oracle EBS']);
  assert.deepEqual(namedProducts({ title: 'Probing of patched Oracle EBS flaw CVE-2026-101767 observed on decoys; no confirmed compromises' }), ['Oracle EBS']);
  // actor excluded, the quoted campaign name skipped, the products kept
  assert.deepEqual(namedProducts({ title: "Volt Typhoon reportedly uses 'Silent Train' relay chain to hide zero-day exploitation of VeloCloud Orchestrator and Cisco Catalyst SD-WAN", exclude: ['Volt Typhoon', 'VOLTZITE'] }),
    ['VeloCloud Orchestrator', 'Cisco Catalyst SD-WAN']);
  assert.deepEqual(namedProducts({ title: 'Drupal Commerce Core access bypass CVE-2026-118539 exploited' }), ['Drupal Commerce Core']);
  assert.deepEqual(namedProducts({ title: 'Trojanized Claude Code extension 2.1.313 on Cursor' }), ['Claude Code', 'Cursor']);
  assert.deepEqual(namedProducts({ title: 'Gotenberg CVE-2026-42589 RCE reportedly exploited' }), [], 'a plain first word on its own is not trusted even when it is the product: NVD\'s CPE or the model\'s banner spellings carry that case');
});

test('namedProducts: generic phrases, nationalities and a vendor alone are not products', () => {
  assert.deepEqual(namedProducts({ title: 'Cisco ASA/FTD SSL VPN zero-day CVE-2026-76418 exploited' }), [], 'SSL VPN is generic; ASA/FTD is lost to the slash and NVD carries it');
  assert.deepEqual(namedProducts({ title: 'Warp Panda reported exploiting ESXi logging flaw, China-nexus', exclude: ['Warp Panda'] }), ['ESXi']);
  assert.deepEqual(namedProducts({ title: 'Probing of patched Oracle flaw observed', affected: ['Oracle: Application Object Library'] }), [], 'a vendor alone counts every banner that vendor ever shipped');
});

test('countHtml: the number is a badge, a hit in accent and a zero muted, the trend coloured by direction', () => {
  const hit = { engine: 'shodan', kind: 'product', query: 'product:"X"', check: 'counted', total: 1200, counted_at: '2026-10-30T12:00:00Z' };
  const trend = [{ at: '2026-10-28', totals: { 'product:"X"': 1000 } }, { at: '2026-10-29', totals: { 'product:"X"': 1100 } }];
  const h = countHtml(hit, trend);
  assert.match(h, /^<p class="cnt hit"><span class="num">1,200<\/span><span class="lbl">services internet-wide on Shodan · 2026-10-30<\/span><span class="trd up">▲ 1,000 on 2026-10-28 \(\+200 \+20%\) · 1,100 on 2026-10-29 \(\+100 \+9%\)<\/span><\/p>$/);
  assert.match(countHtml({ ...hit, total: 900 }, trend), /class="trd down">▼/);
  assert.match(countHtml({ ...hit, check: 'empty', total: 0, check_note: 'a text search for "X" matches nothing on Shodan' }), /^<p class="cnt zero"><span class="num">0<\/span><span class="lbl">match this spelling on Shodan · 2026-10-30 — a text search for &quot;X&quot; matches nothing on Shodan<\/span><\/p>$/);
  assert.match(countHtml({ ...hit, check: 'plan', check_note: 'the vuln: filter returns nothing for this key' }), /^<p class="cnt off"><span class="lbl">Shodan count: the vuln: filter returns nothing for this key<\/span><\/p>$/);
  assert.equal(countHtml({ engine: 'censys', query: 'q' }), '');
  const table = exposureTable({ items: [hit], trend, built_at: '2026-10-30T12:00:00Z' });
  assert.match(table, /<span class="num">1,200<\/span>/); assert.doesNotMatch(table, /<b>Shodan: /);
});

test('namedProducts: version numbers in an affected line are the range, not the name', () => {
  assert.deepEqual(namedProducts({ title: 'Drupal Commerce Core access bypass CVE-2026-118539', affected: ['Drupal Commerce Core 0.0.0 through 2.39', 'Drupal Commerce Core 3.0.0 before 3.0.5'] }), ['Drupal Commerce Core']);
  assert.deepEqual(namedProducts({ title: 'GitLab 19.5.1 critical release' }), ['GitLab']);
  // platform words at the tail of a phrase, and phrases that are only an operating system, are not products
  assert.deepEqual(namedProducts({ title: 'Attackers attempt to exploit unpatched CryptoPayment Gateway WordPress plugin flaw CVE-2026-81648' }), ['CryptoPayment Gateway']);
  assert.deepEqual(namedProducts({ title: 'Node-RED HTTP missing-auth flaw CVE-2026-58115 exploited' }), ['Node-RED']);
  assert.deepEqual(namedProducts({ title: 'Linux kernel IPv4 TCP use-after-free CVE-2026-33096 exploited on Rocky Linux hosts' }), []);
  assert.deepEqual(namedProducts({ title: 'Synology warns of C3RB3R ransomware on NAS devices running Synology DSM', exclude: ['C3RB3R'] }), ['Synology DSM']);
});

test('namedProducts: a plain first word of the title is the software when the card\'s own prose uses it as a name', () => {
  const title = 'Samba December fixes: no-login memory leak on every server, domain takeover on AD domain controllers';
  assert.deepEqual(namedProducts({ title }), [], 'the title alone: capitalised for being first');
  assert.deepEqual(namedProducts({ title, context: 'Samba 4.25.4 / 4.24.11 fix 15 flaws.' }), ['Samba'], 'followed by a version number');
  assert.deepEqual(namedProducts({ title, context: 'The reporters showed Samba it could be reached without a login.' }), ['Samba'], 'capitalised in the middle of a sentence');
  assert.deepEqual(namedProducts({ title, context: 'Fixes are out. Samba says the leak needs no login.' }), [], 'capitalised only where a sentence starts: no evidence');
  assert.deepEqual(namedProducts({ title, context: 'The fix is in SambaCry-era code and in a Samba-based appliance.' }), [], 'part of another word is not the word');
  assert.deepEqual(namedProducts({ title: 'Gotenberg CVE-2026-42589 RCE reportedly exploited', context: 'Attackers reach Gotenberg through its conversion endpoint.' }), ['Gotenberg']);
  assert.deepEqual(namedProducts({ title: 'Thousands of routers hijacked', context: 'There are thousands of them. Thousands more are unpatched.' }), [], 'the same word in lower case, or opening a sentence, is no evidence');
  assert.deepEqual(namedProducts({ title: 'Thousands of routers hijacked' }), [], 'a joining word after it does not make a plain first word a phrase');
  assert.deepEqual(namedProducts({ title: 'Bank of the West portal breached' }), ['Bank of the West'], 'a joining word inside a phrase still joins it');
  // a stop word, a vendor alone and a platform stay out whatever the prose does
  assert.deepEqual(namedProducts({ title: 'Attackers probe servers', context: 'the Attackers 2.0 crew' }), []);
  assert.deepEqual(namedProducts({ title: 'Cisco fixes a flaw', context: 'a flaw Cisco 1.2 fixed' }), []);
  assert.deepEqual(namedProducts({ title: 'Linux fixes a flaw', context: 'the Linux 6.12 tree' }), []);
  // a name with regex characters in it is matched as text
  assert.deepEqual(namedProducts({ title: 'Notepad++ update fixes a hijack', context: 'a signed Notepad++ 8.9 installer' }), ['Notepad++']);
  assert.deepEqual(namedProducts({ title: 'Notepad++ update fixes a hijack', context: 'a signed Notepadxx 8.9 installer' }), []);
});

test('serviceProtocols: the network service a campaign\'s wording names, by the table, never more than three ports', () => {
  const ids = (t) => serviceProtocols(t).map((p) => `${p.id}:${p.ports.join('+')}`);
  assert.deepEqual(ids('Samba December fixes: no-login memory leak'), ['smb:445+139']);
  assert.deepEqual(ids('Windows SMBv3 client flaw'), ['smb:445+139']);
  assert.deepEqual(ids('OpenSSH SSHole exploited on musl Linux'), ['ssh:22']);
  assert.deepEqual(ids('libssh authentication bypass'), ['ssh:22']);
  assert.deepEqual(ids('Remote Desktop Services use-after-free'), ['rdp:3389']);
  assert.deepEqual(ids('GNU inetutils telnetd authentication bypass'), ['telnet:23']);
  assert.deepEqual(ids('ProFTPD mod_copy flaw'), ['ftp:21']);
  assert.deepEqual(ids('Exim SMTP smuggling'), ['smtp:25']);
  // a word that only contains one, a web product with one in its name, a tunnel, a client library: nothing
  for (const t of ['Sambanova appliance flaw', 'Remote Desktop Gateway flaw', 'SSH key stolen from a build server', 'FTP credentials reused', 'Postfixer plugin', 'Drupal Commerce Core access bypass', 'smb share abused by ransomware'])
    assert.deepEqual(ids(t), [], t);
  // the cap is on ports: SMB's two leave room for one more service, not two
  assert.deepEqual(ids('Samba, OpenSSH, telnetd and Exim on one appliance'), ['smb:445+139', 'ssh:22']);
  assert.equal(serviceProtocols(SERVICE_PROTOCOLS.map((p) => p.name).join(' ') + ' Samba OpenSSH Telnet ProFTPD Exim RDP').reduce((n, p) => n + p.ports.length, 0), MAX_SERVICE_PORTS);
  assert.ok(SERVICE_PROTOCOLS.every((p) => p.ports.length && p.ports.every((n) => Number.isInteger(n) && n > 0 && n < 65536)) && new Set(SERVICE_PROTOCOLS.flatMap((p) => p.ports)).size === SERVICE_PROTOCOLS.flatMap((p) => p.ports).length);
});

test('exposureQueries: a flaw in a network service gets that service\'s port, last; only with a CVE, only from what the campaign calls the software', () => {
  const title = 'Samba December fixes: no-login memory leak on every server';
  const ex = exposureQueries({ cves: [CVE], named: ['Samba'], title });
  assert.deepEqual(ex.items.map((i) => [i.engine, i.kind, i.for, i.query]), [
    ['shodan', 'cve', CVE, `vuln:${CVE}`], ['shodan', 'named', 'named:samba', 'product:"Samba"'], ['shodan', 'named', 'named:samba', 'http.component:"Samba"'],
    ['censys', 'named', 'named:samba', 'host.services: (software.product = "Samba")'], ['shodan', 'protocol', 'SMB', 'port:445'], ['shodan', 'protocol', 'SMB', 'port:139']]);
  assert.deepEqual(ex.protocols, ['smb']);
  const port = ex.items.at(-2);
  assert.match(port.note, /not a count of vulnerable servers/); assert.match(port.note, /net:<your_ranges>/); assert.equal(port.url, 'https://www.shodan.io/search?query=port%3A445');
  assert.ok(!/control-system/.test(port.note), 'not the industrial wording');
  assert.match(ex.note, /NVD has not published CPE/, 'the block\'s own note is unchanged');
  // read from the title, the named software and the affected lines
  assert.deepEqual(exposureQueries({ cves: [CVE], named: ['OpenSSH'], title: 'A pre-auth flaw exploited' }).protocols, ['ssh']);
  assert.deepEqual(exposureQueries({ cves: [CVE], affected: ['Exim before 4.99.1'], title: 'A mail server flaw exploited' }).protocols, ['smtp']);
  // never without a CVE, and never from the story text an industrial card is read by
  assert.equal(exposureQueries({ cves: [], named: ['Samba'], title }).items.length, 0);
  const passing = exposureQueries({ cves: [CVE], title: 'Widget Server flaw exploited', icsText: 'the intruders then moved over SMB and RDP' });
  assert.ok(!('protocols' in passing) && passing.items.every((i) => i.kind !== 'protocol'));
  // an industrial campaign that also names a service: both, services first, and a full block keeps room for all of them
  const many = Array.from({ length: 4 }, (_, n) => ({ part: 'a', vendor: `v${n}`, product: `p${n}`, cpe23: `cpe:2.3:a:v${n}:p${n}`, ranges: [] }));
  const full = exposureQueries({ cves: [CVE, 'CVE-2026-424243', 'CVE-2026-424244'], cpes: many, title: 'Samba flaw on Modbus gateways', ics: true, icsText: 'Modbus gateway flaw exploited' });
  assert.equal(full.items.length, 16); assert.deepEqual(full.items.slice(-3).map((i) => i.query), ['port:445', 'port:139', 'port:502']); assert.deepEqual(full.protocols, ['smb', 'modbus']);
  assert.match(exposureTable(ex), /<pre style="margin:4px 0">port:445<\/pre>/);
});

test('icsProtocols: the protocols a campaign names, else the general five when it speaks of controllers at large, else none', () => {
  const ids = (t) => icsProtocols(t).protocols.map((p) => `${p.id}:${p.port}`);
  assert.deepEqual(ids('Campaign targets exposed PLCs at water and energy organizations'), ['enip:44818', 'modbus:502', 's7:102', 'dnp3:20000', 'bacnet:47808']);
  assert.equal(icsProtocols('Campaign targets exposed PLCs at water and energy organizations').general, true);
  assert.deepEqual(ids('Vendor urges customers to take ControlLogix devices off the internet; Modbus gateways also named'), ['enip:44818', 'modbus:502']);
  assert.equal(icsProtocols('Modbus gateways named').general, false);
  assert.deepEqual(ids('Unitronics Vision PLCs defaced at a water utility'), ['pcom:20256'], 'a named protocol is not widened to the general five');
  assert.deepEqual(ids('Attackers reprogram S7-1200 controllers over DNP3 and BACnet links'), ['s7:102', 'dnp3:20000', 'bacnet:47808']);
  // an ICS story with no protocol port to count: a gateway's web interface, a vendor name alone
  assert.deepEqual(ids('Flow editor flaw on Siemens SIMATIC IoT2050 gateways exploited'), []);
  assert.deepEqual(ids('Refrigeration controller web interface flaws allow takeover'), []);
  assert.deepEqual(ids('Attackers reach domain controllers through an exposed VPN'), []);
  assert.deepEqual(ids('Acme Holdings PLC discloses a breach'), ['enip:44818', 'modbus:502', 's7:102', 'dnp3:20000', 'bacnet:47808'], 'the wording rule alone would take a company suffix: the caller asks only for ICS threads');
  assert.equal(icsProtocols(ICS_PROTOCOLS.map((p) => p.name).join(', ') + ', Modbus, Unitronics, CODESYS, Tridium, Omron PLC').protocols.length, MAX_PROTOCOLS);
  assert.deepEqual(ids(''), []); assert.deepEqual(ids(null), []);
  assert.equal(new Set(ICS_PROTOCOLS.map((p) => p.port)).size, ICS_PROTOCOLS.length);
});

test('exposureQueries: a control-system campaign gets a port query per protocol, last, with the scope placeholder; no other campaign does', () => {
  const text = 'Campaign targets exposed PLCs at water and energy organizations';
  assert.equal(exposureQueries({ cves: [], icsText: text }).items.length, 0, 'not an ICS thread: nothing, whatever the wording');
  const noCve = exposureQueries({ cves: [], ics: true, icsText: text });
  assert.deepEqual(noCve.items.map((i) => [i.engine, i.kind, i.for, i.query]), [
    ['shodan', 'protocol', 'EtherNet/IP (CIP)', 'port:44818'], ['shodan', 'protocol', 'Modbus/TCP', 'port:502'], ['shodan', 'protocol', 'Siemens S7 (ISO-TSAP)', 'port:102'],
    ['shodan', 'protocol', 'DNP3', 'port:20000'], ['shodan', 'protocol', 'BACnet/IP', 'port:47808']]);
  assert.deepEqual(noCve.protocols, ['enip', 'modbus', 's7', 'dnp3', 'bacnet']);
  assert.match(noCve.note, /No CVE in this campaign, so no query is exact/);
  assert.ok(noCve.items.every((i) => /names no protocol/.test(i.note) && /not a count of vulnerable devices/.test(i.note) && /net:<your_ranges>/.test(i.note) && i.url === `https://www.shodan.io/search?query=port%3A${i.query.slice(5)}`));
  // with a CVE: the exact queries first, the named protocol after them, the CVE note unchanged
  const both = exposureQueries({ cves: [CVE], cpes: [], ics: true, icsText: 'Modbus gateway flaw exploited' });
  assert.deepEqual(both.items.map((i) => i.query), [`vuln:${CVE}`, 'port:502']);
  assert.match(both.items[1].note, /^Named in the campaign\./); assert.match(both.note, /NVD has not published CPE/);
  // a full block keeps room for them
  const many = Array.from({ length: 4 }, (_, n) => ({ part: 'a', vendor: `v${n}`, product: `p${n}`, cpe23: `cpe:2.3:a:v${n}:p${n}`, ranges: [] }));
  const full = exposureQueries({ cves: [CVE, 'CVE-2026-424243', 'CVE-2026-424244'], cpes: many, ics: true, icsText: text });
  assert.equal(full.items.length, 16); assert.deepEqual(full.items.slice(-5).map((i) => i.kind), Array(5).fill('protocol'));
  // an ICS campaign with nothing to count keeps the plain note and has no protocols key
  const none = exposureQueries({ cves: [], ics: true, icsText: 'Refrigeration controller web interface flaws' });
  assert.equal(none.items.length, 0); assert.match(none.note, /nothing an internet scanner keys on/); assert.ok(!('protocols' in none));
  assert.match(exposureTable(noCve), /<pre style="margin:4px 0">port:44818<\/pre>/);
});
