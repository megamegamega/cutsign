// Refresh lib/attack-ids.json from MITRE's ATT&CK STIX bundles: Enterprise (~45 MB download) and
// ICS (~3 MB). Valid = attack-pattern objects that are neither revoked nor deprecated. Run when
// ATT&CK ships a release (twice a year); the result is committed so CI and runs never need the
// network for it.
//   npm run update-attack          both matrices
//   npm run update-attack -- ics   only the ICS matrix (Enterprise is kept as committed)

import { readFileSync, writeFileSync } from 'node:fs';

const BASE = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master';
const BUNDLES = { enterprise: `${BASE}/enterprise-attack/enterprise-attack.json`, ics: `${BASE}/ics-attack/ics-attack.json` };
const OUT = new globalThis.URL('../lib/attack-ids.json', import.meta.url);

async function matrix(url) {
  const bundle = await (await fetch(url)).json();
  const ids = {};
  let version = null;
  for (const o of bundle.objects) {
    if (o.type === 'x-mitre-collection') version = o.x_mitre_version;
    if (o.type !== 'attack-pattern' || o.revoked || o.x_mitre_deprecated) continue;
    const ref = (o.external_references || []).find((r) => r.source_name === 'mitre-attack');
    if (ref?.external_id) ids[ref.external_id] = o.name;
  }
  return { version, techniques: Object.fromEntries(Object.entries(ids).sort(([a], [b]) => a.localeCompare(b))) };
}

const want = process.argv.slice(2).filter((a) => a in BUNDLES);
const domains = want.length ? want : Object.keys(BUNDLES);
const today = new Date().toISOString().slice(0, 10);
let out;
try { out = JSON.parse(readFileSync(OUT, 'utf8')); } catch { out = {}; }
if (domains.includes('enterprise')) {
  const m = await matrix(BUNDLES.enterprise);
  out = { ...out, version: m.version, fetched: today, techniques: m.techniques };
  console.log(`ATT&CK Enterprise v${m.version}: ${Object.keys(m.techniques).length} techniques`);
}
if (domains.includes('ics')) {
  const m = await matrix(BUNDLES.ics);
  out = { ...out, ics: { version: m.version, fetched: today, techniques: m.techniques } };
  console.log(`ATT&CK for ICS v${m.version}: ${Object.keys(m.techniques).length} techniques`);
}
// key order is fixed so a refresh diffs cleanly
writeFileSync(OUT, JSON.stringify({ version: out.version, fetched: out.fetched, techniques: out.techniques, ics: out.ics }, null, 0) + '\n');
