// The PQC tag: is a story about the cryptography transition?
//
// That is the move to post-quantum cryptography, and with it the weakening, deprecation and
// replacement of the public-key algorithms in use today (RSA, the elliptic curves). Like the ICS tag
// (lib/ics.js) it is a tag, not a lane: it marks what a story is about, changes nothing about its
// priority or selection, and gives it no card of its own.
//
// A story is tagged when any one of these holds, and the reasons are kept so the page can say why:
//   - extraction tagged it (`pqc` in sector_relevance; see prompts/extract.system.md)
//   - its title or summary uses words that mean little else: post-quantum, a NIST post-quantum
//     standard by name, harvest now decrypt later, crypto-agility, a cryptographic inventory
//   - it reports a named curve, an attack on RSA itself, a cryptographic weakness or an algorithm
//     being distrusted or deprecated, or carries two weaker hints together (RSA, cryptographers)
// The last group is not read in a story about malware: ransomware that encrypts with RSA-4096 is not
// transition news. A backdoor that adopts ML-KEM is, and the first group still tags it.
// The wording rule reads only the title and summary Cutsign wrote itself, so stories extracted
// before the tag existed are found too.

export const PQC_TAG = 'pqc';
const TAG_LIKE = /^(?:pqc|post[- ]?quantum(?: cryptography)?|quantum[- ](?:safe|resistant)|crypto(?:graphic)?[- ]agility|cryptography transition)$/i;

/** sector_relevance with the one canonical tag added when a variant of it is present. */
export function withPqcTag(sectors = []) {
  const list = (sectors || []).filter((t) => typeof t === 'string');
  return list.some((t) => TAG_LIKE.test(t.trim())) && !list.includes(PQC_TAG) ? [...list, PQC_TAG] : list;
}

// [label shown as the reason, pattern]
const CORE = [
  ['post-quantum', /\bpost[- ]quantum\b/i],
  ['PQC', /\bPQC\b/],
  ['post-quantum standard', /\b(?:ML-KEM|ML-DSA|SLH-DSA|FN-DSA|FIPS 20[3-6]|CRYSTALS|Kyber|Dilithium|SPHINCS)\b/i],
  ['quantum threat', /\bquantum (?:attack|threat|risk|adversar|decrypt)\w*|\bquantum[- ](?:safe|resistant|vulnerable|secure|ready|readiness)\b|\bCRQC\b|\bQ-Day\b/i],
  ['harvest now decrypt later', /\bharvest[- ]now\b|\bHNDL\b/i],
  ['crypto-agility', /\bcrypto(?:graphic)?[- ]agil/i],
  ['cryptographic inventory', /\bcryptographic (?:inventor|assets?\b|dependenc|bill of materials)|\bcrypto inventor|\bCBOM\b/i],
  ['CNSA', /\bCNSA\b/],
];
const NAMED = '(?:RSA|ECDSA|ECDH|ECC|SHA-1|P-(?:256|384|521)|elliptic[- ]curves?|(?:encryption|signature|hash|cryptographic|public-key) algorithms?|cipher suites?|TLS 1\\.[01])';
const ALGO = [
  ['named curve', /\bP-(?:256|384|521)\b|\bsecp(?:256|384|521)[rk]1\b/i],
  ['attack on RSA', /\b\d{3,4}-bit RSA\b|\bRSA\b[^.]{0,60}\b(?:factor(?:ed|ing|i[sz]ation)|forger(?:y|ies))|\b(?:factor(?:ing|i[sz]ation)|forg(?:e|ery|ing))\b[^.]{0,60}\bRSA\b/],
  ['cryptographic weakness', /\bcryptographic (?:weakness(?:es)?|breaks?)\b|\bweakness(?:es)? in (?:\w+ ){0,3}(?:cryptograph|encryption algorithm|cryptosystem)/i],
  ['algorithm deprecation', new RegExp(`\\b(?:distrust\\w*|deprecat\\w+|disallow\\w*|phas(?:e|es|ed|ing) out|retir(?:e|es|ed|ing)|stop trusting|move away from)\\b[^.]{0,80}\\b${NAMED}|\\b${NAMED}\\b[^.]{0,60}\\b(?:distrusted|deprecated|disallowed|phased out|retired)\\b`, 'i')],
];
const WEAK = [
  ['RSA', /\bRSA\b(?! Conference| Security\b)/],
  ['elliptic curve', /\bECDSA\b|\bECDH\b|\bECC\b|\belliptic[- ]curve/],
  ['cryptography', /\bcryptograph(?:y|ers?)\b/i],
  ['algorithm', /\b(?:encryption|signature|hash|cryptographic) algorithms?\b|\bcryptosystems?\b|\bpublic-key\b/i],
  ['quantum computing', /\bquantum comput/i],
  ['key exchange', /\bkey (?:exchange|encapsulation|agreement)\b/i],
];
const MALWARE = /\bransomware\b|\bbackdoors?\b|\b(?:info)?stealers?\b|\bloaders?\b|\bRATs?\b|\bimplants?\b|\bC2\b|\bbotnets?\b|\bencrypt(?:s|ed|ing)? (?:files|victims?)/;

/** Why a story is tagged PQC: [] when it is not. `story` needs title and summary; tags and malware_family count when present. */
export function pqcSignals(story = {}) {
  const out = [];
  if ((story.sector_relevance || []).some((t) => typeof t === 'string' && TAG_LIKE.test(t.trim()))) out.push('tagged at extraction');
  const text = `${story.title || ''}\n${story.summary || ''}`;
  const core = CORE.filter(([, re]) => re.test(text)).map(([label]) => label);
  out.push(...core);
  if (story.malware_family || MALWARE.test(text)) return out;
  const algo = ALGO.filter(([, re]) => re.test(text)).map(([label]) => label);
  out.push(...algo);
  const weak = WEAK.filter(([, re]) => re.test(text)).map(([label]) => label);
  if (core.length || algo.length ? weak.length : weak.length >= 2) out.push(...weak);
  return out;
}
export const isPqcStory = (story) => pqcSignals(story).length > 0;

// What the database is asked for before the rule above decides: case-insensitive substrings of
// title and summary, plus the tag (the same arrangement as the ICS tab). Broader than the rule on
// purpose; a row it lets through that the rule rejects costs only bytes.
export const PQC_PREFILTER = ['quantum', 'pqc', 'ml-kem', 'ml-dsa', 'slh-dsa', 'fn-dsa', 'fips 20', 'crystals', 'kyber', 'dilithium', 'sphincs', 'crqc', 'q-day',
  'harvest now', 'harvest-now', 'hndl', 'crypto-agil', 'crypto agil', 'cryptograph', 'crypto inventor', 'cbom', 'cnsa',
  'p-256', 'p-384', 'p-521', 'secp', ' rsa', 'ecdsa', 'ecdh', ' ecc', 'elliptic', 'sha-1',
  'encryption algorithm', 'signature algorithm', 'hash algorithm', 'cryptosystem', 'public-key', 'cipher suite', 'tls 1',
  'key exchange', 'key encapsulation', 'key agreement'];
const PQC_OPENERS = ['rsa ', 'rsa-', 'ecc '];

/** The prefilter as PostgREST `or` filters, each short enough to sit comfortably in a URL. */
export function pqcFilters(maxLen = 1500) {
  const out = [];
  let cur = [`sector_relevance.cs.{${PQC_TAG}}`, ...PQC_OPENERS.flatMap((t) => [`title.ilike.${t}%`, `summary.ilike.${t}%`])];
  for (const t of PQC_PREFILTER) {
    const pair = [`title.ilike.%${t}%`, `summary.ilike.%${t}%`];
    if ([...cur, ...pair].join(',').length > maxLen) { out.push(cur.join(',')); cur = []; }
    cur.push(...pair);
  }
  if (cur.length) out.push(cur.join(','));
  return out;
}
/** The same prefilter for a row in hand (the in-memory store, and tests that the two agree). */
export function passesPqcPrefilter(story = {}) {
  if ((story.sector_relevance || []).includes(PQC_TAG)) return true;
  const title = String(story.title || '').toLowerCase(); const summary = String(story.summary || '').toLowerCase();
  return PQC_PREFILTER.some((t) => title.includes(t) || summary.includes(t)) || PQC_OPENERS.some((t) => title.startsWith(t) || summary.startsWith(t));
}
