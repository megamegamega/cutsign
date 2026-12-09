// Day-over-day diffing. Pure functions, no I/O.
//
// Story updates: most of the brief is running coverage of the same campaigns. A story is an "update"
// of a prior one (trailing 14 days) when both are about the same CVE (subjectCves: a CVE one of them
// only lists or mentions ties nothing), OR name the same specific malware family,
// OR name the same threat actor AND share at least one IoC. (Actor alone is too loose — APT28 runs
// many unrelated campaigns.) The same actor is any name in common once aliases are split (actorNames).
// OR share a specific indicator (an address, a domain, a URL or a hash seen in few briefs) AND a name in
// their titles (titleNames): a follow-up with no CVE, actor or family still names the product, and an
// indicator alone is too loose (two campaigns can share a host).
//
// Behavior novelty: a behavior is "seen before" when an earlier behavior has the same pattern_kind,
// the same parent (or both unknown), and children sets overlapping by at least half (Jaccard ≥ 0.5) —
// sources describe the same tradecraft with slightly different command lists day to day.

const norm = (x) => String(x ?? '').toLowerCase().replace(/[^a-z0-9.]+/g, ' ').trim();

// Families too generic to identify a campaign on their own.
const GENERIC_MALWARE = new Set(['', 'unknown', 'none', 'n a', 'ransomware', 'backdoor', 'webshell', 'web shell', 'rat',
  'infostealer', 'stealer', 'loader', 'cryptominer', 'miner', 'xmrig', 'cobalt strike', 'mimikatz', 'implant', 'trojan']);

// Words that name no one: an "actor" that is only these matches nothing.
const GENERIC_ACTOR = new Set(['unknown', 'unattributed', 'unnamed', 'multiple', 'various', 'none', 'na', 'threatactor', 'threatactors', 'attackers', 'hackers', 'statesponsored', 'nationstate', 'cybercriminals', 'hacktivists']);
/**
 * Every name a story gives its actor, spelling aside: "TGR-STA-1128 (Cyber Av3ngers)" and
 * "TGR-STA-1128 (CyberAv3ngers, Storm-0784)" are the same actor under different lists of aliases
 * (2026-12-04: those two were not linked, and the second day of the story counted as a first).
 * Split on brackets, commas, slashes and "aka"; letters and digits only; names under four
 * characters and words that name no one are dropped.
 */
export function actorNames(actor) {
  return new Set(String(actor ?? '').toLowerCase().split(/[()\[\],;/|]|\baka\b|\ba\.k\.a\.?|\balso known as\b|\balso tracked as\b|\btracked as\b/)
    .map((x) => x.replace(/[^a-z0-9]+/g, '')).filter((x) => x.length >= 4 && !GENERIC_ACTOR.has(x)));
}
const sameActor = (a, b) => { const A = actorNames(a); if (!A.size) return false; for (const x of actorNames(b)) if (A.has(x)) return true; return false; };

/** Indicator types that tie two stories when shared: network indicators and hashes, never a file name or a path. */
export const SPECIFIC_IOC_TYPES = new Set(['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5']);
/** An indicator seen in more briefs than this is shared infrastructure (a paste site, a tunnel host), not a campaign's own. */
export const SHARED_IOC_MAX_SEEN = 5;
/** The ids, among `iocs` rows ({ id, type, seen_count }), that are specific enough to tie two stories. */
export const specificIocIds = (iocs = []) => new Set(iocs.filter((i) => i && SPECIFIC_IOC_TYPES.has(i.type) && Number(i.seen_count || 1) <= SHARED_IOC_MAX_SEEN).map((i) => i.id));

// Capitalised words that name a time or a place, not a subject.
const NAME_STOP = new Set(['january', 'february', 'march', 'april', 'june', 'july', 'august', 'september', 'october', 'november', 'december',
  'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday', 'iran', 'iranian', 'russia', 'russian', 'china', 'chinese', 'north', 'south', 'east', 'west',
  'korea', 'korean', 'ukraine', 'ukrainian', 'europe', 'european', 'america', 'american', 'british', 'britain', 'israel', 'israeli', 'india', 'indian', 'asia', 'asian',
  'german', 'germany', 'french', 'france', 'japan', 'japanese', 'taiwan', 'taiwanese', 'vietnam', 'vietnamese', 'pakistan', 'pakistani', 'turkey', 'turkish', 'middle',
  'windows', 'linux', 'android', 'internet', 'state', 'states', 'united', 'kingdom', 'federal', 'national',
  // words product names are built from, which name nothing alone
  'software', 'server', 'servers', 'center', 'centre', 'media', 'backup', 'cyber', 'security', 'cloud', 'manager', 'management', 'enterprise', 'service', 'services',
  'system', 'systems', 'gateway', 'platform', 'suite', 'network', 'networks', 'mobile', 'desktop', 'core', 'studio', 'connect', 'access', 'control', 'endpoint',
  'firewall', 'router', 'email', 'mail', 'office', 'teams', 'team', 'group', 'labs', 'research', 'threat', 'intelligence', 'agency', 'police', 'ministry', 'department']);
/**
 * The names a title gives its subject, lower-cased: words that are spelled like a name (an inner capital,
 * as in GL.iNet or TeamCity; letters with a digit, as in IoT2050) wherever they stand, and capitalised
 * words of four letters or more anywhere but first (a headline's first word is capitalised for being
 * first). Acronyms (PLC, DLL, VPN), CVE ids, months, places, platforms and the words product names are
 * built from (Server, Cloud, Security) name no subject.
 */
export function titleNames(title) {
  const out = new Set();
  String(title ?? '').split(/[\s,;:"“”‘’()\[\]/]+/).forEach((raw, i) => {
    const w = raw.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '').replace(/['’]s$/i, '');
    if (w.length < 4 || /^cve-/i.test(w) || !/[a-z\d]/.test(w)) return; // an all-capital word is an acronym unless it carries a number (TGR-STA-1128)
    const spelled = /[a-z.-][A-Z]/.test(w) || (/\d/.test(w) && (w.match(/[A-Za-z]/g) || []).length >= 3);
    const capitalised = i > 0 && /^[A-Z][a-z]{3,}/.test(w);
    if (!spelled && !capitalised) return;
    const low = w.toLowerCase();
    if (low.split('-').some((part) => NAME_STOP.has(part))) return;
    out.add(low);
  });
  return out;
}
export const sharesName = (a, b) => { const A = titleNames(a); if (!A.size) return false; for (const x of titleNames(b)) if (A.has(x)) return true; return false; };

const cvesIn = (text) => new Set((String(text ?? '').match(/CVE-\d{4}-\d{4,}/gi) || []).map((c) => c.toUpperCase()));
/**
 * The CVEs a story is about, as opposed to the ones it lists. A story's `cves` holds every CVE its
 * sources name: a monthly patch roundup lists the flaws of five unrelated stories, and a write-up of
 * one flaw names another to say it is a separate issue. Tying stories by any listed CVE chained four
 * unrelated stories into one thread, and one card was rewritten from the last of them (2026-12-09:
 * an Exchange zero-day, the Patch Tuesday roundup, NemesIIS and IIS2Bleed). So:
 *  - the CVEs the headline names, when it names any;
 *  - else, for a list of one or two CVEs, those the summary names, or the list when it names none;
 *  - else (three or more listed, none in the headline) none: a roundup is about no single flaw.
 * `orAll`: the whole list in that last case, for a caller that must not lose a flaw (KEV rules).
 * Pure. @returns Set of upper-case CVE ids
 */
export function subjectCves(s, { orAll = false } = {}) {
  const list = [...new Set((s?.cves || []).map((c) => String(c).toUpperCase()))];
  const inTitle = cvesIn(s?.title);
  if (inTitle.size) return inTitle;
  if (list.length > 2) return new Set(orAll ? list : []);
  const inSummary = [...cvesIn(s?.summary)].filter((c) => list.includes(c));
  return new Set(inSummary.length ? inSummary : list);
}

export function storyKeys(s) {
  const malware = norm(s.malware_family);
  return {
    cves: new Set((s.cves || []).map((c) => String(c).toUpperCase())),
    subjects: subjectCves(s),
    actor: norm(s.threat_actor) || null,
    malware: GENERIC_MALWARE.has(malware) ? null : malware,
  };
}

/** Stable text fingerprint (stored on stories.fingerprint). */
export function fingerprint(s) {
  const k = storyKeys(s);
  return [...[...k.cves].sort().map((c) => `cve:${c}`), k.actor && `actor:${k.actor}`, k.malware && `malware:${k.malware}`]
    .filter(Boolean).join('|') || null;
}

/**
 * Find the prior story this one updates.
 * @param story  { cves, title, summary, threat_actor, malware_family }
 * @param iocIds Set of this story's IoC ids
 * @param priors [{ story, iocIds:Set }] from other runs, any order
 * @param specific Set of the IoC ids that can tie two stories by themselves when the titles share a name
 *                 (specificIocIds); without it that rule is not applied
 * @returns the most recent matching prior story, or null
 */
export function findUpdatedStory(story, iocIds, priors, { specific = null } = {}) {
  const k = storyKeys(story);
  const hits = priors.filter(({ story: p, iocIds: pIocs }) => {
    const pk = storyKeys(p);
    if ([...k.subjects].some((c) => pk.subjects.has(c))) return true; // a CVE both are about
    if (k.malware && k.malware === pk.malware) return true;
    if (k.actor && pk.actor && (k.actor === pk.actor || sameActor(story.threat_actor, p.threat_actor)) && [...iocIds].some((id) => pIocs.has(id))) return true;
    if (specific && [...iocIds].some((id) => specific.has(id) && pIocs.has(id)) && sharesName(story.title, p.title)) return true;
    return false;
  });
  hits.sort((a, b) => String(b.story.created_at).localeCompare(String(a.story.created_at)));
  return hits[0]?.story || null;
}

/**
 * Same-brief siblings: two items in one brief that are one campaign by the rule above (a brief
 * often carries two outlets' takes on a story, hours apart, and the model rates each item alone).
 * The later item — by first publication, then brief order — updates the earlier one, so the chain
 * stays linear even when the earlier item already updates yesterday's row; and a group takes its
 * strongest priority, with the reason saying so. Pure.
 * @param stories this run's extracted rows (priority, priority_reason, ordinal, first_published_at, created_at, cves, threat_actor, malware_family)
 * @param iocsOf  id → Set of IoC ids
 * @returns Map id → the fields to change: { updates_story_id } and/or { priority, priority_reason }
 */
export function linkSiblings(stories, iocsOf = () => new Set(), { specific = null } = {}) {
  const key = (s) => `${s.first_published_at || '9999-99-99'}|${String(s.ordinal ?? 0).padStart(6, '0')}|${s.created_at || ''}`;
  const sorted = [...stories].sort((a, b) => key(a).localeCompare(key(b)));
  const patch = new Map();
  const parent = new Map();
  const earlier = []; // as priors for findUpdatedStory; created_at stands in as the order key so "most recent" is the nearest earlier sibling
  for (const s of sorted) {
    const hit = findUpdatedStory(s, iocsOf(s.id), earlier, { specific });
    if (hit) { parent.set(s.id, hit.id); patch.set(s.id, { updates_story_id: hit.id }); }
    earlier.push({ story: { ...s, created_at: key(s) }, iocIds: iocsOf(s.id) });
  }
  const rootOf = (id) => { let cur = id; const seen = new Set(); while (parent.has(cur) && !seen.has(cur)) { seen.add(cur); cur = parent.get(cur); } return cur; };
  const groups = new Map();
  for (const s of sorted) { const r = rootOf(s.id); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(s); }
  for (const rows of groups.values()) {
    const best = Math.min(...rows.map((s) => s.priority ?? 3));
    for (const s of rows) {
      if ((s.priority ?? 3) <= best) continue;
      patch.set(s.id, { ...(patch.get(s.id) || {}), priority: best, priority_reason: `${s.priority_reason || ''} (raised to P${best}: the same brief carries a P${best} item on this campaign)`.trim() });
    }
  }
  return patch;
}

const childSet = (b) => new Set((b.children || []).map(norm).filter(Boolean));
function jaccard(a, b) {
  if (!a.size && !b.size) return 1;
  let inter = 0; for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

export function sameBehavior(a, b) {
  return a.pattern_kind === b.pattern_kind && norm(a.parent) === norm(b.parent) && jaccard(childSet(a), childSet(b)) >= 0.5;
}

/** True if no prior behavior matches. */
export const isNovelBehavior = (b, priorBehaviors) => !priorBehaviors.some((p) => sameBehavior(b, p));
