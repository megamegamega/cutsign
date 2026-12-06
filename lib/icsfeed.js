// A second source of stories beside the daily brief: CISA's ICS advisories.
//
// The brief carries an ICS advisory only when a news site wrote about it, so the ICS / OT tab
// (lib/ics.js) was as thin as the brief. Each run now also reads CISA's public ICS advisory feed and
// adds the advisories that matter as stories of their own, at the end of the brief's list. From there
// they are ordinary stories: a light read each, the same scoring, the same bar for a deep read and
// for a card. Nothing here calls a model.
//
// What is added (pickAdvisories): advisories published in the last ICS_ADVISORY_DAYS days (7) that
// rate High or Critical (ICS_ADVISORY_MIN_CVSS, 7.0) or report exploitation, that no earlier run has
// read (no story carries them and their page is not in the sources table), and that the brief itself
// does not already link.
// At most ICS_ADVISORY_CAP a run (6): reported exploitation first, then the Energy sector, then the
// highest score. One
// passed over by the cap is still unread, so a busy advisory day spreads over the following runs.
// ICS_ADVISORIES=0 switches the whole thing off without a deploy.

export const ICS_FEED_URL = 'https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml';
export const ICS_SECTION = 'ICS advisory (CISA)';
const UA = 'Mozilla/5.0 (compatible; cutsign/0.1; +https://cutsign.vercel.app)';

const unesc = (s) => String(s || '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&');
const plain = (s) => unesc(String(s || '').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();

/** "icsa-26-328-03" → "2026-11-24": the id carries the year and the day of the year it was issued. */
export function advisoryDate(id) {
  const m = String(id || '').match(/^ics[a-z]*-(\d{2})-(\d{3})-\d{2}$/i);
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 366) return null;
  return new Date(Date.UTC(2000 + Number(m[1]), 0, Number(m[2]))).toISOString().slice(0, 10);
}

/** The feed as advisories: [{ id, title, url, published, cvss, cves, sectors, summary, exploited }]. */
export function parseIcsFeed(xml) {
  const out = [];
  for (const m of String(xml || '').matchAll(/<item\b[\s\S]*?<\/item>/gi)) {
    const it = m[0];
    const url = plain((it.match(/<link[^>]*>([\s\S]*?)<\/link>/i) || [])[1]);
    const idm = url.match(/^https:\/\/www\.cisa\.gov\/news-events\/ics-advisories\/(icsa-\d{2}-\d{3}-\d{2})$/i);
    if (!idm) continue; // only advisory pages on cisa.gov become a story's source
    const id = idm[1].toUpperCase();
    const body = unesc((it.match(/<description[^>]*>([\s\S]*?)<\/description>/i) || [])[1] || '');
    const text = plain(body);
    // scores: the summary table ("v3 9.8") and each flaw's metrics rows ("9.8" beside its severity)
    const scores = [...body.matchAll(/<td>\s*v\d(?:\.\d)?\s+(\d{1,2}\.\d)\s*<\/td>/gi), ...body.matchAll(/<td>\s*(\d{1,2}\.\d)\s*<\/td>\s*<td>\s*(?:CRITICAL|HIGH|MEDIUM|LOW)\s*<\/td>/gi)]
      .map((x) => Number(x[1])).filter((n) => n >= 0 && n <= 10);
    const sectors = plain((body.match(/Critical Infrastructure Sectors:\s*<\/strong>([\s\S]*?)<\/li>/i) || [])[1]).split(/\s*,\s*/).filter(Boolean);
    const summary = plain((body.match(/<h2>\s*Summary\s*<\/h2>\s*<p>([\s\S]*?)<\/p>/i) || [])[1]);
    // CISA's standing sentence is "No known public exploitation … has been reported"; anything else that speaks of exploitation is a report of it
    const denies = /\bno known (?:public )?exploitation\b/i.test(text);
    const reports = /\b(?:exploited in the wild|actively exploited|active exploitation|exploitation (?:has been|was) (?:reported|observed)|known exploited)\b/i.test(text.replace(/\bno known (?:public )?exploitation[^.]*\./gi, ''));
    out.push({
      id, title: plain((it.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]), url: url.toLowerCase(), published: advisoryDate(id),
      cvss: scores.length ? Math.max(...scores) : null, cves: [...new Set(text.match(/\bCVE-\d{4}-\d{4,}\b/g) || [])],
      sectors, summary, exploited: reports ? true : denies ? false : null,
    });
  }
  return out;
}

// the cards' ICS reader is an ICS or energy-sector CISO: an advisory CISA files under Energy goes ahead of one it does not
const energy = (a) => (a.sectors || []).some((s) => /^energy$/i.test(s));

/** The advisories worth a story today, in the order they are added. Pure. */
export function pickAdvisories(advisories, { now = Date.now(), days = 7, minCvss = 7, cap = 6, seen = new Set() } = {}) {
  const since = new Date(now - days * 86400_000).toISOString().slice(0, 10);
  const today = new Date(now + 86400_000).toISOString().slice(0, 10); // a feed a few hours ahead of UTC is still today's
  const byId = new Map();
  for (const a of advisories) if (a?.id && a.published && !byId.has(a.id)) byId.set(a.id, a);
  return [...byId.values()]
    .filter((a) => a.published >= since && a.published <= today && !seen.has(a.url))
    .filter((a) => a.exploited === true || (a.cvss != null && a.cvss >= minCvss))
    .sort((a, b) => Number(b.exploited === true) - Number(a.exploited === true) || Number(energy(b)) - Number(energy(a)) || (b.cvss ?? 0) - (a.cvss ?? 0)
      || b.published.localeCompare(a.published) || a.id.localeCompare(b.id))
    .slice(0, Math.max(0, cap));
}

const trunc = (s, n) => (String(s || '').length > n ? `${String(s).slice(0, n - 1).trimEnd()}…` : String(s || ''));

/** One advisory as a brief item (the shape lib/parse-brief.js gives the pipeline), in CISA's own claims and no stronger. */
export function advisoryItem(a) {
  const bits = [`CISA ICS advisory ${a.id}, published ${a.published}: ${a.title}.`];
  if (a.summary) bits.push(trunc(a.summary, 600));
  if (a.cvss != null) bits.push(`Highest CVSS base score in the advisory: ${a.cvss}.`);
  if (a.cves.length) bits.push(`CVEs: ${a.cves.slice(0, 12).join(', ')}${a.cves.length > 12 ? ` and ${a.cves.length - 12} more` : ''}.`);
  if (a.sectors.length) bits.push(`Sectors CISA lists: ${a.sectors.join(', ')}.`);
  bits.push(a.exploited === true ? 'The advisory reports exploitation.' : a.exploited === false ? 'CISA reports no known public exploitation.' : 'The advisory does not say whether exploitation has been seen.');
  return {
    section: ICS_SECTION, severity: a.cvss == null ? null : a.cvss >= 9 ? 'Critical' : a.cvss >= 7 ? 'High' : a.cvss >= 4 ? 'Medium' : 'Low',
    label: `${a.id}: ${a.title}`, text: bits.join(' '), urls: [a.url],
  };
}

const num = (k, d) => { const v = Number(process.env[k]); return process.env[k] !== undefined && process.env[k] !== '' && Number.isFinite(v) ? v : d; };

/**
 * The items to add to a run. Never throws: a feed that cannot be read adds nothing and says why.
 * @param briefUrls every link the brief's own items carry (an advisory the brief links is the brief's story)
 * @param runId     the run being parsed: its own advisory stories do not count as read, so a repeated parse picks the same ones
 * @returns {{ items: object[], note: string|null, considered: number }}
 */
export async function icsAdvisoryItems(store, { briefUrls = [], fetchImpl = fetch, now = Date.now(), runId = null } = {}) {
  if (process.env.ICS_ADVISORIES === '0') return { items: [], note: null, considered: 0 };
  try {
    const r = await fetchImpl(ICS_FEED_URL, { headers: { 'User-Agent': UA, Accept: 'application/rss+xml, application/xml;q=0.9, */*;q=0.5' }, redirect: 'follow', signal: AbortSignal.timeout(20_000) });
    if (!r.ok) return { items: [], note: `ICS advisory feed answered HTTP ${r.status}`, considered: 0 };
    const all = parseIcsFeed(await r.text());
    if (!all.length) return { items: [], note: 'ICS advisory feed had no advisories in the expected shape', considered: 0 };
    const linked = new Set(briefUrls.map((u) => String(u).toLowerCase().replace(/\/+$/, '')));
    const fresh = all.filter((a) => !linked.has(a.url));
    // read before: a story of an earlier run carries the advisory, or some run fetched its page as a source
    const [ids, urls] = await Promise.all([store.advisoryIdsKnown(fresh.map((a) => a.id), runId), store.sourceUrlsKnown(fresh.map((a) => a.url))]);
    const known = new Set(ids);
    const seen = new Set([...urls.map((u) => String(u).toLowerCase()), ...fresh.filter((a) => known.has(a.id)).map((a) => a.url)]);
    const picked = pickAdvisories(fresh, { now, days: num('ICS_ADVISORY_DAYS', 7), minCvss: num('ICS_ADVISORY_MIN_CVSS', 7), cap: num('ICS_ADVISORY_CAP', 6), seen });
    return { items: picked.map(advisoryItem), note: null, considered: all.length };
  } catch (e) {
    return { items: [], note: `ICS advisory feed could not be read: ${String(e?.message || e).slice(0, 160)}`, considered: 0 };
  }
}
