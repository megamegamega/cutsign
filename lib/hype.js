// Hype score and the card-draft loop: surface the stories a CISO will ask about before they ask,
// from what the pipeline already stores, and keep an AI-generated draft current as the evidence
// changes. hypeScore is pure. hypeSweep runs after each brief is sent and from the watch
// tick when something developed:
//   score ≥ HYPE_NOMINATE  → nominated to Discord (once, again if the score rises by 2)
//   score ≥ HYPE_SURFACE   → an AI draft is generated (lib/carddraft.js) once something is actionable,
//     (or P1 on day one)     and published as an AI verdict card at /cards/<slug>. When the card's
//                            thread gains a fact it does not hold (cardFacts), it is revised as a new
//                            version: at once for a KEV listing, fix version, vendor-stated behavior or
//                            material development, once a UTC day for anything else, and at most
//                            CARD_REISSUES_PER_DAY times a UTC day. A nominee under the bar is not drafted.
//   publishing             → the card goes live
//                            (CARD_AUTOPUBLISH, default on): chip on the CISO view, verdict_card in
//                            the agent JSON, listed on the Cards tab, "published" email. Revisions
//                            re-issue it in place; a dismissed draft unpublishes it.
// "P1 on day one" is the brief's first CARD_P1_PER_DAY (3) P1 threads, in brief order (dayOneIds),
// and its first ICS / OT P1 when those hold none (CARD_ICS_PER_DAY). A P1 KEV-listed within the week
// gets its card on any sweep, whatever its score (CARD_KEV_P1).
// Every draft carries an automated detection-coverage check (lib/coverage.js: KEV, NVD, scanner
// and distro sources, vendor feeds and changelogs, IDS rules, Nuclei), re-asked daily; a change
// is posted to Discord. Hand-written cards (lib/cards.js) get the same daily check, stored on
// their manifest story row and shown on the card page by lifecycle.js, and an AI re-issue draft
// whenever something develops after their as-of date. No person is in the loop by default.
//
// Signals (tune here; every nomination lists the ones that fired):
//   priority        P1 +2, P2 +1               deep read               +1
//   KEV             +3 when a CVE in the thread was added to CISA KEV within 3 days of the brief
//                   (a listing from months ago scores nothing: it is not news)
//   thread age      +1 per earlier brief in the update chain (max +2)
//   coverage        +1 at 3 distinct publishers across the thread, +1 more at 5
//   primary source  +1 (vendor / CERT page, or tier-A published guidance)
//   exposure        +1 when the sources state internet-facing or edge exposure
//   actor           +1 when an actor is named
//   watch (48 h)    material development +2, public PoC repo +1, two or more new write-ups +1
//
// Actionable (what makes a draft worth writing): published detection guidance, a vendor-stated
// behavior, a fix version, a fresh KEV listing, evidence samples, or new IoCs. A nominated story
// with none of these waits; the loop picks it up the moment one appears.
//
// Backtest over the Oct 15–27 2026 briefs (public JSON + the KEV feed): nominating at 6 fires about
// 1.6 threads a day and would have flagged 5 of the 9 hand-chosen cards, BeyondTrust 7 days and
// PHP2Shell 4 days before they were written; the other four were judgment picks that no score
// reaches. Surfacing at 9 is roughly one every few days.

import { createHash } from 'node:crypto';
import { isPrimary, fetchSource, usable, injectionMatch } from './fetch-source.js';
import { cardForStory, slugFor, activeCards, aiCard, archiveCandidates, publishedRows, ARCHIVE_QUIET_DAYS, storylessCard } from './cards.js';
import { postDiscord } from './discord.js';
import { sendDigest } from './email.js';
import { buildDigestData } from './render.js';
import { findUpdatedStory, subjectCves, sharesName } from './diff.js';
import { draftRequest, finishDraftAnswer, huntsWithoutEsql, backfillEsql, isIcsThread, isIcsCoverage, MAX_DEVELOPMENTS, DEVELOPMENT_CHARS } from './carddraft.js';
import { callStructured, submitStructured } from './llm.js';
import { batchMode, batchPlan } from './batchmode.js';
import { checkCoverage, coverageTerms, diffCoverage, coverageStale } from './coverage.js';
import { unreadUrls } from './carddraft.js';
import { notifyCardPublished, announceHandCards } from './subscribe.js';
import { scannerNames } from './scannernames.js';
import { namedProducts } from './exposure.js';
import { actionsDue, actionsStale, deriveActions, failedActions, storedActions, sharedPlatform } from './actions.js';
import { wantedKeys, lookup, enrichDue } from './enrich.js';

const num = (k, d) => Number(process.env[k] ?? d);
export const thresholds = () => ({ nominate: num('HYPE_NOMINATE', 6), surface: num('HYPE_SURFACE', 9) });
/** Publish AI drafts that cross the surface bar (default on; CARD_AUTOPUBLISH=0 keeps them as drafts). */
export const autopublish = () => process.env.CARD_AUTOPUBLISH !== '0';
/** A brief's top P1s (dayOneIds) are drafted and published on day one, whatever their score (CARD_P1_DAY_ONE=0 reverts to score-only). */
export const p1DayOne = () => process.env.CARD_P1_DAY_ONE !== '0';
export const P1_REASON = 'P1: card on day one (score below the publish bar; revised as the story develops)';
/** At most this many P1 threads of one brief get a day-one card (CARD_P1_PER_DAY, default 3); the others wait for the publish bar like any story. */
export const p1PerDay = () => num('CARD_P1_PER_DAY', 3);
/** A day-one first draft is written live on the 13:00 UTC collector tick, not batched for a later one (CARD_DAY_ONE_LIVE=0 batches it: half the price, the card an hour or two later). */
export const dayOneLive = () => process.env.CARD_DAY_ONE_LIVE !== '0';
/**
 * A brief's ICS / OT P1s are not left behind its first three: this many of them (CARD_ICS_PER_DAY, default 1;
 * 0 turns the rule off) hold a day-one card, so the first one past the three gets a slot of its own when the
 * three hold none. At most this many extra drafts a brief.
 */
export const icsPerDay = () => num('CARD_ICS_PER_DAY', 1);
/**
 * A P1 whose flaw CISA listed as exploited in the last KEV_P1_DAYS days gets its card whatever its score
 * (CARD_KEV_P1=0 reverts to the score and the day-one slots): the listing is the confirmation the score
 * waits for, and it often lands days after the brief, when no day-one slot applies. Bounded by the
 * listing's age, so a run swept weeks later does not card what it once carried.
 */
export const kevP1 = () => process.env.CARD_KEV_P1 !== '0';
// the CVEs a thread's stories are about (lib/diff.js subjectCves; a story that names none keeps its list): a
// KEV listing counts for the flaw a story covers, not for one it mentions (2026-12-09: a card on one IIS flaw
// was scored on the KEV listing of an Exchange flaw a linked roundup listed)
const aboutCves = (thread) => [...new Set(thread.flatMap((r) => [...subjectCves(r, { orAll: true })]))];
export const KEV_P1_DAYS = 7;
export const KEV_P1_REASON = 'KEV-listed P1: card whatever the score (CISA lists the flaw as exploited)';
/** The thread's CVEs whose KEV listing is at most KEV_P1_DAYS days old at `now`. `kev`: Map cve → dateAdded. */
export const kevListedLately = (thread, kev, now) => aboutCves(thread)
  .filter((c) => { const age = Date.parse(new Date(now).toISOString().slice(0, 10)) - Date.parse(kev.get(c)); return kev.has(c) && age >= -DAY && age <= KEV_P1_DAYS * DAY; }); // whole days: the catalog gives a date
export const ICS_SLOT_REASON = 'ICS / OT: the brief\'s first control-system P1 gets a day-one card beyond the first P1s';
/** A day-one card up later than this after its brief went out is slow, and the daily look says so (dayOneCheck). */
export const DAY_ONE_SLOW_MS = 4 * 3600_000;
/**
 * The stories of a brief that hold a day-one card: its first CARD_P1_PER_DAY P1 threads in brief order (deep
 * reads first, then as the brief ranked them), threads with a hand-written card aside. Read from the brief
 * alone (no scores, no drafts table), so every sweep of the run and the batch collector name the same
 * stories, and a slot is never handed on because its story got its card. Empty with CARD_P1_DAY_ONE=0.
 */
export function dayOneIds(d) {
  const ids = new Set(); const seen = new Set(); const cap = p1PerDay();
  if (!p1DayOne()) return ids;
  const lookup = (id) => d.priorById?.get(id) || null;
  for (const s of d.analyzed) {
    if (ids.size >= cap) break;
    if (s.priority !== 1 || d.analyzed.some((x) => x.updates_story_id === s.id)) continue;
    const head = threadOf(s, d.priorById)[0].id;
    if (seen.has(head)) continue;
    seen.add(head);
    if (!cardForStory(s, lookup)) ids.add(s.id);
  }
  // the ICS / OT slot: read from the brief alone, like the slots above
  ids.icsSlot = new Set();
  const want = icsPerDay();
  if (want > 0) {
    let have = 0; const heads = new Set();
    for (const s of d.analyzed) {
      if (have >= want) break;
      if (s.priority !== 1 || d.analyzed.some((x) => x.updates_story_id === s.id)) continue;
      const thread = threadOf(s, d.priorById);
      if (heads.has(thread[0].id)) continue;
      heads.add(thread[0].id);
      if (!isIcsThread(thread)) continue;
      have++; // one of the first P1s, or a thread with a hand-written card: the reader has a card for it
      if (!ids.has(s.id) && !cardForStory(s, lookup)) { ids.add(s.id); ids.icsSlot.add(s.id); }
    }
  }
  return ids;
}
/** At most this many revisions of one card a UTC day (CARD_REISSUES_PER_DAY, default 3); past it the new facts wait and Discord says so. */
export const reissuesPerDay = () => num('CARD_REISSUES_PER_DAY', 3);
const SITE = () => process.env.PUBLIC_BASE_URL || 'https://cutsign.vercel.app';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const DAY = 86_400_000;
// room a story needs before the sweep starts it: one draft call (and its retry), the coverage checks and
// the subscriber mail with its PDF; the same reserve the extract step keeps for a deep read
export const DRAFT_RESERVE_MS = 150_000;
// and before one card's coverage check (or a hand card's announcement mail) in the closing coverage sweep
const COVERAGE_RESERVE_MS = 60_000;

const hostOf = (u) => { try { return new URL(u).hostname.replace(/^www\./, '').toLowerCase(); } catch { return ''; } };
const daysBetween = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / DAY);
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const sid8 = (id) => `s-${String(id).slice(0, 8)}`;

/** Rows of a story's update chain, oldest first, ending with the story itself. */
export function threadOf(story, priorById = new Map()) {
  const rows = [story];
  const seen = new Set([story.id]);
  let cur = story;
  while (cur.updates_story_id && !seen.has(cur.updates_story_id)) {
    const p = priorById.get(cur.updates_story_id);
    if (!p) break;
    seen.add(p.id); rows.unshift(p); cur = p;
  }
  return rows;
}

const freshKev = (thread, kev, date) => aboutCves(thread)
  .filter((c) => kev.has(c) && daysBetween(kev.get(c), date) >= -1 && daysBetween(kev.get(c), date) <= 3);
const windowEvents = (thread, events, now) => { const ids = new Set(thread.map((r) => r.id)); return events.filter((e) => ids.has(e.watch_story_id) && now - Date.parse(e.created_at) <= 2 * DAY); };

/**
 * Score one story in the context of its thread. Pure.
 * @param story   analyzed story (priority, selected, cves, threat_actor, raw_iocs.exposure, sources, guidance)
 * @param thread  rows oldest → newest ending with `story` (from threadOf)
 * @param kev     Map cveID → dateAdded (YYYY-MM-DD)
 * @param events  watch events [{ watch_story_id, created_at, kind, level, assessment }]
 * @param day     the brief date (YYYY-MM-DD); @param now ms, for the 48 h watch window
 */
export function hypeScore({ story, thread = [story], kev = new Map(), events = [], day, now = Date.now() }) {
  const reasons = [];
  let score = 0;
  const add = (n, why) => { if (n > 0) { score += n; reasons.push(`${why} +${n}`); } };
  const date = day || story.brief_date || String(story.created_at || '').slice(0, 10);

  if (story.priority === 1) add(2, 'P1'); else if (story.priority === 2) add(1, 'P2');
  if (story.selected) add(1, 'deep read');
  const fresh = freshKev(thread, kev, date);
  if (fresh.length) add(3, `KEV ${fresh.join(', ')}`);
  // days the story has run, not rows: two items in one brief are one day (an undated row counts as its own)
  const dayOf = (r) => r.brief_date || String(r.created_at || '').slice(0, 10) || r.id;
  const days = new Set(thread.map(dayOf)).size;
  if (days > 1) add(Math.min(days - 1, 2), `day ${days} of the story`);

  const urls = thread.flatMap((r) => [...(r.source_urls || []), ...((r.sources || []).map((s) => s.url))]);
  const hosts = new Set(urls.map(hostOf).filter(Boolean));
  if (hosts.size >= 3) add(1, `${hosts.size} publishers`);
  if (hosts.size >= 5) add(1, 'five or more publishers');
  if (urls.some(isPrimary) || (story.guidance || []).some((g) => g.publisher_tier === 'A')) add(1, 'primary source');

  const exposure = JSON.stringify(story.raw_iocs?.exposure || story.exposure || {});
  if (/internet|exposed|public-facing|edge device|vpn|appliance|management interface/i.test(exposure)) add(1, 'internet-facing exposure stated');
  if (story.threat_actor) add(1, 'actor named');

  const win = windowEvents(thread, events, now);
  if (win.some((e) => e.level === 'HIGH' && e.assessment?.material)) add(2, 'material development on watch');
  if (win.some((e) => e.kind === 'poc_repo')) add(1, 'public PoC repo');
  if (win.filter((e) => e.kind === 'new_source').length >= 2) add(1, 'new write-ups on watch');

  return { score, reasons };
}

/** What the evidence currently is, as a comparable object; a draft records the one it was built from. */
export function evidenceFingerprint({ story, thread, kev = new Map(), events = [], day, now = Date.now() }) {
  const date = day || story.brief_date || String(story.created_at || '').slice(0, 10);
  return {
    days: new Set(thread.map((r) => r.brief_date || String(r.created_at || '').slice(0, 10) || r.id)).size,
    guidance: (story.guidance || []).length,
    behaviors: (story.behaviors || []).filter((b) => b.vendor_stated).length,
    samples: (story.samples || []).length,
    iocs: (story.newIocs || []).length + (story.repeatIocs || []).length,
    kev: freshKev(thread, kev, date).sort(),
    fixed_in: story.raw_iocs?.exposure?.fixed_in || null,
    material: windowEvents(thread, events, now).filter((e) => e.level === 'HIGH' && (e.assessment?.material || e.kind === 'kev_added')).length, // a KEV listing weeks after the brief is a development too
  };
}

/** Human-readable deltas between two fingerprints (what the revision should attend to). */
export function describeChanges(prev, cur) {
  if (!prev) return [];
  const out = [];
  if (cur.days > prev.days) out.push(`the story ran ${cur.days - prev.days} more day${cur.days - prev.days === 1 ? '' : 's'} (now ${cur.days})`);
  if (cur.guidance > prev.guidance) out.push(`${cur.guidance - prev.guidance} new published detection guidance item${cur.guidance - prev.guidance === 1 ? '' : 's'}`);
  if (cur.behaviors > prev.behaviors) out.push(`${cur.behaviors - prev.behaviors} new vendor-stated behavior${cur.behaviors - prev.behaviors === 1 ? '' : 's'}`);
  if (cur.samples > prev.samples) out.push(`${cur.samples - prev.samples} new evidence sample${cur.samples - prev.samples === 1 ? '' : 's'}`);
  if (cur.iocs > prev.iocs) out.push(`${cur.iocs - prev.iocs} new IoC${cur.iocs - prev.iocs === 1 ? '' : 's'}`);
  const newKev = (cur.kev || []).filter((c) => !(prev.kev || []).includes(c));
  if (newKev.length) out.push(`CISA KEV listed ${newKev.join(', ')}`);
  if (cur.fixed_in && cur.fixed_in !== prev.fixed_in) out.push(`a fix version is now stated: ${cur.fixed_in}`);
  if (cur.material > (prev.material || 0)) out.push(`${cur.material - (prev.material || 0)} material development${cur.material - (prev.material || 0) === 1 ? '' : 's'} on watch`);
  return out;
}

/** Is there anything a defender can act on yet? (A draft with nothing to do is noise.) */
// Something to act on: published guidance, a vendor-stated behavior, samples or IoCs, a fresh KEV listing, a
// fix version, or a HIGH material development in the last 48 h (exploitation confirmed, fix out, affected
// versions, new behaviors or IoCs in a write-up) — the way a story thin on its day becomes a card later.
export const actionable = (fp) => fp.guidance > 0 || fp.behaviors > 0 || fp.samples > 0 || fp.iocs > 0 || fp.kev.length > 0 || !!fp.fixed_in || (fp.material || 0) > 0;

const h10 = (s) => createHash('sha1').update(s).digest('hex').slice(0, 10);
const norm = (s) => String(s || '').toLowerCase().replace(/\s+/g, ' ').trim();
// "FortiOS 7.0.3 and later", "7.0.3" → 7.0.3: the version numbers (and KB ids), so a rephrasing is not a new fact
const fixTokens = (f) => [...new Set(norm(f).match(/\bkb\d{5,}\b|\d+(?:\.\d+)+/g) || [])];

/**
 * What a card holds, as stable keys over its whole thread: a KEV listing of a CVE it names, a stated
 * fix version, a vendor-stated behavior (by ATT&CK technique), a published guidance item (by link),
 * an evidence sample and an IoC (by value), a material watch development (by event). A card is
 * revised only when this set gains a key it does not hold: another day of coverage, more outlets, a
 * development aging out of the 48 h window, or the same story read from a second brief adds none.
 * @param ids  the story rows to read: the card's whole thread when seeding, the swept brief's copy after
 * @param kev  Map cveID → entry; @param events watch events with watch_story_id
 */
export async function cardFacts(store, { ids, kev = new Map(), events = [] }) {
  const [rows, behaviors, evidence, links] = await Promise.all([store.getStories(ids), store.listBehaviors(ids), store.listEvidence(ids), store.listStoryIocs(ids)]);
  const keys = new Set();
  for (const c of aboutCves(rows)) if (kev.has(c)) keys.add(`kev:${c}`);
  for (const r of rows) for (const v of fixTokens(r.raw_iocs?.exposure?.fixed_in)) keys.add(`fix:${v}`);
  for (const b of behaviors) if (b.vendor_stated) keys.add(`beh:${b.attack_technique || b.pattern_kind}`);
  for (const e of evidence) keys.add(e.kind === 'guidance' ? `guide:${e.url ? String(e.url).replace(/#.*$/, '').replace(/\/+$/, '') : h10(norm(e.raw))}` : `sample:${e.kind}:${h10(norm(e.raw))}`);
  for (const l of links) if (l.ioc) keys.add(`ioc:${l.ioc.type}:${l.ioc.value_norm}`);
  const mine = new Set(ids);
  for (const e of events) if (mine.has(e.watch_story_id) && e.level === 'HIGH' && (e.assessment?.material || e.kind === 'kev_added')) keys.add(`event:${e.id || e.created_at}`);
  return [...keys].sort();
}

/**
 * The developments behind a card's `event:` facts, for the drafter (lib/carddraft.js <developments>):
 * the light model's stored reading and, for the newest two with a page, that page's text as it is
 * now (fetched here with the usual guards; nothing is stored, a batched draft carries it in its job).
 * A page that cannot be read, or that reads like a prompt-injection attempt, is given as its reading alone.
 */
export async function developmentsFor(keys = [], events = [], { fetchImpl = fetch, deadline = Infinity } = {}) {
  const want = new Set(keys.filter((k) => String(k).startsWith('event:')));
  const rows = events.filter((e) => want.has(`event:${e.id || e.created_at}`) && e.url && e.kind !== 'kev_added')
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  const out = []; const seen = new Set(); let fetched = 0;
  for (const e of rows) {
    if (seen.has(e.url) || out.length >= MAX_DEVELOPMENTS) continue;
    seen.add(e.url);
    const dev = { url: e.url, day: String(e.created_at || '').slice(0, 10), kind: e.kind || 'development', summary: String(e.assessment?.summary || e.summary || '').slice(0, 600), excerpt: '' };
    if (fetched < 2 && deadline - Date.now() > 30_000) {
      fetched++;
      try {
        const src = await fetchSource(e.url, { fetchImpl });
        const text = usable(src) ? String(src.clean_text || '').slice(0, DEVELOPMENT_CHARS) : '';
        if (text && !injectionMatch(text)) dev.excerpt = text;
      } catch { /* its reading alone */ }
    }
    out.push(dev);
  }
  return out;
}

/**
 * Vendor advisories a published card's CVE record points to that its thread never read
 * (lib/coverage.js `vendor_advisories`, known: false) and that have not been read as a development
 * yet (`draft.vendor_read`, written by lib/update.js followVendorAdvisory). VENDOR_FOLLOWUP=0 turns it off.
 */
export function pendingVendorAdvisories(heads = []) {
  if (process.env.VENDOR_FOLLOWUP === '0') return [];
  const out = [];
  for (const h of heads) {
    if (h.status !== 'promoted' || h.draft?.archived_on) continue;
    for (const a of h.draft?.coverage?.vendor_advisories || []) {
      const m = h.draft?.vendor_read?.[a.url];
      if (a.known || !a.url || !a.cve || m?.done) continue;
      out.push({ head_id: h.id, slug: h.promoted_slug || null, cve: a.cve, url: a.url, tries: Number(m?.tries || 0) });
    }
    // and the brief links of a fresh card that nobody opened (lib/coverage.js unread_sources): read the
    // same way, with one hop to the vendor's own page when the link points at it
    for (const a of h.draft?.coverage?.unread_sources || []) {
      const m = h.draft?.vendor_read?.[a.url];
      if (!a.url || !a.story_id || m?.done || out.some((x) => x.head_id === h.id && x.url === a.url)) continue;
      out.push({ head_id: h.id, slug: h.promoted_slug || null, cve: null, story_id: a.story_id, url: a.url, tries: Number(m?.tries || 0) });
    }
  }
  return out.sort((a, b) => a.tries - b.tries);
}

/** A fact that moves the story: a KEV listing, a fix version, a vendor-stated behavior, a material development. The rest (a sample, an IoC, a guidance link) fold in once a day. */
export const isMajorFact = (key) => /^(kev|fix|beh|event):/.test(String(key || ''));

/** The new facts in the words the change list has always used (what the revision should attend to). */
export function describeFacts(keys = []) {
  const of = (p) => keys.filter((k) => k.startsWith(p));
  const count = (p, what) => { const n = of(p).length; return n ? [`${n} new ${what}${n === 1 ? '' : 's'}`] : []; };
  const kevs = of('kev:').map((k) => k.slice(4)); const fixes = of('fix:').map((k) => k.slice(4)); const devs = of('event:').length;
  return [
    ...count('guide:', 'published detection guidance item'), ...count('beh:', 'vendor-stated behavior'), ...count('sample:', 'evidence sample'), ...count('ioc:', 'IoC'),
    ...(kevs.length ? [`CISA KEV listed ${kevs.join(', ')}`] : []),
    ...(fixes.length ? [`a fix version is now stated: ${fixes.join(', ')}`] : []),
    ...(devs ? [`${devs} material development${devs === 1 ? '' : 's'} on watch`] : []),
  ];
}

// a draft row's fingerprint: { v: 2, facts } (the facts it holds); a row from before holds a count snapshot
const factsOf = (fingerprint) => { try { const j = JSON.parse(fingerprint || 'null'); return j?.v === 2 && Array.isArray(j.facts) ? j : null; } catch { return null; } };
const factPrint = (facts, extra = {}) => JSON.stringify({ v: 2, facts: [...new Set(facts)].sort(), ...extra });
/**
 * True when a story is about another flaw than the card its thread holds: its headline names a CVE (or its
 * short list does, lib/diff.js subjectCves) that neither the card carries nor any other story of the thread
 * is about, and its title shares no name with the card's or with theirs. A story or card without CVEs is
 * never judged, and a follow-up that continues the flaw of the story before it, or names the same product
 * or campaign, never is different: what is left is a story with nothing in common with what it is linked to.
 * @param thread the story's update chain (threadOf), the story included
 */
export function differentSubject(story, row, thread = []) {
  const up = (c) => String(c).toUpperCase();
  const others = thread.filter((r) => r && r.id !== story.id);
  const mine = subjectCves(story);
  const theirs = new Set([...(row?.draft?.cves || []), ...(String(row?.title || '').match(/CVE-\d{4}-\d{4,}/gi) || []), ...others.flatMap((r) => [...subjectCves(r)])].map(up));
  if (!mine.size || !theirs.size || [...mine].some((c) => theirs.has(c))) return false;
  return !sharesName(story.title, row.title) && !others.some((r) => sharesName(story.title, r.title));
}
/** A card's versions among `rows`: its head, then the rows it supersedes, as far back as `rows` reach. */
const chainOf = (rows, head) => {
  const out = [head];
  let want = head.supersedes;
  while (want) {
    const prev = rows.find((r) => r.id === want);
    if (!prev || out.includes(prev)) break;
    out.push(prev); want = prev.supersedes;
  }
  return out;
};

/** CISA KEV as Map cveID → { dateAdded, dueDate }; empty on any failure. */
export async function fetchKevEntries(fetchImpl = fetch) {
  try {
    const r = await fetchImpl(KEV_URL, { signal: AbortSignal.timeout(15000) });
    if (!r.ok) return new Map();
    const j = await r.json();
    return new Map((j.vulnerabilities || []).map((v) => [v.cveID, { dateAdded: v.dateAdded, dueDate: v.dueDate || null }]));
  } catch { return new Map(); }
}
/** CISA KEV as Map cveID → dateAdded; empty on any failure (the score then just lacks that signal). */
export async function fetchKev(fetchImpl = fetch) {
  return new Map([...(await fetchKevEntries(fetchImpl))].map(([k, v]) => [k, v.dateAdded]));
}

/**
 * What has happened to a carded campaign since its card's as-of date: a KEV listing of a CVE the
 * card declares, or a HIGH watch development on the card's own story. Each has a stable key so it is
 * raised once; re-issuing the card (a later as-of date) clears them all. Pure.
 *
 * Scoped to the card, not its thread. A thread's later rows and a merged watch can carry other
 * campaigns (Java4Shell's AI v5 on 2026-11-25 listed BeyondTrust, Cisco Expressway, N-able and
 * PHP items, none about Java4Shell). So: KEV only for `card.cves`; an event only when the row it
 * hangs on is one of `card.story_ids` or names a declared CVE, and never when its own text names
 * CVEs and none of them is the card's. A card that declares no CVEs keeps the row rule only.
 * @param kev Map cveID → dateAdded or → { dateAdded, dueDate }
 */
export function cardDevelopments({ card, thread, kev = new Map(), events = [] }) {
  const out = [];
  const declared = new Set((card.cves || []).map((c) => String(c).toUpperCase()));
  for (const c of declared) {
    const e = kev.get(c); const added = typeof e === 'string' ? e : e?.dateAdded; const due = typeof e === 'object' ? e?.dueDate : null;
    if (added && added > card.date) out.push({ key: `kev:${c}`, text: `CISA KEV listed ${c} on ${added}${due ? ` (federal due ${due})` : ''}` });
  }
  const own = new Set(card.story_ids || []);
  const names = (r) => (r.cves || []).some((c) => declared.has(String(c).toUpperCase()));
  const ids = new Set(thread.filter((r) => own.has(r.id) || (declared.size ? names(r) : true)).map((r) => r.id));
  for (const e of events) {
    if (!ids.has(e.watch_story_id) || e.level !== 'HIGH') continue;
    const day = String(e.created_at || '').slice(0, 10);
    if (day <= card.date) continue;
    if (declared.size && !aboutCard(e, declared)) continue;
    out.push({ key: `event:${e.id || e.created_at}`, text: `${e.kind || 'development'} ${day}: ${String(e.assessment?.summary || e.summary || '').slice(0, 160)}` });
  }
  return out;
}
// an event whose own text names CVEs is about the card only if one of them is declared; one that names none passes
const CVE_RE = /CVE-\d{4}-\d{4,}/gi;
function aboutCard(e, declared) {
  const text = [e.title, e.summary, e.assessment?.summary, e.url].filter(Boolean).join(' ');
  const named = [...new Set((text.match(CVE_RE) || []).map((c) => c.toUpperCase()))];
  return !named.length || named.some((c) => declared.has(c));
}

const missingTable = (e) => /card_drafts/.test(String(e?.message)) && /does not exist|could not find|schema cache/i.test(String(e?.message));
const threadCves = (thread) => [...new Set(thread.flatMap((r) => r.cves || []))];
/** The counts a sweep reports (lib/jobs.js finishes a batched draft with a fresh set). */
export const sweepCounts = () => ({ scored: 0, carded: 0, stale: 0, nominated: 0, drafted: 0, revised: 0, surfaced: 0, published: 0, waiting: 0, submitted: 0, in_flight: 0, awaiting_hunts: 0, coverage_checked: 0, coverage_changed: 0, coverage_deferred: 0, cost: 0, errors: 0 });
/** Is a batched draft already in flight for any row of this thread? */
const inFlightFor = (pendingJobs, ids) => pendingJobs.some((j) => (j.payload?.thread_ids || []).some((id) => ids.includes(id)));
/** A draft call to the Batches API, without the schema grammar when this schema's last batch needed that (lib/batchmode.js). */
const submitDraft = async (store, req, plan = null) => submitStructured({ ...req.args, messages: req.messages, grammarless: (plan || await batchPlan(store, req.args.schemaName)).grammarless });
/** What a job row keeps of how it was submitted. */
const subFlags = (sub) => (sub.grammarless ? { grammarless: true } : {});
/** Submit a draft call to the Batches API; null (and a Discord line) when the API refuses it, so the caller drafts live. */
async function submitOrNull(store, req, counts, plan = null) {
  try { return await submitDraft(store, req, plan); } catch (e) {
    counts.batch_errors = (counts.batch_errors || 0) + 1;
    await postDiscord(`Cutsign ⚠ batch submission failed, drafting live: ${String(e?.message || e).slice(0, 200)}`);
    return null;
  }
}
export const UNREAD_DAYS = 3; // an unread brief link is followed while its story is this fresh; an old card is not re-opened for it
const threadSources = (thread) => [...new Set(thread.flatMap((r) => [...(r.source_urls || []), ...((r.sources || []).map((x) => x.url))]).filter(Boolean))];

/**
 * The automated coverage check for a thread. A hand-written card that declares CVEs is checked for
 * those alone: a story in its thread can name another campaign's CVEs (a commentary piece in the
 * Java4Shell thread named PHP2Shell's), and their KEV rows, errata and IDS rules are not this card's.
 * A card that declares none (a technique or hunt pack) is checked for its thread's CVEs. Never throws.
 */
async function coverageFor({ story: s, thread, card = null, kev, fetchImpl, cache, now, prev = null, draft = null }) {
  const declared = [...new Set(card?.cves || [])];
  const cves = declared.length ? declared : threadCves(thread);
  const title = card?.title || s.title;
  const terms = coverageTerms({ title, malware_family: s.malware_family, threat_actor: s.threat_actor });
  // the software the campaign names, from its title alone (never the actor or malware): the exposure
  // queries fall back to it while NVD has no CPE configuration for the CVEs (lib/exposure.js)
  const affected = (draft?.scope?.affected || []).map((x) => String(x).slice(0, 200));
  // a hand-written card's summary is its own prose: a plain first word of its title that the summary uses as a name is the software
  const named = namedProducts({ title, affected, context: card?.summary || '', exclude: coverageTerms({ malware_family: s.malware_family, threat_actor: s.threat_actor }) });
  // where each CVE entered the card: declared on it, or carried by a story in its thread (the Cairn
  // breach's Adobe Commerce CVE on the agentic card). The exposure block says so beside its rows.
  const cveOrigins = {};
  for (const c of declared) cveOrigins[c] = 'declared on this card';
  if (!declared.length) for (const r of thread) for (const c of r.cves || []) cveOrigins[c] ??= `${String(r.title || '').slice(0, 120)}${r.brief_date ? ` (brief ${r.brief_date})` : ''}`.trim() || 'a story in this card\'s thread';
  // what a control-system card's protocol queries are read from (lib/exposure.js icsProtocols): the thread as
  // Cutsign wrote it and the card's own scope, not the sources' text
  const icsText = [title, ...thread.flatMap((r) => [r.title, r.summary]), draft?.verdict, ...affected, ...(draft?.scope?.only_if || [])].filter(Boolean).join('\n').slice(0, 6000);
  // the pages the card was written from: the thread's links and what its developments brought (the draft's own list)
  const sources = [...new Set([...threadSources(thread), ...((draft?.sources || []).filter((x) => x && !x.unread).map((x) => x.url))].filter(Boolean))];
  try {
    const cov = await checkCoverage({ cves, terms, named, affected, title, summaryText: draft?.verdict || s.summary || card?.summary || '', namer: scannerNames, sources, kev, fetchImpl, cache, now, prev, cveOrigins, ics: isIcsThread(thread, draft ? { draft } : null), icsText });
    // An AI card's brief links that nobody opened (a quick read fetches the first link only), while the
    // story is fresh: the watch tick reads them as developments (pendingVendorAdvisories), one a tick.
    if (!card) {
      const unread = [];
      for (const r of thread) if (r?.id && now - Date.parse(r.created_at || 0) <= UNREAD_DAYS * DAY) for (const url of unreadUrls(r).slice(0, 2)) if (!unread.some((x) => x.url === url)) unread.push({ url, story_id: r.id });
      cov.unread_sources = unread.slice(0, 3);
    }
    return cov;
  }
  catch (e) { return { checked_at: new Date(now).toISOString(), cves, terms, lanes: [], summary: {}, exposure: null, error: String(e?.message || e).slice(0, 200) }; }
}

const covLine = (cov) => (cov?.summary ? `coverage: ${cov.summary.published} published, ${cov.summary.nothing} nothing found, ${cov.summary.unchecked} not checkable` : '');

/**
 * Discord line and email for a draft or card. `reissue`: a revision of a card that was already published
 * (the caller knows; the version number does not, since a draft revised while unpublished reaches its
 * first publication at v2 or later). A re-issue is a Discord line only: the card changes in place at
 * the same URL, and an email per revision was noise (owner's call, 2026-11-01). A first publication,
 * a draft ready to publish, and a re-issue draft for a hand-written card are still emailed.
 */
async function notify({ title, version, score, reasons, verdict, url, link, surfaced, changes, cost, card = null, published = false, reissue = false, coverage = null, quiet = false }) {
  const kind = card ? `AI re-issue draft for card ${card.slug} (v${version})` : published ? (reissue ? `AI verdict card re-issued (v${version})` : 'AI verdict card published') : version > 1 ? `AI draft revised (v${version})` : 'AI draft written';
  const head = card ? `Cutsign ▣ ${kind}, $${cost.toFixed(2)}: ${title}` : published ? `Cutsign ▣ ${kind} (score ${score}, $${cost.toFixed(2)}): ${title}` : surfaced ? `Cutsign ▣ AI draft ready to publish (score ${score}): ${title}` : `Cutsign ▣ ${kind} (score ${score}, $${cost.toFixed(2)}): ${title}`;
  const foot = published ? 'AI-generated, published automatically, not human-reviewed; dismiss the draft to unpublish.' : card ? 'AI-generated and unreviewed; the card page links it until the card is re-issued.' : 'AI-generated and unreviewed; published automatically once it crosses the publish bar.';
  await postDiscord(`${head}\n${changes.length ? `Changed: ${changes.join('; ')}\n` : ''}${coverage ? `${covLine(coverage)}\n` : ''}${url}\n${foot}`);
  if ((published && reissue && !card) || quiet) return true; // re-issue, or a catch-up card: Discord only (see above)
  try {
    await sendDigest({
      subject: published ? `Cutsign ▣ ${kind}: ${title}` : surfaced ? `Cutsign ▣ AI draft ready to publish: ${title}` : `Cutsign ▣ ${kind}: ${title}`,
      html: `<p><b>${esc(title)}</b> — version ${version}, hype score ${score}.</p><ul>${reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`
        + (changes.length ? `<p><b>Changed:</b> ${esc(changes.join('; '))}</p>` : '')
        + (coverage ? `<p>${esc(covLine(coverage))}</p>` : '')
        + `<p>${esc(verdict)}</p><p><a href="${esc(url)}">${published ? 'Open the card' : 'Read the draft'}</a> · <a href="${esc(link)}">the story in the CISO view</a></p>`
        + `<p style="color:#888">${esc(foot)}</p>`,
      text: `${title} — version ${version}, hype score ${score}\n${reasons.map((x) => '- ' + x).join('\n')}\n${changes.length ? `\nChanged: ${changes.join('; ')}\n` : ''}${coverage ? `${covLine(coverage)}\n` : ''}\n${verdict}\n\n${published ? 'Card' : 'Draft'}: ${url}\nStory: ${link}\n\n${foot}`,
    });
  } catch (e) { await postDiscord(`Cutsign ⚠ draft email failed: ${String(e?.message || e).slice(0, 200)}`); return false; }
  return true;
}

/**
 * A carded thread: raise each development after the card's as-of date once (Discord), and write
 * an AI re-issue draft that folds it in, so the card is never silently behind the evidence. The
 * raised keys ride on the story's hype state and are carried forward day to day; a re-issued card
 * (later as-of date) has nothing after it and the slate is clean.
 */
async function reissueCheck(store, { card, story: s, thread, data: d, kev, events, last, link, draft, now, counts, fetchImpl, cache, run, batch = false, pendingJobs = [] }) {
  const devs = cardDevelopments({ card, thread, kev, events });
  const cardUrl = `${SITE()}/cards/${card.slug}.html`;

  // the hand-written coverage table is a snapshot; the automated check rides on the manifest's
  // story row (the card page reads it from the cards JSON) and is re-asked daily
  let holder = null;
  try { const rows = await store.getStories(card.story_ids); holder = rows.find((r) => r.raw_iocs?.hype?.card_coverage) || rows.find((r) => r.id === card.story_ids.at(-1)) || rows[0] || null; } catch { holder = null; }
  if (!holder) holder = s;
  // a development is raised once per card: its key rides on this row and on the card's holder row, so
  // the campaign reached through another brief's copy of the story does not raise it a second time
  const raised = new Set([...(last?.card_devs || []), ...(holder.raw_iocs?.hype?.card_devs || [])]);
  const fresh = devs.filter((x) => !raised.has(x.key));
  const state = { card: card.slug, card_devs: devs.map((x) => x.key), at: new Date(now).toISOString(), draft_id: last?.draft_id || null };
  const holderPatch = {};
  const prevCov = holder.raw_iocs?.hype?.card_coverage || (holder.id === s.id ? last?.card_coverage : null) || null;
  let cov = prevCov;
  if (coverageStale(prevCov, now)) {
    cov = await coverageFor({ story: s, thread, card, kev, fetchImpl, cache, now, prev: prevCov });
    counts.coverage_checked++;
    const changes = diffCoverage(prevCov, cov);
    if (changes.length) { counts.coverage_changed++; await postDiscord(`Cutsign ▣ coverage changed for card ${card.slug}:\n` + changes.map((x) => `• ${x}`).join('\n') + `\n${cardUrl}`); }
    if (holder.id !== s.id) holderPatch.card_coverage = cov;
  }
  if (holder.id === s.id && cov) state.card_coverage = cov;
  if (holder.id !== s.id) {
    const kept = holder.raw_iocs?.hype?.card_devs || [];
    const all = [...new Set([...kept, ...state.card_devs])];
    if (all.length > kept.length) holderPatch.card_devs = all;
  }
  if (Object.keys(holderPatch).length) {
    try { await store.updateStory(holder.id, { raw_iocs: { ...(holder.raw_iocs || {}), hype: { ...(holder.raw_iocs?.hype || {}), ...holderPatch } } }); } catch { counts.errors++; }
  }

  if (fresh.length) {
    counts.stale++;
    await postDiscord(`Cutsign ▲ card ${card.slug} (as of ${card.date}) has developments after its date:\n` + fresh.map((x) => `• ${x.text}`).join('\n')
      + `\n${cardUrl}\nAn AI re-issue draft follows and is linked from the card page until the card is re-issued.`);
    let existing = null; let canDraft = draft;
    try {
      const rows = await store.listCardDrafts({ storyIds: thread.map((r) => r.id), limit: 5 });
      if (rows.some((r) => r.status === 'dismissed')) canDraft = false;
      existing = rows.find((r) => r.status === 'draft') || null;
    } catch (e) { canDraft = false; if (missingTable(e)) counts.drafts_disabled = 'apply supabase/migrations/0004_card_drafts.sql'; else counts.errors++; }
    if (canDraft) {
      const changes = devs.map((x) => x.text);
      const ids = thread.map((x) => x.id);
      try {
        const req = draftRequest({ story: s, thread, data: d, score: 0, reasons: [`re-issue of card ${card.slug}`], prior: existing, changes, card });
        // half price, collected by the next watch tick: lib/jobs.js finishes it (finishReissueDraft) when it lands; a
        // submission the API refuses is drafted live instead
        const sub = batch && !inFlightFor(pendingJobs, ids) ? await submitOrNull(store, req, counts) : null;
        if (batch && inFlightFor(pendingJobs, ids)) counts.in_flight++;
        else if (sub) {
          const job = await store.insertJob({ kind: 'card_draft', run_id: run?.id || null, story_id: s.id, batch_id: sub.batch_id, custom_id: sub.custom_id, model: sub.model,
            payload: { reissue: true, card_slug: card.slug, thread_ids: ids, existing_id: existing?.id || null, changes, devs: state.card_devs, link, ...subFlags(sub) } });
          pendingJobs.push(job); counts.submitted++;
        } else {
          const r = await finishDraftAnswer(req, await callStructured({ ...req.args, messages: req.messages }), { thread, prior: existing, changes, card });
          const made = await finishReissueDraft(store, { story: s, thread, card, existing, changes, devs: state.card_devs, link, r, now, counts });
          state.draft_id = made.id;
        }
      } catch (e) {
        counts.errors++;
        await postDiscord(`Cutsign ✖ AI re-issue draft failed for card ${card.slug}: ${String(e?.message || e).slice(0, 300)}`);
      }
    }
  }
  try { await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), hype: state } }); } catch { counts.errors++; }
}

/**
 * The second half of a hand-written card's AI re-issue draft, from the finished answer `r` ({ draft, cost,
 * model }): the row (always surfaced), the prior re-issue draft superseded, the Discord line and email.
 * The live sweep calls it right after the model; lib/jobs.js when a batched answer lands. Returns the row.
 */
export async function finishReissueDraft(store, { story: s, thread, card, existing = null, changes = [], devs = [], link, r, now = Date.now(), counts = sweepCounts() }) {
  const made = await store.insertCardDraft({
    story_id: s.id, thread_ids: thread.map((x) => x.id), title: r.draft.title, score: 0, reasons: [`re-issue of card ${card.slug}`],
    draft: r.draft, model: r.model, cost_usd: Number(r.cost.toFixed(4)),
    version: (existing?.version || 0) + 1, supersedes: existing?.id || null, fingerprint: JSON.stringify({ card: card.slug, devs }),
    surfaced_at: new Date(now).toISOString(),
  });
  if (existing) { await store.updateCardDraft(existing.id, { status: 'superseded' }); counts.revised++; } else counts.drafted++;
  counts.surfaced++; counts.cost += r.cost;
  await notify({ title: r.draft.title, version: made.version, score: 0, reasons: changes, verdict: r.draft.verdict, url: `${SITE()}/?view=draft&id=${made.id}`, link, surfaced: true, changes, cost: r.cost, card });
  return made;
}

/**
 * The second half of an AI card's draft or revision, from the finished answer `r` ({ draft, cost, model }):
 * its coverage check, the row (published when the head is published, or over the bar with autopublish on),
 * the prior version superseded, subscribers mailed on a first publication or a major re-issue (once a day
 * per card), the Discord line and email.
 * The live sweep calls it right after the model; lib/jobs.js when a batched answer lands. Returns the row.
 */
export async function finishCardDraft(store, { story: s, thread, data: d, score, reasons, existing = null, held = null, facts = [], surfaced, link, r, fetchImpl = fetch, cache = new Map(), now = Date.now(), counts = sweepCounts(), kevFull = new Map(), takenSlugs = new Set(), quiet = false }) {
  const coverage = await coverageFor({ story: s, thread, kev: kevFull, fetchImpl, cache, now, prev: existing?.draft?.coverage || null, draft: r.draft });
  counts.cost += coverage.exposure?.names_cost_usd || 0;
  counts.coverage_checked++;
  const publish = existing?.status === 'promoted' || (surfaced && autopublish());
  const slug = !publish ? null : existing?.promoted_slug || (() => { const x = slugFor(r.draft.title, String(d.date).slice(0, 4), takenSlugs); takenSlugs.add(x); return x; })();
  // a revision that leaves the Contain list as it was keeps the card's response actions (lib/actions.js):
  // the daily sweep re-checks them against the indicators, and nothing is paid for twice
  const kept = existing?.status === 'promoted' && storedActions(existing.draft) && JSON.stringify(existing.draft.contain) === JSON.stringify(r.draft.contain) ? existing.draft.actions : undefined;
  // subscriber mail (lib/subscribe.js): the card's first publication, or a re-issue for a major fact it did
  // not hold (isMajorFact). Never more than one mail per card a UTC day: the day is written on the row with
  // the version, before anything is sent, so a failed or repeated pass cannot mail it again
  const today = new Date(now).toISOString().slice(0, 10);
  const reissue = publish && existing?.status === 'promoted';
  const have = new Set(held?.facts || []);
  const major = reissue && (facts || []).some((k) => !have.has(k) && isMajorFact(k));
  const mailed = existing?.draft?.subscribers_mailed || null;
  // `quiet` (the ICS catch-up): the card is published and posted to Discord, and nobody is mailed
  const mail = !quiet && publish && mailed !== today && (!reissue || major);
  const mark = mail ? today : mailed;
  const made = await store.insertCardDraft({
    story_id: s.id, thread_ids: thread.map((x) => x.id), title: r.draft.title, score, reasons,
    draft: { ...r.draft, cves: threadCves(thread), coverage, ...(kept ? { actions: kept } : {}), ...(mark ? { subscribers_mailed: mark } : {}), ...(existing?.draft?.vendor_read ? { vendor_read: existing.draft.vendor_read } : {}) }, model: r.model, cost_usd: Number(r.cost.toFixed(4)),
    version: (existing?.version || 0) + 1, supersedes: existing?.id || null, fingerprint: factPrint([...(held?.facts || []), ...facts]),
    surfaced_at: surfaced || publish ? new Date(now).toISOString() : null,
    status: publish ? 'promoted' : 'draft', promoted_slug: slug,
  });
  if (existing) { await store.updateCardDraft(existing.id, { status: 'superseded' }); counts.revised++; } else counts.drafted++;
  if (surfaced) counts.surfaced++;
  if (publish) counts.published++;
  if (mail) {
    try { counts.subscribers_notified = (counts.subscribers_notified || 0) + await notifyCardPublished(store, { title: r.draft.title, url: `${SITE()}/cards/${slug}`, summary: r.draft.verdict, lane: r.draft.lane, priority: r.draft.triage?.priority || '', kind: 'ai', fetchImpl,
      update: reissue ? { version: made.version, changes: r.changes || [] } : null }); } catch { counts.errors++; }
  }
  counts.cost += r.cost;
  const url = made.status === 'promoted' && made.promoted_slug ? `${SITE()}/cards/${made.promoted_slug}` : `${SITE()}/?view=draft&id=${made.id}`;
  await notify({ title: r.draft.title, version: made.version, score, reasons, verdict: r.draft.verdict, url, link, surfaced, changes: r.changes || [], cost: r.cost, published: publish, reissue: publish && existing?.status === 'promoted', coverage, quiet });
  return made;
}

// ---- response actions (lib/actions.js) ---------------------------------------------------------------
const ACTIONS_POOL = 6;            // calls in flight at once
const ACTIONS_MAX = 24;            // calls per sweep
const ACTIONS_START_MS = 45_000;   // no call starts later than this into the phase
const ACTIONS_WAIT_MS = 60_000;    // how long one call is waited for
const ACTIONS_RESERVE_MS = 45_000; // nor this close to the sweep's deadline
const within = (p, ms) => { let t; p.catch(() => {}); return Promise.race([p, new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error('timed out'), { abandoned: true })), ms); })]).finally(() => clearTimeout(t)); };

/**
 * Each published AI card's Contain list as structured actions: one small call per card, once, and
 * again only when its Contain list or its thread's indicators change (never more than once in 20
 * hours). The record is patched onto the draft row in place: the card's text does not change, so
 * there is no new version and no mail. The call's cost goes on the row like the draft's own; the
 * monthly sum counts rows created this month, so a call for an older card is on its row but outside
 * that sum. Nothing is called once the month is over the cap, or when the spend cannot be read.
 * A call that has not answered in ACTIONS_WAIT_MS is given up on, not cancelled: if it still
 * completes it is billed. It is counted (`actions_abandoned`), said on Discord, and whatever it
 * cost is added to the card's row if it lands before this function ends (`actions_late_cost`); its
 * answer is not used, and the card is asked again a day later like any other miss.
 * @param mode  'missing' (the watch tick): only cards with no record yet, which costs a quiet tick
 *              nothing, not even a lookup. 'all' (the daily sweep): also re-check the rest against
 *              their indicators. Falsy, or CARD_ACTIONS=0: nothing.
 */
export async function actionsPhase(store, heads, { mode, now = Date.now(), deadline = Infinity, counts, waitMs = ACTIONS_WAIT_MS }) {
  if (!mode || process.env.CARD_ACTIONS === '0') return;
  const due = heads.filter((h) => h.status === 'promoted' && actionsDue(h.draft, now) && (mode === 'all' || !storedActions(h.draft)));
  if (!due.length) return;
  due.sort((a, b) => (Date.parse(a.draft.actions?.at) || 0) - (Date.parse(b.draft.actions?.at) || 0)); // no record first, then the oldest
  const stopAt = Math.min(Date.now() + ACTIONS_START_MS, deadline - ACTIONS_RESERVE_MS);
  let capped = null; // asked once, and only when a card actually needs a call
  const overCap = () => (capped ??= store.monthCostUsd().then((spent) => spent > num('MAX_MONTHLY_USD', 25), () => true));
  let next = 0; let started = 0; let failed = 0; let abandoned = 0;
  const defer = () => { counts.actions_deferred = (counts.actions_deferred || 0) + 1; };
  const worker = async () => {
    while (next < due.length) {
      const head = due[next++];
      if (Date.now() > stopAt) { defer(); continue; }
      let links;
      try { links = await store.listStoryIocs(head.thread_ids || []); } catch { counts.errors++; continue; }
      if (!actionsStale(head.draft, links, now)) continue;
      if (started >= ACTIONS_MAX || await overCap()) { defer(); continue; }
      started++;
      let actions; let cost = 0;
      const call = deriveActions(head.draft, links, { now });
      try {
        const r = await within(call, waitMs);
        actions = r.actions; cost = r.cost;
        counts.actions_derived = (counts.actions_derived || 0) + 1;
      } catch (e) {
        // an answer that could not be used (it did not check out, was refused, was cut off) was still paid for; either way the card waits a day
        cost = e?.cost || 0;
        actions = failedActions(head.draft, links, { now, answered: e?.cost != null });
        counts.actions_failed = (counts.actions_failed || 0) + 1; failed++;
        if (e?.abandoned) {
          // given up on, still running: billed if it completes. Its cost goes on the row when it lands
          // (cost only: the row's text may have moved on by then); if the function ends first, the count below is the record
          counts.actions_abandoned = (counts.actions_abandoned || 0) + 1; abandoned++;
          console.warn(`[actions] no answer in ${Math.round(waitMs / 1000)} s for ${head.promoted_slug || head.id}: given up on, billed if it completes`);
          call.then((r) => r?.cost, (err) => err?.cost).then(async (late) => {
            if (!(late > 0)) return;
            head.cost_usd = Number(head.cost_usd || 0) + late; counts.cost += late;
            counts.actions_late_cost = (counts.actions_late_cost || 0) + late;
            await store.updateCardDraft(head.id, { cost_usd: head.cost_usd });
          }).catch(() => {});
        }
      }
      try {
        const draft = { ...(head.draft || {}), actions };
        const cost_usd = Number(head.cost_usd || 0) + cost;
        head.cost_usd = cost_usd; // before the write: a late cost (above) adds to this, not to the old figure
        await store.updateCardDraft(head.id, cost ? { draft, cost_usd } : { draft });
        head.draft = draft; // the coverage patch that follows builds on it
      } catch { counts.errors++; }
      counts.cost += cost;
    }
  };
  await Promise.all(Array.from({ length: Math.min(ACTIONS_POOL, due.length) }, worker));
  if (failed) { try { await postDiscord(`Cutsign ⚠ response actions: ${failed} card${failed === 1 ? '' : 's'} could not be classified this sweep; asked again in a day (${SITE()}/actions lists what is pending).${abandoned ? ` ${abandoned} of them had no answer in ${Math.round(waitMs / 1000)} s: a call that still completes is billed (a few cents), and its cost is on the card only if it landed before the sweep ended.` : ''}`); } catch { /* nothing more to do */ } }
}

/**
 * Published AI cards gone quiet are archived in place (lib/cards.js: the rule the Monday self-check
 * uses to nominate hand-written cards, applied automatically): older than ARCHIVE_QUIET_DAYS, no watch
 * on its stories still open, no development inside that window. The row keeps status 'promoted' and
 * its URL; `draft.archived_on` takes it off the active lists, the feeds and the daily checks. A
 * revision is a new row and so active again. One watch lookup, and only once a card is old enough.
 * CARD_ARCHIVE=0 turns it off. Returns the heads that are still live.
 */
export async function archiveQuiet(store, heads, { now = Date.now(), counts }) {
  const live = heads.filter((h) => !h.draft?.archived_on);
  if (process.env.CARD_ARCHIVE === '0') return live;
  const cutoff = now - ARCHIVE_QUIET_DAYS * DAY;
  const old = live.filter((h) => h.status === 'promoted' && h.promoted_slug && Date.parse(h.created_at) <= cutoff);
  if (!old.length) return live;
  const cards = old.map(aiCard);
  const reasons = new Map(archiveCandidates(cards, await store.watchFacts(cards.flatMap((c) => c.story_ids)), now, ARCHIVE_QUIET_DAYS).map((c) => [c.slug, c.reason]));
  const on = new Date(now).toISOString().slice(0, 10);
  const done = [];
  for (const h of old) {
    if (!reasons.has(h.promoted_slug)) continue;
    try {
      const draft = { ...(h.draft || {}), archived_on: on };
      await store.updateCardDraft(h.id, { draft });
      h.draft = draft; done.push(h);
    } catch { counts.errors++; }
  }
  if (done.length) {
    counts.archived = (counts.archived || 0) + done.length;
    try { await postDiscord(`Cutsign ▣ ${done.length} AI card${done.length === 1 ? '' : 's'} archived (quiet for ${ARCHIVE_QUIET_DAYS} days, no open watch; each keeps its URL and comes back with its next revision):\n` + done.map((h) => `• ${h.promoted_slug} — ${reasons.get(h.promoted_slug)}`).join('\n')); } catch { /* said in the counts */ }
  }
  return heads.filter((h) => !h.draft?.archived_on);
}

/**
 * The response-actions step on its own, for the head of the watch tick (2026-11-14: at the end of the
 * tick, behind the watches and the card loop, it was not reached on a tick that ran long). Cards
 * with no record yet only, the same budget rules as everywhere (actionsPhase); a tick with nothing
 * pending pays one read of the published rows.
 */
export async function actionsOnlySweep(store, { now = Date.now(), deadline = Infinity } = {}) {
  const counts = { cost: 0, errors: 0 };
  const actionsOff = process.env.CARD_ACTIONS === '0';
  if (actionsOff && process.env.VENDOR_FOLLOWUP === '0') return counts;
  try {
    const heads = (await publishedRows(store, { archived: false })).active;
    // the same read of the published rows tells the tick which vendor advisories still wait to be read
    const pending = pendingVendorAdvisories(heads);
    if (pending.length) counts.vendor_pending = pending;
    if (!actionsOff) await actionsPhase(store, heads, { mode: 'missing', now, deadline, counts });
  } catch (e) { counts.errors++; counts.error = String(e?.message || e).slice(0, 200); }
  return counts;
}

const ENRICH_IPS = 40; const ENRICH_DOMAINS = 6; const ENRICH_NET_TYPES = 8;
/**
 * Owner and registration lookups for the indicators of published AI cards (lib/enrich.js): free, no
 * model, stored on the draft row as draft.enrich (beside draft.actions, so a re-derived record keeps
 * them) and read by the class rules at render time. A fact another card already holds is copied, not
 * asked again. A sweep asks for at most 40 addresses, 6 domains and 8 network types (the sources are
 * free and rate-limited), so a backlog clears over a few ticks; a lookup that fails is retried a day
 * later, three times. CARD_ENRICH=0 turns it off.
 */
export async function enrichOnlySweep(store, { now = Date.now(), deadline = Infinity, fetchImpl = fetch } = {}) {
  const counts = { looked_up: 0, copied: 0, failed: 0, cards: 0, waiting: 0, errors: 0 };
  if (process.env.CARD_ENRICH === '0') return counts;
  try {
    const heads = (await publishedRows(store, { archived: false })).active;
    const known = new Map();
    for (const h of heads) for (const [k, v] of Object.entries(h.draft?.enrich || {})) if (!enrichDue(v, now)) known.set(k, v);
    const asns = new Map(); const budget = { peeringdb: ENRICH_NET_TYPES }; const left = { ip: ENRICH_IPS, dom: ENRICH_DOMAINS };
    for (const h of heads) {
      const stored = storedActions(h.draft);
      if (!stored) continue;
      const cur = h.draft.enrich || {}; const next = {}; let changed = false;
      for (const k of wantedKeys(stored, { skipHost: sharedPlatform })) {
        if (cur[k]) next[k] = cur[k];
        if (!enrichDue(cur[k], now)) continue;
        if (known.has(k)) { next[k] = known.get(k); changed = true; counts.copied++; continue; }
        const sort = k.startsWith('ip|') ? 'ip' : 'dom';
        if (left[sort] <= 0 || Date.now() > deadline) { counts.waiting++; continue; }
        left[sort]--;
        try { next[k] = await lookup(k, { fetchImpl, now, asns, budget, prev: cur[k] }); counts.looked_up++; if (!enrichDue(next[k], now)) known.set(k, next[k]); }
        catch { next[k] = { at: new Date(now).toISOString(), fail: (cur[k]?.fail || 0) + 1 }; counts.failed++; }
        changed = true;
      }
      if (!changed && Object.keys(next).length === Object.keys(cur).length) continue;
      try { const draft = { ...h.draft, enrich: next }; await store.updateCardDraft(h.id, { draft }); h.draft = draft; counts.cards++; } catch { counts.errors++; }
    }
  } catch (e) { counts.errors++; counts.error = String(e?.message || e).slice(0, 200); }
  return counts;
}

/**
 * The daily coverage check for every card the main loop did not reach today: the campaign is not
 * in today's brief, but its card is live and its coverage table must still move. Hand-written
 * cards store the check on a manifest story row; AI cards and surfaced drafts on the draft row.
 */
async function coverageSweep(store, { kev, fetchImpl, cache, now, counts, seenCards, seenDrafts, deadline = Infinity, models = false, actions = models ? 'all' : false }) {
  // `kev` is the KEV map, or a function that fetches it: the tick sweep asks for the catalog only
  // once a stale card is actually found, so a quiet tick costs no fetch
  let kevMap = typeof kev === 'function' ? null : kev;
  const kevOf = async () => (kevMap ??= await kev());
  // a hand-written card that appeared since the last sweep is mailed to subscribers once (lib/subscribe.js);
  // past the deadline it waits for the next sweep, like the checks below
  if (Date.now() <= deadline) { try { counts.subscribers_notified = (counts.subscribers_notified || 0) + await announceHandCards(store, { now, fetchImpl }); } catch { counts.errors++; } }
  // Stalest first (2026-11-12): the tick sweep has room for a few cards, and a fixed walk would give
  // the same first cards their check every day and the last ones none. What is stale is listed first
  // (never checked sorts first), then checked oldest check first until the deadline.
  const tasks = [];
  // A hand-written card with no brief story (carded on request, or ahead of the pipeline) has no story
  // row to carry its check: it is kept in a row of its own (store.putCardCoverage), read here once a
  // sweep. Only a card that declares a CVE: with no story and no CVE there is nothing to ask about.
  const storyless = activeCards().filter(storylessCard);
  const own = new Map();
  if (storyless.length) { try { for (const r of await store.listCardCoverage(storyless.map((c) => c.slug))) own.set(r.slug, r.coverage); } catch { counts.errors++; own.failed = true; } }
  for (const card of activeCards()) {
    if (seenCards.has(card.slug)) continue;
    if (storylessCard(card)) {
      if (own.failed) continue; // not read: a check now would write over a stored one and lose its trend
      const prev = own.get(card.slug) || null;
      if (!coverageStale(prev, now)) continue;
      tasks.push({ at: Date.parse(prev?.checked_at) || 0, run: async () => {
        const cov = await coverageFor({ story: { title: card.title, summary: card.summary }, thread: [], card, kev: await kevOf(), fetchImpl, cache, now, prev });
        counts.cost += cov.exposure?.names_cost_usd || 0;
        counts.coverage_checked++;
        const changes = diffCoverage(prev, cov);
        try { await store.putCardCoverage(card.slug, cov); } catch { counts.errors++; }
        if (changes.length) { counts.coverage_changed++; await postDiscord(`Cutsign ▣ coverage changed for card ${card.slug}:\n` + changes.map((x) => `• ${x}`).join('\n') + `\n${SITE()}/cards/${card.slug}.html`); }
      } });
      continue;
    }
    let rows = [];
    try { rows = await store.getStories(card.story_ids); } catch { counts.errors++; continue; }
    if (!rows.length) continue;
    const holder = rows.find((r) => r.raw_iocs?.hype?.card_coverage) || rows.find((r) => r.id === card.story_ids.at(-1)) || rows[0];
    const prev = holder.raw_iocs?.hype?.card_coverage || null;
    if (!coverageStale(prev, now)) continue;
    tasks.push({ at: Date.parse(prev?.checked_at) || 0, run: async () => {
      const cov = await coverageFor({ story: holder, thread: rows, card, kev: await kevOf(), fetchImpl, cache, now, prev });
      counts.cost += cov.exposure?.names_cost_usd || 0;
      counts.coverage_checked++;
      const changes = diffCoverage(prev, cov);
      try { await store.updateStory(holder.id, { raw_iocs: { ...(holder.raw_iocs || {}), hype: { ...(holder.raw_iocs?.hype || {}), card_coverage: cov } } }); } catch { counts.errors++; }
      if (changes.length) { counts.coverage_changed++; await postDiscord(`Cutsign ▣ coverage changed for card ${card.slug}:\n` + changes.map((x) => `• ${x}`).join('\n') + `\n${SITE()}/cards/${card.slug}.html`); }
    } });
  }
  let heads = [];
  try { heads = [...(await publishedRows(store, { archived: false })).active, ...(await store.listCardDrafts({ status: 'draft', limit: 50 })).filter((r) => r.surfaced_at)]; } catch { heads = []; }
  // a card gone quiet leaves here: archived in place, and out of everything below
  try { heads = await archiveQuiet(store, heads, { now, counts }); } catch { counts.errors++; heads = heads.filter((h) => !h.draft?.archived_on); }
  // a card whose hunts were stored before the ES|QL dialect existed gets its twins once, in place
  // (one low-effort call; the text is unchanged, so no new version). Only a sweep that may call
  // models does this; the coverage tick never does.
  if (models) {
    for (const head of heads) {
      if (!huntsWithoutEsql(head.draft).length) continue;
      if (Date.now() > deadline) { counts.coverage_deferred++; continue; }
      try {
        const r = await backfillEsql(head.draft);
        const cost_usd = Number(head.cost_usd || 0) + r.cost;
        await store.updateCardDraft(head.id, { draft: r.draft, cost_usd });
        head.draft = r.draft; head.cost_usd = cost_usd; // the patches below build on it
        counts.cost += r.cost; counts.esql_backfilled = (counts.esql_backfilled || 0) + 1;
      } catch { counts.errors++; }
    }
    // a published card about control systems, written before the ICS card shape existed, is re-drafted in it once
    try { await icsReshape(store, heads, { now, deadline, counts }); } catch { counts.errors++; }
  }
  // each published card's Contain list as data, before the coverage checks: they are the slow part
  try { await actionsPhase(store, heads, { mode: actions, now, deadline, counts }); } catch { counts.errors++; }
  for (const head of heads) {
    if (seenDrafts.has(head.id) || !coverageStale(head.draft?.coverage, now)) continue;
    tasks.push({ at: Date.parse(head.draft?.coverage?.checked_at) || 0, run: async () => {
      let thread = [];
      try { thread = await store.getStories(head.thread_ids || []); } catch { thread = []; }
      const story = thread.at(-1) || { title: head.title };
      const cov = await coverageFor({ story, thread: thread.length ? thread : [{ cves: head.draft?.cves || [] }], kev: await kevOf(), fetchImpl, cache, now, prev: head.draft?.coverage || null, draft: head.draft });
      counts.cost += cov.exposure?.names_cost_usd || 0;
      counts.coverage_checked++;
      const changes = diffCoverage(head.draft?.coverage, cov);
      try { await store.updateCardDraft(head.id, { draft: { ...(head.draft || {}), coverage: cov } }); } catch { counts.errors++; }
      if (changes.length) {
        counts.coverage_changed++;
        const url = head.status === 'promoted' && head.promoted_slug ? `${SITE()}/cards/${head.promoted_slug}` : `${SITE()}/?view=draft&id=${head.id}`;
        await postDiscord(`Cutsign ▣ coverage changed for ${head.status === 'promoted' ? `AI card ${head.promoted_slug}` : `AI draft "${head.title}"`}:\n` + changes.map((x) => `• ${x}`).join('\n') + `\n${url}`);
      }
    } });
  }
  tasks.sort((a, b) => a.at - b.at);
  for (const t of tasks) {
    if (Date.now() > deadline) { counts.coverage_deferred++; continue; }
    await t.run();
  }
}

/** AI cards published before this moment were drafted without the ICS card shape (lib/carddraft.js `ics` block). */
export const ICS_SHAPE_SINCE = '2026-12-06T19:03:00Z';
const ICS_RESHAPE_CHANGE = 'No new evidence. This card is about control systems and is re-drafted for an industrial operator: fill the ics block, and apply the ICS rules to the lane, the containment steps and the hunts';
/**
 * One time per card: a published AI card from before the ICS shape, whose last coverage check found
 * its thread to be about control systems (it asked CISA's ICS advisories), is re-drafted in that
 * shape. No new evidence is claimed, so subscribers are not mailed; the new version supersedes the
 * old one under the same address like any revision. Bounds: one card a sweep, only through the
 * Batches API (half price; lib/jobs.js lands it on a later tick), never over the monthly cap, never
 * for a card whose facts are not recorded yet, and never twice: what was asked is written on the
 * card (`ics_reshape`) whether or not the request could be made, so a failure is reported, not retried.
 */
async function icsReshape(store, heads, { now, deadline, counts }) {
  const since = Date.parse(ICS_SHAPE_SINCE);
  for (const head of heads) {
    if (head.status !== 'promoted' || head.draft?.ics || head.draft?.ics_reshape || head.draft?.archived_on) continue;
    if (!(Date.parse(head.created_at) < since) || !isIcsCoverage(head.draft?.coverage)) continue;
    // a vendor advisory still to be read, or read within the day, may revise the card on its own, and that
    // revision is drafted in the ICS shape: wait for it instead of paying for two versions
    if (pendingVendorAdvisories([head]).length || Object.values(head.draft?.vendor_read || {}).some((m) => now - Date.parse(m?.at) < DAY)) continue;
    const held = factsOf(head.fingerprint);
    if (!held || Date.now() > deadline || !(await batchMode(store))) continue;
    if (await store.monthCostUsd().then((spent) => spent > num('MAX_MONTHLY_USD', 25), () => true)) continue;
    const pending = await store.listJobs({ status: 'pending', kind: 'card_draft', limit: 200 });
    if (inFlightFor(pending, head.thread_ids || [])) continue;
    const mark = { at: new Date(now).toISOString() };
    try {
      const row = await store.getStory(head.story_id);
      const run = row?.run_id ? await store.getRun(row.run_id) : null;
      if (!run) throw new Error('its story or run is gone');
      const d = await buildDigestData(store, run);
      const s = d.analyzed.find((x) => x.id === head.story_id);
      if (!s) throw new Error('its story is no longer in its brief');
      const thread = threadOf(s, d.priorById);
      if (!isIcsThread(thread)) throw new Error('its thread, read from the brief, does not carry the ICS / OT tag');
      const changes = [ICS_RESHAPE_CHANGE];
      const score = Number(head.score || 0); const reasons = head.reasons || [];
      const req = draftRequest({ story: s, thread, data: d, score, reasons, prior: head, changes });
      const sub = await submitDraft(store, req);
      const job = await store.insertJob({ kind: 'card_draft', run_id: run.id, story_id: s.id, batch_id: sub.batch_id, custom_id: sub.custom_id, model: sub.model,
        payload: { thread_ids: thread.map((x) => x.id), existing_id: head.id, facts: [], held: held.facts, changes, score, reasons, surfaced: true, ics_reshape: true, ...subFlags(sub),
          link: `${SITE()}/?view=ciso&d=${encodeURIComponent(d.date)}#${sid8(s.id)}` } });
      mark.job = job.id;
      counts.ics_reshaped = (counts.ics_reshaped || 0) + 1; counts.submitted++;
    } catch (e) { mark.error = String(e?.message || e).slice(0, 200); counts.errors++; }
    const draft = { ...head.draft, ics_reshape: mark };
    try { await store.updateCardDraft(head.id, { draft }); head.draft = draft; } catch { counts.errors++; }
    await postDiscord(mark.error ? `Cutsign ⚠ card ${head.promoted_slug} was not re-drafted in the ICS shape: ${mark.error}` : `Cutsign ▣ card ${head.promoted_slug} is being re-drafted in the ICS shape (one time; batched, lands on a later tick)`);
    return;
  }
}

/**
 * Briefs sent in this window were swept before the ICS day-one slot existed (dayOneIds `icsSlot`), so their
 * first ICS / OT P1 past the first three P1s got no card. The catch-up gives each such brief its slot once.
 */
export const ICS_CATCHUP = { from: '2026-11-29T00:00:00Z', before: '2026-12-09T00:00:00Z', tries: 3 };
export const ICS_CATCHUP_REASON = 'Catch-up: its brief was sent before the ICS day-one slot existed';
/** The runs the catch-up still owes a look, newest first: sent in the window, not the newest run (the loop gives that one its slot), not settled. */
export function icsCatchUpDue(runs = [], latestId = null) {
  if (process.env.ICS_CATCHUP === '0' || !p1DayOne() || !(icsPerDay() > 0)) return [];
  const from = Date.parse(ICS_CATCHUP.from); const before = Date.parse(ICS_CATCHUP.before);
  const sent = runs.filter((r) => r && r.stage === 'sent' && !r.dry).sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)));
  // a day's brief sent twice has twin stories in two runs: only the day's newest run is looked at
  const days = new Set();
  const newestOfDay = sent.filter((r) => { const day = String(r.started_at).slice(0, 10); if (days.has(day)) return false; days.add(day); return true; });
  return newestOfDay.filter((r) => r.id !== latestId && !r.counts?.ics_catchup?.done && Date.parse(r.started_at) >= from && Date.parse(r.started_at) < before);
}
/**
 * One run a call. The run's slot story (none: settled at once) is first linked to the earlier story it
 * continues, if the brief's own pass missed that link (the actor rule reads alias lists since 2026-12-06),
 * so the card is written from the whole thread; then the card loop runs for that one story as if on its
 * day, with nobody mailed (`quiet`): the card is published and posted to Discord. What became of the run
 * is written on it (`counts.ics_catchup`), so a run is read once; a sweep that ran out of time, or a
 * month over its cap, is tried again, three times at most. Returns null when nothing is owed.
 */
export async function icsCatchUp(store, runs = [], { latestId = null, fetchImpl = fetch, now = Date.now(), deadline = Infinity, reserveMs = DRAFT_RESERVE_MS } = {}) {
  const [run] = icsCatchUpDue(runs, latestId);
  if (!run) return null;
  const prevMark = run.counts?.ics_catchup || {};
  const mark = { at: new Date(now).toISOString(), tries: (prevMark.tries || 0) + 1 };
  const out = { run_id: run.id, left: icsCatchUpDue(runs, latestId).length - 1 };
  let retry = false; let s = null; let d = null;
  try {
    if (await store.monthCostUsd().then((spent) => spent > num('MAX_MONTHLY_USD', 25), () => true)) { retry = true; mark.outcome = 'the month is over its spending cap'; }
    else {
      d = await buildDigestData(store, run);
      const [id] = [...dayOneIds(d).icsSlot];
      s = id ? d.analyzed.find((x) => x.id === id) : null;
      if (!s) mark.outcome = 'no ICS P1 past the first P1s';
    }
    if (s) {
      mark.story_id = s.id;
      if (!s.updates_story_id) {
        // the link the brief's own pass would make today (lib/pipeline.js linkStoryUpdates), to earlier stories only
        const days = Math.ceil((Date.now() - Date.parse(s.created_at)) / DAY) + 14;
        const priors = (await store.listPriorStories(run.id, days)).filter((p) => String(p.created_at) < String(s.created_at));
        const links = await store.listStoryIocs([...priors.map((p) => p.id), s.id]);
        const iocsOf = (sid) => new Set(links.filter((l) => l.story_id === sid && l.ioc).map((l) => l.ioc.id));
        const prior = findUpdatedStory(s, iocsOf(s.id), priors.map((p) => ({ story: p, iocIds: iocsOf(p.id) })));
        if (prior) { await store.updateStory(s.id, { updates_story_id: prior.id }); mark.linked_to = prior.id; d = null; }
      }
      const h = await hypeSweep(store, { run, data: d, fetchImpl, now, deadline, reserveMs, actions: false, only: new Set([s.id]), catchUp: true });
      out.cost = h.cost || 0;
      if (h.yielded || h.draft_deferred) { retry = true; mark.outcome = 'the tick ran out of time before the draft'; }
      else if (h.errors) mark.outcome = 'the draft failed (see the error line)';
      else if (h.submitted) mark.outcome = 'draft submitted (batched; published when it lands)';
      else if (h.published) mark.outcome = 'card published';
      else if (h.in_flight || h.awaiting_hunts) { retry = true; mark.outcome = 'a draft for its thread is in flight'; }
      else if (h.waiting) mark.outcome = 'nothing to act on in the story: no card';
      else mark.outcome = 'nothing written (its thread already has a card, or the draft was dismissed)';
    }
  } catch (e) { retry = true; mark.outcome = `error: ${String(e?.message || e).slice(0, 160)}`; }
  mark.done = !retry || mark.tries >= ICS_CATCHUP.tries;
  try { await store.updateRun(run.id, { counts: { ...(run.counts || {}), ics_catchup: mark } }); run.counts = { ...(run.counts || {}), ics_catchup: mark }; } catch { /* read again next tick */ }
  if (mark.story_id || retry) {
    const day = d?.date || String(run.started_at).slice(0, 10);
    await postDiscord(`Cutsign ▣ ICS catch-up, brief ${day}: ${s ? `"${s.title}" — ` : ''}${mark.outcome}${mark.linked_to ? '; linked to the earlier story it continues' : ''}${retry ? (mark.done ? '; given up after three tries' : '; tried again next tick') : ''}`);
  }
  return { ...out, ...mark };
}

/**
 * Drafts written before 5 November 2026 as previews of stories under the publish bar (the loop stopped
 * writing those on the 4th) were never published and never revisited: their briefs are too old to be swept.
 */
export const STRANDED = { before: '2026-11-05T00:00:00Z', until: '2026-12-10T00:00:00Z' };
export const STRANDED_REASON = 'Published as written: a preview draft from before 4 November 2026, never revised';
/**
 * One time: each such draft that is still its thread's only version (no published card, nothing dismissed, not a
 * re-issue draft for a hand-written card) is published as it stands, under a slug of its own. Nobody is mailed and
 * nothing is rewritten; Discord gets one line. From then on it is a card like any other: checked daily, and
 * archived by the quiet rule when its story has been still for a month. The step ends by itself on
 * STRANDED.until (after that the tick does not even ask), STRANDED_DRAFTS=0 turns it off, and it never
 * publishes while CARD_AUTOPUBLISH is off. Returns { published: [slug] } or null.
 */
export async function publishStrandedDrafts(store, { now = Date.now() } = {}) {
  if (process.env.STRANDED_DRAFTS === '0' || !autopublish() || now >= Date.parse(STRANDED.until)) return null;
  const before = Date.parse(STRANDED.before);
  const rows = await store.listCardDrafts({ status: 'draft', limit: 50, columns: 'id,title,created_at,reasons,thread_ids' });
  const due = rows.filter((r) => Date.parse(r.created_at) < before && !(r.reasons || []).some((x) => String(x).startsWith('re-issue of card ')));
  if (!due.length) return null;
  const taken = new Set((await store.listCardDrafts({ limit: 1000, columns: 'promoted_slug' })).map((r) => r.promoted_slug).filter(Boolean));
  const at = new Date(now).toISOString();
  const done = [];
  for (const r of due) {
    const versions = await store.listCardDrafts({ storyIds: r.thread_ids || [], limit: 10, columns: 'id,status,created_at' });
    if (versions.some((v) => v.status === 'promoted' || v.status === 'dismissed')) continue;
    if (versions.find((v) => v.status === 'draft')?.id !== r.id) continue; // a newer draft of the thread is the one the loop works on
    const slug = slugFor(r.title, String(r.created_at).slice(0, 4), taken);
    taken.add(slug);
    await store.updateCardDraft(r.id, { status: 'promoted', promoted_slug: slug, surfaced_at: at, reasons: [...(r.reasons || []), STRANDED_REASON] });
    done.push({ slug, title: r.title });
  }
  if (!done.length) return null;
  await postDiscord(`Cutsign ▣ ${done.length} preview draft${done.length === 1 ? '' : 's'} from before 4 November published as written (one time; nobody mailed):\n` + done.map((x) => `• ${x.title}\n  ${SITE()}/cards/${x.slug}`).join('\n'));
  return { published: done.map((x) => x.slug) };
}

/**
 * The coverage sweep on its own, for the watch tick: no scoring, no drafting. Its one model call is
 * the small one that turns a published card's Contain list into response actions, made once for a
 * card that has none yet (a card whose batch answer was collected this tick; lib/actions.js). It
 * re-checks whatever card is stale right now (a check older than RECHECK_MS, or one made before a
 * Shodan key existed), stalest first, and stops starting new cards past `deadline`; the rest wait for
 * the next tick. The KEV catalog is fetched only once a stale card is found, so a quiet tick costs nothing.
 */
export async function coverageOnlySweep(store, { fetchImpl = fetch, now = Date.now(), deadline = Infinity } = {}) {
  const counts = { coverage_checked: 0, coverage_changed: 0, coverage_deferred: 0, cost: 0, errors: 0 };
  const cache = new Map();
  try {
    await coverageSweep(store, { kev: () => fetchKevEntries(fetchImpl), fetchImpl, cache, now, counts, seenCards: new Set(), seenDrafts: new Set(), deadline, actions: 'missing' });
  } catch (e) {
    // a sweep that dies is said, not swallowed: the watch tick has no other reader
    counts.errors++; counts.error = String(e?.message || e).slice(0, 200);
    try { await postDiscord(`Cutsign ⚠ coverage sweep error=${counts.error}`); } catch { /* nothing more to do */ }
  }
  return counts;
}

/**
 * Score every story of a run; nominate, draft, revise, surface. Never throws for one story's sake:
 * a failed draft is reported and the sweep continues. Returns counts.
 * @param run     the run to sweep (its digest data is built unless `data` is passed)
 * @param deadline  wall-clock ms: no story is started without `reserveMs` left before it; the sweep
 *                  then stops with `yielded: true` and the caller runs it again later (it is idempotent).
 *                  No coverage check starts with less than COVERAGE_RESERVE_MS left before it
 * @param reserveMs  DRAFT_RESERVE_MS by default: room for one live draft. A caller that passes less (the
 *                  watch tick, which scores and submits batched drafts in seconds) gets no live draft
 *                  with less than DRAFT_RESERVE_MS left: the story is counted `draft_deferred` and
 *                  drafted by the next sweep, since nothing about it is recorded as written
 * @param actions   the response-actions phase of the coverage sweep (actionsPhase): 'all' by default; a
 *                  caller with no deadline of its own passes false and leaves it to the sweeps that have one
 */
export async function hypeSweep(store, { run, data = null, fetchImpl = fetch, now = Date.now(), draft = true, deadline = Infinity, reserveMs = DRAFT_RESERVE_MS, actions = draft ? 'all' : false, only = null, catchUp = false, liveDayOne = false } = {}) {
  const d = data || await buildDigestData(store, run);
  const t = thresholds();
  const dayOne = now - Date.parse(run.started_at || d.date || 0) <= 2 * DAY; // this run is today's (or yesterday's late) brief
  // `only` + `catchUp` (icsCatchUp): the one story an older brief's ICS slot would have carded is treated as day one
  const dayOneSet = catchUp && only ? Object.assign(new Set(only), { icsSlot: new Set(only) }) : dayOne ? dayOneIds(d) : new Set(); // the P1s that get a card whatever their score (CARD_P1_PER_DAY)
  const kevFull = await fetchKevEntries(fetchImpl);                       // cve → { dateAdded, dueDate }
  const kev = new Map([...kevFull].map(([k, v]) => [k, v.dateAdded]));   // cve → dateAdded, for the score
  let events = []; let eventsRead = true;
  try { events = await store.listWatchEvents({ since: new Date(now - 2 * DAY).toISOString() }); } catch { eventsRead = false; /* watches table missing */ }
  const counts = sweepCounts();
  const seen = new Set();
  const lookup = (id) => d.priorById?.get(id) || null;
  const cache = new Map(); // one sweep asks each coverage feed once
  const seenCards = new Set(); const seenDrafts = new Set(); // what the main loop covered today
  // slugs already in use by published (or once-published) AI cards, so a new card never takes one
  let takenSlugs = new Set();
  try { takenSlugs = new Set((await store.listCardDrafts({ limit: 1000, columns: 'promoted_slug' })).map((r) => r.promoted_slug).filter(Boolean)); } catch { /* table missing: handled below */ }
  // drafts go through the Batches API when it is on (lib/batchmode.js): the sweep submits and moves on, and a
  // thread with an answer in flight is left alone until lib/jobs.js lands it
  const batch = draft && await batchMode(store);
  let pendingJobs = [];
  if (batch) { try { pendingJobs = await store.listJobs({ status: 'pending', kind: 'card_draft', limit: 200 }); } catch { pendingJobs = []; } }

  for (const s of d.analyzed) {
    if (only && !only.has(s.id)) continue;
    if (deadline - Date.now() < reserveMs) { counts.yielded = true; break; }
    // a later item in today's brief carries this thread (same-brief siblings, lib/diff.js linkSiblings): score it there, once, with both rows
    if (d.analyzed.some((x) => x.updates_story_id === s.id)) continue;
    const thread = threadOf(s, d.priorById);
    if (seen.has(thread[0].id)) continue;
    seen.add(thread[0].id);
    counts.scored++;

    // last recorded verdict for this thread: on this row, or on the row it updates
    let last = s.raw_iocs?.hype || null;
    if (!last && s.updates_story_id) { try { last = (await store.getStory(s.updates_story_id))?.raw_iocs?.hype || null; } catch { last = null; } }
    const link = `${SITE()}/?view=ciso&d=${encodeURIComponent(d.date)}#${sid8(s.id)}`;

    const card = cardForStory(s, lookup);
    if (card) { // a hand-written card exists: no scoring, but it must not go stale on its own
      counts.carded++; seenCards.add(card.slug);
      await reissueCheck(store, { card, story: s, thread, data: d, kev: kevFull, events, last, link, draft, now, counts, fetchImpl, cache, run, batch, pendingJobs });
      continue;
    }
    const { score, reasons } = hypeScore({ story: s, thread, kev, events, day: d.date, now });
    // a P1 gets its card on day one: the score measures how a story is developing, and a reader
    // who sees a P1 in the brief needs a link that day, not after the corroboration arrives
    // "card on day one" is for the brief of the day: an older run swept because a story developed gets
    // cards only for what developed (actionable evidence), never for every P1 it once carried
    // and for the brief's first CARD_P1_PER_DAY P1s only (dayOneIds): each draft is a deep call, and a brief
    // carries five to nine P1s. The others get a card the sweep their score crosses the publish bar.
    const p1 = dayOneSet.has(s.id);
    // and a P1 whose flaw was KEV-listed within the week, on any sweep of its run (kevP1)
    const kevRule = !only && kevP1() && s.priority === 1 && kevListedLately(thread, kev, now).length > 0;
    if (!p1 && !kevRule && s.priority === 1 && dayOne && p1DayOne() && score < t.surface) counts.day_one_capped = (counts.day_one_capped || 0) + 1;
    // under the nominate bar a story is left alone, unless it continues a thread: then it still reaches that
    // thread's published card below, and a fact the card does not hold revises it (2026-12-07: a follow-up
    // saying whose address a card's main indicator was scored 3 and never reached the card)
    const lowScore = score < t.nominate && !p1 && !kevRule;
    if (lowScore && thread.length < 2) continue;
    if (kevRule && !p1 && score < t.surface) reasons.push(KEV_P1_REASON);
    if (p1 && score < t.surface) { reasons.push(P1_REASON); if (dayOneSet.icsSlot?.has(s.id)) reasons.push(ICS_SLOT_REASON); if (catchUp) reasons.push(ICS_CATCHUP_REASON); }

    // `existing` is the thread's current head: an unpublished draft, or the published card's current version
    let existing = null; let canDraft = draft; let dismissed = false; let rows = [];
    try {
      rows = await store.listCardDrafts({ storyIds: thread.map((r) => r.id), limit: 5 });
      dismissed = rows.some((r) => r.status === 'dismissed');
      existing = rows.find((r) => r.status === 'promoted') || rows.find((r) => r.status === 'draft') || null;
    } catch (e) { if (missingTable(e)) { canDraft = false; counts.drafts_disabled = 'apply supabase/migrations/0004_card_drafts.sql'; } else { counts.errors++; canDraft = false; } }
    const headUrl = (row) => (row.status === 'promoted' && row.promoted_slug ? `${SITE()}/cards/${row.promoted_slug}` : `${SITE()}/?view=draft&id=${row.id}`);

    if (lowScore && existing?.status !== 'promoted') continue;
    // such a revision keeps the card's own score and reasons: the follow-up's score is not what carries the card
    const [cardScore, cardReasons] = lowScore ? [Number(existing.score ?? score), existing.reasons || reasons] : [score, reasons];
    const rose = !lowScore && (!last || score >= Number(last.score || 0) + 2);
    if (rose) {
      counts.nominated++;
      await postDiscord(`Cutsign ▲ card candidate (score ${score}): ${s.title}\n` + reasons.map((r) => `• ${r}`).join('\n')
        + `\n${link}` + (existing ? `\n${existing.status === 'promoted' ? 'AI card' : 'AI draft'}: ${headUrl(existing)}` : ''));
    }

    const fp = evidenceFingerprint({ story: s, thread, kev, events, day: d.date, now });
    const surfaced = score >= t.surface || p1 || kevRule;
    // published once it crosses the bar, or on day one for a P1 (unless autopublish is off); a published card stays published through revisions
    const slugOf = (title) => existing?.promoted_slug || (() => { const x = slugFor(title, String(d.date).slice(0, 4), takenSlugs); takenSlugs.add(x); return x; })();
    let made = null;
    // what the card holds and what this brief's copy of the story adds to it (cardFacts): the set only
    // grows, so the same story reached from two briefs is not re-drafted back and forth, and only a
    // fact the card does not hold revises it, drafted from the copy that carries it
    const chain = existing ? chainOf(rows, existing) : [];
    const held = existing ? factsOf(existing.fingerprint) : null;
    // a draft is written only for a card that will be published: over the surface bar, or a P1 on day one. A
    // nominee below the bar gets its Discord line and is drafted the sweep it crosses (2026-11-04: half the
    // drafts were previews of stories that never crossed). A draft already written below the bar waits the same way.
    const live = existing ? existing.status === 'promoted' || surfaced : surfaced;
    let facts = null; let fresh = [];
    if (canDraft && !dismissed && (existing || (actionable(fp) && surfaced))) {
      const seed = !!existing && !held;
      // a card from before facts were kept is seeded from its whole thread (every version's rows and this
      // brief's), and only with every input read: a KEV listing or development missed now would read as new later
      if (!seed || (kevFull.size > 0 && eventsRead)) {
        const ids = seed ? [...new Set([...chain.flatMap((r) => r.thread_ids || []), ...thread.map((r) => r.id)])] : thread.map((r) => r.id);
        try { facts = await cardFacts(store, { ids, kev: kevFull, events }); } catch { counts.errors++; }
      }
      if (facts && seed) {
        // record what it holds now and write nothing: the switch is not news
        try { existing.fingerprint = factPrint(facts); await store.updateCardDraft(existing.id, { fingerprint: existing.fingerprint }); counts.seeded = (counts.seeded || 0) + 1; } catch { counts.errors++; }
      } else if (facts && held) { const have = new Set(held.facts); fresh = facts.filter((k) => !have.has(k)); }
    }
    const today = new Date(now).toISOString().slice(0, 10);
    const versionsToday = chain.filter((r) => String(r.created_at || '').slice(0, 10) === today);
    const capped = fresh.length > 0 && versionsToday.filter((r) => r.supersedes).length >= reissuesPerDay();
    // what moves a story (a KEV listing, a fix version, a vendor-stated behavior, a material development) revises
    // the card at once; a sample, an IoC or a guidance link alone folds in once a UTC day, with whatever else landed
    const waitMinor = fresh.length > 0 && !fresh.some(isMajorFact) && versionsToday.length > 0;
    // a story about another flaw than the published card it is linked to never rewrites that card: the link is
    // then the thing to look at, so the card is left as it is and Discord says so, once (2026-12-09: a card
    // on an exploited Exchange flaw was re-issued as a card on IIS2Bleed, through a roundup that listed both)
    const otherSubject = existing?.status === 'promoted' && differentSubject(s, existing, thread);
    if (otherSubject) {
      counts.subject_held = (counts.subject_held || 0) + 1;
      if (last?.subject_hold !== existing.id) await postDiscord(`Cutsign ⚠ "${s.title}" is linked to AI card ${existing.promoted_slug} ("${existing.title}") but names a CVE that neither the card nor the stories before it are about, and shares no name with them: the card is not revised from it. If the link is wrong the story needs its own card.\n${link}\n${headUrl(existing)}`);
    }
    const due = !otherSubject && !!facts && live && (existing ? fresh.length > 0 && !capped && !waitMinor : actionable(fp));
    // batched: a thread with an answer in flight is left alone until it lands; a thread whose story still
    // waits for its hunt proposals is not drafted yet, so the Detect section is the proposer's hunts
    const ids = thread.map((x) => x.id);
    const inFlight = batch && inFlightFor(pendingJobs, ids);
    const awaitingHunts = batch && thread.some((r) => r.raw_iocs?.proposals?.pending);
    if (due && inFlight) {
      counts.in_flight++;
    } else if (due && awaitingHunts) {
      counts.awaiting_hunts++;
    } else if (due) {
      // first draft, or a fact the card does not hold yet: write / revise
      const changes = existing ? describeFacts(fresh) : [];
      try {
        // what the developments behind the new facts say, not only that there are some (2026-12-06: a
        // revision was told "1 material development on watch" and nothing of its content)
        const developments = await developmentsFor(existing ? fresh : facts || [], events, { fetchImpl, deadline });
        const req = draftRequest({ story: s, thread, data: d, score: cardScore, reasons: cardReasons, prior: existing, changes, developments });
        // half price, collected by the next watch tick: lib/jobs.js finishes it (finishCardDraft) when it lands; a
        // submission the API refuses is drafted live instead
        // written live, not batched, where the sweep has the room for it (DRAFT_RESERVE_MS) and either the batch
        // is not answering this schema (batchPlan) or the caller wants a day-one first draft up now
        // (`liveDayOne`: the 13:00 UTC collector, lib/jobs.js collectAndSweep). Without the room it is batched.
        const plan = batch ? await batchPlan(store, req.args.schemaName, now) : null;
        const liveNow = !!plan && deadline - Date.now() >= DRAFT_RESERVE_MS && (plan.live || (liveDayOne && p1 && !existing && dayOneLive()));
        if (liveNow) counts.drafted_live = (counts.drafted_live || 0) + 1;
        const sub = batch && !liveNow ? await submitOrNull(store, req, counts, plan) : null;
        if (sub) {
          const job = await store.insertJob({ kind: 'card_draft', run_id: run.id, story_id: s.id, batch_id: sub.batch_id, custom_id: sub.custom_id, model: sub.model,
            payload: { thread_ids: ids, existing_id: existing?.id || null, facts, held: held?.facts || [], changes, score: cardScore, reasons: cardReasons, surfaced, link, developments, ...(catchUp ? { quiet: true } : {}), ...subFlags(sub) } });
          pendingJobs.push(job); counts.submitted++;
        } else if (reserveMs < DRAFT_RESERVE_MS && deadline - Date.now() < DRAFT_RESERVE_MS) {
          counts.draft_deferred = (counts.draft_deferred || 0) + 1; // a live draft takes minutes this caller does not have: the next sweep writes it
        } else {
          const r = await finishDraftAnswer(req, await callStructured({ ...req.args, messages: req.messages }), { thread, prior: existing, changes });
          made = await finishCardDraft(store, { story: s, thread, data: d, score: cardScore, reasons: cardReasons, existing, held, facts, surfaced, link, r: { ...r, changes }, fetchImpl, cache, now, counts, kevFull, takenSlugs, quiet: catchUp });
        }
      } catch (e) {
        counts.errors++;
        await postDiscord(`Cutsign ✖ AI draft failed for "${s.title}": ${String(e?.message || e).slice(0, 300)}`);
      }
    } else if (!inFlight && existing && existing.status === 'draft' && (surfaced || existing.surfaced_at) && (!existing.surfaced_at || autopublish())) {
      // nothing new to write, but the draft crossed the bar (or autopublish was turned on since): show / publish it
      try {
        const patch = {};
        if (!existing.surfaced_at) { patch.surfaced_at = new Date(now).toISOString(); counts.surfaced++; }
        if (autopublish()) { patch.status = 'promoted'; patch.promoted_slug = slugOf(existing.title); counts.published++; patch.draft = { ...(existing.draft || {}), subscribers_mailed: today }; }
        await store.updateCardDraft(existing.id, patch);
        Object.assign(existing, patch);
        // a first publication like any other: subscribers are mailed (the draft was never published before)
        if (patch.status === 'promoted' && !catchUp) {
          try { counts.subscribers_notified = (counts.subscribers_notified || 0) + await notifyCardPublished(store, { title: existing.title, url: `${SITE()}/cards/${patch.promoted_slug}`, summary: existing.draft?.verdict || '', lane: existing.draft?.lane || '', priority: existing.draft?.triage?.priority || '', kind: 'ai', fetchImpl }); } catch { counts.errors++; }
        }
        await notify({ title: existing.title, version: existing.version || 1, score, reasons, verdict: existing.draft?.verdict || '', url: headUrl(existing), link, surfaced: true, changes: [], cost: 0, quiet: catchUp, published: patch.status === 'promoted', coverage: existing.draft?.coverage || null });
      } catch { counts.errors++; }
    } else if (canDraft && !dismissed && !existing && !actionable(fp)) {
      counts.waiting++;
      // a P1 with nothing to act on yet still gets a line and a link; the card follows the first actionable fact
      if (p1 && rose) await postDiscord(`Cutsign ▲ P1 without anything actionable yet (no guidance, behaviors, samples, IoCs, fresh KEV or fix version): ${s.title}\nThe card is written the day one of those lands.\n${link}`);
    } else if (canDraft && !dismissed && !existing && !surfaced) {
      counts.below_bar = (counts.below_bar || 0) + 1; // nominated, actionable, under the publish bar: no draft until it crosses
    }
    if (existing && fresh.length > 0 && !capped && (waitMinor || !live)) counts.held = (counts.held || 0) + 1; // new facts, folded in later
    if (capped && held.capped !== today) {
      // the backstop: said once a day, and the facts stay new, so the card's first sweep after midnight UTC folds them in
      counts.capped = (counts.capped || 0) + 1;
      await postDiscord(`Cutsign ⚠ ${existing.status === 'promoted' ? `AI card ${existing.promoted_slug}` : `AI draft "${existing.title}"`} already had ${reissuesPerDay()} revisions today (UTC); new facts wait for its first sweep after midnight: ${describeFacts(fresh).join('; ')}\n${headUrl(existing)}`);
      try { existing.fingerprint = factPrint(held.facts, { capped: today }); await store.updateCardDraft(existing.id, { fingerprint: existing.fingerprint }); } catch { counts.errors++; }
    }

    // the head's coverage check is re-asked daily; a lane that moved is posted
    if (made) seenDrafts.add(made.id); if (existing) seenDrafts.add(existing.id);
    const head = made ? null : existing;
    if (head && (head.status === 'promoted' || head.surfaced_at) && !head.draft?.archived_on && coverageStale(head.draft?.coverage, now) && Date.now() <= deadline - COVERAGE_RESERVE_MS) {
      try {
        const coverage = await coverageFor({ story: s, thread, kev: kevFull, fetchImpl, cache, now, prev: head.draft?.coverage || null, draft: head.draft });
        counts.cost += coverage.exposure?.names_cost_usd || 0;
        counts.coverage_checked++;
        const changes = diffCoverage(head.draft?.coverage, coverage);
        await store.updateCardDraft(head.id, { draft: { ...(head.draft || {}), cves: head.draft?.cves || threadCves(thread), coverage } });
        if (changes.length) { counts.coverage_changed++; await postDiscord(`Cutsign ▣ coverage changed for ${head.status === 'promoted' ? `AI card ${head.promoted_slug}` : `AI draft "${head.title}"`}:\n` + changes.map((x) => `• ${x}`).join('\n') + `\n${headUrl(head)}`); }
      } catch { counts.errors++; }
    }

    try {
      await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), hype: { score, reasons, at: new Date(now).toISOString(), draft_id: made?.id || existing?.id || last?.draft_id || null, ...(otherSubject ? { subject_hold: existing.id } : {}) } } });
    } catch { counts.errors++; }
  }
  // every live card and surfaced draft the brief did not touch today still gets its daily check
  // (after the stories: a sweep that yielded runs it when it finishes)
  if (!counts.yielded && !only) { try { await coverageSweep(store, { kev: kevFull, fetchImpl, cache, now, counts, seenCards, seenDrafts, deadline: deadline - COVERAGE_RESERVE_MS, models: draft, actions }); } catch { counts.errors++; } }
  return counts;
}

/**
 * The daily look at yesterday's day-one cards (the 13:00 UTC tick, lib/jobs.js collectAndSweep), so a card
 * that never came, or came hours late, is not left for a reader to notice (2026-12-09: every card had been
 * hours late for five weeks). For the brief mailed 20 to 44 hours ago, each of its day-one stories
 * (dayOneIds) is one of:
 *   on time   a published card (or a dismissed one: a person's decision)
 *   waiting   nothing actionable yet, which Discord said on the day
 *   slow      first published more than DAY_ONE_SLOW_MS after the mail
 *   missing   actionable, no card: its draft is still in the batch, its hunt proposals have not landed, or
 *             nothing is in flight — and then its draft is submitted again here, once (never written live
 *             here: this tick's time belongs to the collector)
 * One Discord line when anything is slow or missing, none otherwise. Returns the tally, or null when
 * there is no such brief or cards are not published automatically. Reads one brief the way a page does.
 */
export async function dayOneCheck(store, { fetchImpl = fetch, now = Date.now(), deadline = Infinity } = {}) {
  if (!autopublish() || !p1DayOne()) return null;
  const sentAt = (r) => Date.parse(r.counts?.emailed_at || r.started_at);
  const run = (await store.listRecentSentRuns(3)).filter((r) => now - sentAt(r) >= 20 * 3600_000 && now - sentAt(r) < 44 * 3600_000)
    .sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)))[0];
  if (!run) return null;
  const d = await buildDigestData(store, run);
  const slots = dayOneIds(d);
  let pending = []; try { pending = await store.listJobs({ status: 'pending', kind: 'card_draft', limit: 100 }); } catch { /* no jobs table: nothing is batched */ }
  const out = { date: String(d.date), slots: 0, on_time: 0, waiting: 0, slow: [], missing: [] };
  const again = new Set();
  // what the card loop judges "actionable" by, read only once a story turns up without a card (most days none does)
  let judged = null;
  const judge = async () => {
    if (judged) return judged;
    const kevFull = await fetchKevEntries(fetchImpl);
    let events = []; try { events = await store.listWatchEvents({ since: new Date(now - 2 * DAY).toISOString() }); } catch { /* no watches table */ }
    return (judged = { kev: new Map([...kevFull].map(([k, v]) => [k, v.dateAdded])), events });
  };
  for (const s of d.analyzed) {
    if (!slots.has(s.id)) continue;
    out.slots++;
    const thread = threadOf(s, d.priorById); const ids = thread.map((r) => r.id);
    const rows = await store.listCardDrafts({ storyIds: ids, limit: 5, columns: 'status,version,created_at' });
    if (rows.some((r) => r.status === 'dismissed')) { out.on_time++; continue; }
    if (rows.some((r) => r.status === 'promoted')) {
      // the earliest version in hand; when it is not the first, the card is older than these rows and was up in time
      const first = [...rows].sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)))[0];
      const took = Date.parse(first.created_at) - sentAt(run);
      if (Number(first.version || 1) <= 1 && took > DAY_ONE_SLOW_MS) out.slow.push({ title: s.title, hours: Number((took / 3600_000).toFixed(1)) }); else out.on_time++;
      continue;
    }
    if (!actionable(evidenceFingerprint({ story: s, thread, ...(await judge()), day: d.date, now }))) { out.waiting++; continue; }
    const job = pending.find((j) => inFlightFor([j], ids));
    const hunts = thread.some((r) => r.raw_iocs?.proposals?.pending);
    if (!job && !hunts) again.add(s.id);
    out.missing.push({ id: s.id, title: s.title, why: job ? `its draft has been in the batch since ${String(job.created_at).slice(0, 16).replace('T', ' ')} UTC` : hunts ? 'its hunt proposals have not landed' : 'no draft was in flight' });
  }
  if (again.size && deadline - Date.now() > 20_000) {
    // the card loop for those stories only, with seconds on the clock: a draft goes to the batch (or waits for a sweep with room)
    try {
      const h = await hypeSweep(store, { run, data: d, fetchImpl, now, deadline: Math.min(deadline, Date.now() + 25_000), reserveMs: 5_000, actions: false, only: again });
      out.resubmitted = h.submitted || 0;
    } catch { out.resubmitted = 0; }
    for (const m of out.missing) if (again.has(m.id)) m.why += out.resubmitted ? '; submitted again now' : '; the next sweep with room writes it';
  }
  for (const m of out.missing) delete m.id;
  if (out.slow.length || out.missing.length) {
    const n = (k, w) => (k ? [`${k} ${w}`] : []);
    await postDiscord(`Cutsign ⚠ day-one cards of the ${out.date} brief: ${[...n(out.missing.length, 'missing'), ...n(out.slow.length, `slow (over ${DAY_ONE_SLOW_MS / 3600_000} h after the brief)`)].join(', ')}\n`
      + [...out.missing.map((m) => `• no card: ${m.title} — ${m.why}`), ...out.slow.map((m) => `• slow: ${m.title} — up ${m.hours} h after the brief`)].join('\n'));
  }
  return out;
}

/**
 * AI cards after story links were removed (lib/pipeline.js relinkUnlinked). A version written while two
 * unrelated stories were linked carries, in `thread_ids`, both ends of a removed link, and its own story
 * no longer leads back to the far end: it was drafted from the wrong thread. For each card head
 * (published or draft) like that:
 *  - the newest earlier version that still stands is restored as a new version: its text unchanged, a note
 *    saying which version was dropped and why, the facts it held, no model call and nobody mailed. The
 *    dropped versions stay in the card's history under the card's own thread, so the stories that were
 *    unlinked no longer find the card and get their own under the usual rules;
 *  - with no such version (the card was first written from the wrong thread) the card keeps its head
 *    story and lets the others go, and the line says to check it: its text may draw on them.
 * Idempotent: a restored card's head stands. Returns { restored, narrowed, lines } (lines for Discord).
 * @param undone the removed links: [{ id, was }] — the story, and the story it no longer continues
 */
export async function restoreSplitCards(store, undone = [], { now = Date.now() } = {}) {
  const out = { restored: [], narrowed: [], lines: [] };
  const cut = undone.filter((u) => u?.id && u.was);
  if (!cut.length) return out;
  const rows = await store.listCardDrafts({ storyIds: [...new Set(cut.map((u) => u.id))], limit: 40 });
  const lines = new Map(); // story id → its update chain as it is now, itself included
  const lineOf = async (id) => {
    if (!lines.has(id)) {
      const ids = new Set(); let cur = id;
      while (cur && !ids.has(cur) && ids.size < 60) { ids.add(cur); cur = (await store.getStory(cur))?.updates_story_id || null; }
      lines.set(id, ids);
    }
    return lines.get(id);
  };
  // written from a thread that no longer exists: it holds both ends of a removed link, and its own story no longer leads back to the far one
  const split = async (v) => {
    const ids = v?.thread_ids || [];
    const over = cut.filter((u) => ids.includes(u.id) && ids.includes(u.was));
    if (!v?.story_id || !over.length) return false;
    const line = await lineOf(v.story_id);
    return over.some((u) => !line.has(u.was));
  };
  const nameOf = (v) => (v.status === 'promoted' && v.promoted_slug ? `AI card ${v.promoted_slug}` : `AI draft "${v.title}"`);
  for (const head of rows.filter((r) => ['promoted', 'draft'].includes(r.status))) {
    if (!(await split(head))) continue;
    const dropped = [head]; let good = null; let cur = head;
    for (let i = 0; i < 30 && cur.supersedes && !good; i++) {
      const prev = rows.find((r) => r.id === cur.supersedes) || await store.getCardDraft(cur.supersedes);
      if (!prev) break;
      if (await split(prev)) { dropped.push(prev); cur = prev; } else good = prev;
    }
    if (!good) {
      const line = await lineOf(head.story_id);
      await store.updateCardDraft(head.id, { thread_ids: (head.thread_ids || []).filter((id) => line.has(id)) });
      out.narrowed.push(head.id);
      out.lines.push(`${nameOf(head)} was first written while unrelated stories were linked to its story: it keeps its own story only, and its text may still draw on the others. Check it.`);
      continue;
    }
    // a pass that stopped between the two writes below already made the restored version
    let made = (await store.listCardDrafts({ storyIds: good.thread_ids || [], limit: 10 })).find((r) => r.supersedes === head.id) || null;
    if (!made) {
      const note = `Version ${head.version} was written from a different story ("${String(head.title).slice(0, 140)}") that had been linked to this card by mistake, and is withdrawn. This is the text of version ${good.version}, restored unchanged.`;
      made = await store.insertCardDraft({
        story_id: good.story_id, thread_ids: good.thread_ids || [], title: good.title, score: good.score, reasons: good.reasons || [],
        draft: { ...(good.draft || {}), changes_since_prior: [note], restored: { from_version: good.version, dropped_version: head.version, on: new Date(now).toISOString().slice(0, 10) },
          ...(head.draft?.subscribers_mailed || good.draft?.subscribers_mailed ? { subscribers_mailed: head.draft?.subscribers_mailed || good.draft?.subscribers_mailed } : {}) },
        model: good.model || null, cost_usd: 0, version: (head.version || 1) + 1, supersedes: head.id, fingerprint: good.fingerprint || null,
        surfaced_at: head.surfaced_at || good.surfaced_at || null, status: head.status, promoted_slug: head.promoted_slug || null,
      });
    }
    for (const v of dropped) await store.updateCardDraft(v.id, { ...(v.id === head.id ? { status: 'superseded' } : {}), thread_ids: good.thread_ids || [] });
    out.restored.push(made.id);
    out.lines.push(`${nameOf(head)}: version ${head.version} ("${String(head.title).slice(0, 100)}") was written from a story linked by mistake; version ${good.version}'s text is back as version ${made.version}${head.status === 'promoted' && head.promoted_slug ? ` at ${SITE()}/cards/${head.promoted_slug}` : ''}. Nobody was mailed.`);
  }
  return out;
}
