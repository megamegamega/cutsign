// The stage machine. `runs.stage` is always the last stage that COMPLETED; each step below does the
// work to reach the next stage and is idempotent, so a run killed mid-step simply repeats that step on
// the next tick. Long steps (fetch, extract) check the time budget and yield partway — the work they
// finished is already persisted, so the next invocation picks up where they stopped.
//
//   received → parsed → fetched → extracted → normalized → validated* → queried* → rendered* → sent
//   (* v1/v2 seams: pass-through in v0)

import { parseMime, parseBrief } from './parse-brief.js';
import { scoreStory, pickDeep } from './select.js';
import { fetchSource, usable, isPrimary } from './fetch-source.js';
import { extractStory } from './extract.js';
import { withIcsTag } from './ics.js';
import { withPqcTag } from './pqc.js';
import { icsAdvisoryItems } from './icsfeed.js';
import { normalizeIoc } from './normalize.js';
import { fingerprint, findUpdatedStory, linkSiblings, specificIocIds } from './diff.js';
import { buildDigestData, renderDigest } from './render.js';
import { sendDigest } from './email.js';
import { notifyDailyReport } from './subscribe.js';
import { postDiscord } from './discord.js';
import { ensureWatches } from './watch.js';
import { hypeSweep, restoreSplitCards } from './hype.js';
import { generateQueries, submitProposal, eligible as proposalEligible } from './queries.js';
import { batchMode } from './batchmode.js';

export const STAGES = ['received', 'parsed', 'fetched', 'extracted', 'normalized', 'validated', 'queried', 'rendered', 'sent'];
const next = (s) => STAGES[STAGES.indexOf(s) + 1];
const MAX_ATTEMPTS = 3;
// advisory stories sit well past the brief's last item, so a brief re-parsed with one more item cannot collide with them
const ICS_ORDINAL_GAP = 1000;

const env = (k, d) => (process.env[k] === undefined || process.env[k] === '' ? d : process.env[k]);
const num = (k, d) => Number(env(k, d));

// ---------------------------------------------------------------------------
// Steps. Each returns { done: boolean, counts?: {...} }. ctx = { store, run, remainingMs(), fetchImpl }

async function stepParse({ store, run, fetchImpl }) {
  const brief = await store.getBrief(run.brief_id);
  const mime = await parseMime(brief.raw_mime);
  const parsed = parseBrief(mime);
  await store.updateBrief(brief.id, { clean_text: parsed.cleanText, urls: parsed.urls });
  // Every item gets a light read; which ones earn the deep read is decided after that, from the sources.
  await store.upsertStories(parsed.items.map((i) => ({
    run_id: run.id, ordinal: i.ordinal, section: i.section, severity: i.severity,
    brief_text: (i.label ? `${i.label}: ` : '') + i.text,
    title: i.label || i.text.slice(0, 90),
    source_urls: i.urls,
    selected: false,
    status: 'pending',
  })));
  if (!parsed.items.length) throw new Error(`parsed 0 items from the brief — format changed? (subject “${String(brief.subject || '').slice(0, 80)}”, html ${mime.html.length} chars, text ${mime.text.length} chars)`);
  // CISA's ICS advisories the brief did not carry (lib/icsfeed.js), after the brief's own items. Stored
  // with ordinals past the brief's, and a repeat of this step re-adds nothing (the upsert ignores
  // duplicates), so they never disturb the brief. A feed that cannot be read adds nothing.
  const ics = await icsAdvisoryItems(store, { briefUrls: parsed.items.flatMap((i) => i.urls), fetchImpl: fetchImpl || fetch, runId: run.id,
    now: Date.parse(brief.received_at) || Date.now() }); // "recent" is counted from the brief, so an old brief re-run reads its own week
  const last = Math.max(0, ...parsed.items.map((i) => i.ordinal));
  await store.upsertStories(ics.items.map((i, n) => ({
    run_id: run.id, ordinal: last + ICS_ORDINAL_GAP + n, section: i.section, severity: i.severity,
    brief_text: `${i.label}: ${i.text}`, title: i.label, source_urls: i.urls, selected: false, status: 'pending',
  })));
  if (ics.note) await postDiscord(`Cutsign · ${ics.note}; the brief runs without ICS advisories today.`);
  return { done: true, counts: { items: parsed.items.length, ics_advisories: ics.items.length } };
}

// Re-fetch pages daily: a vendor advisory updated in place (new IoCs on the same URL) must be seen the next day.
const FRESH_MS = 12 * 3600000;
const FETCH_RESERVE_MS = 25_000;

async function getOrFetch(store, url, fetchImpl) {
  const cached = await store.getSource(url);
  if (cached?.fetched_at && Date.now() - new Date(cached.fetched_at) < FRESH_MS && (cached.outcome === 'ok' || cached.outcome === 'too_large')) return cached;
  const row = await fetchSource(url, { fetchImpl });
  await store.upsertSource(row);
  return row;
}

/** Light pass: each story's FIRST link only (the brief's own "Source"). */
async function stepFetch({ store, run, remainingMs, fetchImpl }) {
  const all = await store.listStories(run.id);
  const cap = num('MAX_SOURCES', 40);
  const seen = new Set();
  for (const s of all) {
    const url = s.source_urls[0];
    if (!url || seen.has(url) || seen.size >= cap) continue;
    if (remainingMs() < FETCH_RESERVE_MS) return { done: false };
    seen.add(url); await getOrFetch(store, url, fetchImpl);
  }
  let ok = 0; let failed = 0; let suspicious = 0;
  for (const s of all) {
    const urls = s.source_urls[0] && seen.has(s.source_urls[0]) ? [s.source_urls[0]] : [];
    const srcs = await store.getSources(urls);
    for (const x of srcs) { if (x.suspicious) suspicious++; else if (usable(x)) ok++; else failed++; }
    // keep the remaining brief links for a possible deep read; record which fetched source is suspicious
    await store.updateStory(s.id, { suspicious_sources: srcs.filter((x) => x.suspicious).map((x) => x.url) });
  }
  return { done: true, counts: { sources_ok: ok, sources_failed: failed, sources_suspicious: suspicious } };
}

/** Deep pass: the selected story's second brief link, plus one hop from a news page to a linked vendor/CERT page. */
async function fetchDeepSources(store, s, { remainingMs, fetchImpl }) {
  const urls = s.source_urls.slice(0, 2);
  for (const u of urls) {
    if (remainingMs() < FETCH_RESERVE_MS) return null;
    await getOrFetch(store, u, fetchImpl);
  }
  let srcs = await store.getSources(urls);
  if (!srcs.some((x) => usable(x) && isPrimary(x.final_url || x.url))) {
    const hop = srcs.filter(usable).flatMap((x) => x.links)
      .find((l) => isPrimary(l) && !urls.includes(l) && !/\/(tag|tags|category|author|search)\//.test(l));
    if (hop) {
      if (remainingMs() < FETCH_RESERVE_MS) return null;
      await getOrFetch(store, hop, fetchImpl);
      urls.push(hop);
      srcs = await store.getSources(urls);
    }
  }
  await store.updateStory(s.id, { source_urls: urls, suspicious_sources: srcs.filter((x) => x.suspicious).map((x) => x.url) });
  return srcs;
}

// don't start a call without room to finish it (and its one retry)
const EXTRACT_RESERVE_MS = { deep: 150_000, light: 60_000 };
const LIGHT_CONCURRENCY = 4;

/** Persist one extraction result for a story. */
async function saveExtraction(ctx, s, r, extra = {}) {
  const { store } = ctx;
  const d = r.data;
  let priority = d.story.priority;
  // deterministic floor: exploited-in-the-wild with huntable behavior, or KEV-listed → act today
  if ((/actively exploited/i.test(s.section || '') && d.behaviors.length) || /\bKEV\b/.test(s.brief_text || '')) priority = 1;
  await store.replaceStoryChildren(s.id, {
    behaviors: d.behaviors.map((b) => ({ attack_technique: b.attack_technique, pattern_kind: b.pattern_kind, parent: b.parent,
      children: b.children, log_source: b.log_source, time_window: b.time_window, vendor_stated: b.vendor_stated, source_quote_ref: b.source_quote_ref })),
    evidence: [
      ...d.detection_guidance.map((g) => ({ kind: 'guidance', raw: (g.verbatim_query ? `${g.description}\n${g.verbatim_query}` : g.description).slice(0, 2048),
        log_source: g.log_source, attack_technique: g.attack_technique, url: g.url, publisher_tier: g.publisher_tier, source_quote_ref: null })),
      ...d.evidence_samples.map((e) => ({ kind: e.kind, raw: e.raw.slice(0, 2048), log_source: e.log_source_guess,
        attack_technique: e.attack_technique, url: null, publisher_tier: null, source_quote_ref: e.source_quote_ref })),
    ],
  });
  const pub = d.story.earliest_published && /^\d{4}-\d{2}-\d{2}$/.test(d.story.earliest_published) ? d.story.earliest_published : null;
  await store.updateStory(s.id, {
    status: 'extracted', extract_error: null,
    title: d.story.title, summary: d.story.summary, threat_actor: d.story.threat_actor, malware_family: d.story.malware_family,
    cves: d.story.cves.map((c) => c.toUpperCase()), attack_techniques: d.story.attack_techniques, sector_relevance: withPqcTag(withIcsTag(d.story.sector_relevance, d.story.attack_techniques)),
    priority, priority_reason: priority !== d.story.priority ? `${d.story.priority_reason} (raised to P1: exploited + behaviors/KEV)` : d.story.priority_reason,
    first_published_at: pub,
    // raw_iocs is the story's jsonb bag for extraction extras: IoCs (consumed by normalize), selection, exposure
    raw_iocs: { iocs: d.iocs, more_sources: d.more_sources, selection: s.raw_iocs?.selection || null, exposure: d.exposure, ...extra },
  });
  await addUsage(ctx, r);
}

const cvesIn = (text) => [...new Set((String(text || '').match(/CVE-\d{4}-\d{4,}/gi) || []).map((c) => c.toUpperCase()))];
const iocKeys = (iocs) => new Set((iocs || []).map((i) => normalizeIoc(i.type, i.value)).filter((n) => !n.drop).map((n) => `${n.type}|${n.value_norm}`));

/**
 * An earlier deep read can stand in for today's only if nothing could be new:
 *  - every source today's deep read would use was read by that earlier deep read with identical content
 *    (same URL, same content hash — an advisory updated in place changes the hash),
 *  - today's quick read found no IoC the earlier deep read didn't already have, and
 *  - today's brief text names no CVE the earlier story didn't.
 * Returns the most recent such story, or null.
 */
export function reusableDeepRead(story, sources, recent) {
  if (!sources.length) return null;
  const todayIocs = iocKeys(story.raw_iocs?.iocs);
  const todayCves = cvesIn(story.brief_text);
  const hits = recent.filter((p) => {
    const snap = p.raw_iocs?.deep_sources;
    if (!snap?.length) return false;
    if (!sources.every((x) => snap.some((y) => y.url === x.url && y.hash === x.content_hash))) return false;
    const priorIocs = iocKeys(p.raw_iocs?.iocs);
    if ([...todayIocs].some((k) => !priorIocs.has(k))) return false;
    const priorCves = new Set((p.cves || []).map((c) => c.toUpperCase()));
    return todayCves.every((c) => priorCves.has(c));
  });
  hits.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  return hits[0] || null;
}

async function reuseDeepRead(store, s, prior, sel) {
  const [behaviors, evidence] = await Promise.all([store.listBehaviors([prior.id]), store.listEvidence([prior.id])]);
  const strip = ({ id, story_id, ...rest }) => rest;
  await store.replaceStoryChildren(s.id, { behaviors: behaviors.map(strip), evidence: evidence.map(strip) });
  await store.updateStory(s.id, {
    status: 'extracted', extract_error: null,
    title: prior.title, summary: prior.summary, threat_actor: prior.threat_actor, malware_family: prior.malware_family,
    cves: prior.cves, attack_techniques: prior.attack_techniques, sector_relevance: prior.sector_relevance,
    priority: prior.priority, priority_reason: prior.priority_reason, first_published_at: prior.first_published_at,
    raw_iocs: { ...(prior.raw_iocs || {}), selection: { ...sel, deep_done: 'reused', reused_from: prior.id, reused_date: prior.brief_date || String(prior.created_at).slice(0, 10) } },
  });
}

/**
 * Three phases, each resumable:
 *  1. light read (Haiku) of every pending, unselected story — a few at a time
 *  2. score every story on what the light read found; mark the top MAX_STORIES for the deep read
 *  3. fetch extra sources for the selected stories and re-read them with the deep model
 */
async function stepExtract(ctx) {
  const { store, run, remainingMs } = ctx;
  let stories = await store.listStories(run.id);

  // 1. light reads
  const lightQueue = stories.filter((s) => s.status === 'pending' && !s.selected);
  for (let i = 0; i < lightQueue.length; i += LIGHT_CONCURRENCY) {
    if (remainingMs() < EXTRACT_RESERVE_MS.light) return { done: false };
    await Promise.all(lightQueue.slice(i, i + LIGHT_CONCURRENCY).map(async (s) => {
      const sources = (await store.getSources(s.source_urls.slice(0, 1))).filter(usable);
      try {
        await saveExtraction(ctx, s, { ...(await extractStory(s, sources, { tier: 'light' })), tier: 'light' });
      } catch (e) {
        await store.updateStory(s.id, { status: 'failed', extract_error: String(e?.message || e).slice(0, 500) });
      }
    }));
  }

  // 2. selection (once per run)
  const cur = await store.getRun(run.id);
  if (!cur.counts.selection_done) {
    stories = await store.listStories(run.id);
    const done = stories.filter((s) => s.status === 'extracted');
    const ids = done.map((s) => s.id);
    const [behaviors, evidence] = await Promise.all([store.listBehaviors(ids), store.listEvidence(ids)]);
    const scored = [];
    for (const s of done) {
      const sources = await store.getSources(s.source_urls.slice(0, 1));
      const { score, why } = scoreStory({
        story: s, behaviors: behaviors.filter((b) => b.story_id === s.id), evidence: evidence.filter((e) => e.story_id === s.id),
        iocCount: (s.raw_iocs?.iocs || []).length, sources: sources.filter(usable),
      });
      scored.push({ story: s, score, why });
    }
    // The whole ranked list is kept: if a top story's deep read can be reused, its slot passes down the list.
    const target = num('MAX_STORIES', 4);
    const queue = pickDeep(scored, { max: 1000, min: num('MIN_DEEP_SCORE', 6) }).map((x) => x.story.id);
    const first = new Set(queue.slice(0, target));
    for (const { story: s, score, why } of scored) {
      const selection = { score, why, deep: first.has(s.id) };
      await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), selection }, ...(first.has(s.id) ? { selected: true, status: 'pending' } : {}) });
    }
    await store.updateRun(run.id, { counts: { ...cur.counts, selection_done: true, deep_selected: first.size, deep_queue: queue, deep_target: target } });
  }

  // 3. deep reads, down the ranked queue until `target` FRESH reads are done. A story whose deep read can be
  // reused (sources byte-identical to an earlier deep read, nothing new in it) doesn't use up a slot.
  // A failed deep read keeps the light result instead of losing the story.
  const counts0 = (await store.getRun(run.id)).counts;
  const queue = counts0.deep_queue || [];
  const target = counts0.deep_target ?? num('MAX_STORIES', 4);
  let recent = null; // prior deep reads, loaded on first need
  for (const id of queue) {
    stories = await store.listStories(run.id);
    const doneFresh = stories.filter((x) => x.raw_iocs?.selection?.deep_done === 'fresh').length;
    const failures = stories.filter((x) => x.raw_iocs?.selection?.deep_done === 'failed').length;
    if (doneFresh >= target || failures >= 2) break;
    const s = stories.find((x) => x.id === id);
    if (!s || s.raw_iocs?.selection?.deep_done) continue;
    if (remainingMs() < EXTRACT_RESERVE_MS.deep + FETCH_RESERVE_MS) return { done: false };
    if (!s.selected) await store.updateStory(s.id, { selected: true, status: 'pending' }); // slot passed down
    const srcs = await fetchDeepSources(store, s, ctx);
    if (!srcs) return { done: false };
    const fresh = (await store.listStories(run.id)).find((x) => x.id === s.id);
    const sel = fresh.raw_iocs?.selection || {};
    const good = srcs.filter(usable);

    recent ||= await store.listRecentDeepStories(run.id, 14);
    const prior = reusableDeepRead(fresh, good, recent);
    if (prior) {
      await reuseDeepRead(store, fresh, prior, sel);
      const c = (await store.getRun(run.id)).counts;
      await store.updateRun(run.id, { counts: { ...c, deep_reused: (c.deep_reused || 0) + 1 } });
      continue;
    }
    try {
      const snapshot = good.map((x) => ({ url: x.url, hash: x.content_hash }));
      const r = await extractStory(fresh, good, { tier: 'deep' });
      const withSel = { ...fresh, raw_iocs: { ...(fresh.raw_iocs || {}), selection: { ...sel, deep_done: 'fresh' } } };
      await saveExtraction(ctx, withSel, { ...r, tier: 'deep' }, { deep_sources: snapshot });
    } catch (e) {
      await store.updateStory(s.id, { status: 'extracted', selected: false, extract_error: `deep read failed, showing quick read: ${String(e?.message || e).slice(0, 400)}`,
        raw_iocs: { ...(fresh.raw_iocs || {}), selection: { ...sel, deep_done: 'failed' } } });
    }
  }
  // queued-but-unreached stories selected up front go back to their quick read
  for (const x of (await store.listStories(run.id)).filter((y) => y.selected && y.status === 'pending')) {
    await store.updateStory(x.id, { status: 'extracted', selected: false });
  }

  const after = await store.listStories(run.id);
  const extracted = after.filter((s) => s.status === 'extracted').length;
  const failedN = after.filter((s) => s.status === 'failed').length;
  if (after.length && !extracted) throw new Error(`every story failed extraction (first error: ${after.find((s) => s.extract_error)?.extract_error})`);
  return { done: true, counts: { stories: extracted, stories_deep: after.filter((s) => s.selected && s.status === 'extracted').length, stories_failed: failedN } };
}

let usageChain = Promise.resolve();
function addUsage(ctx, r) { return addRunUsage(ctx.store, ctx.run.id, r); }
/** Add one model answer's usage and cost to a run (light reads run concurrently; the read-modify-write is serialized). */
export function addRunUsage(store, runId, r) {
  usageChain = usageChain.then(() => addUsageNow(store, runId, r), () => addUsageNow(store, runId, r));
  return usageChain;
}
async function addUsageNow(store, runId, r) {
  const ctx = { store, run: { id: runId } };
  const cur = await ctx.store.getRun(ctx.run.id);
  const models = new Set(String(cur.model || '').split(',').filter(Boolean)).add(r.model);
  const t = r.tier || 'deep';
  const bump = (k, v) => { counts[k] = (counts[k] || 0) + (v || 0); };
  const counts = { ...cur.counts };
  counts[`cost_${t}`] = Math.round(((counts[`cost_${t}`] || 0) + r.cost) * 10000) / 10000;
  bump(`calls_${t}`, 1);
  bump(`tok_${t}_in`, r.usage.uncached); bump(`tok_${t}_cached`, r.usage.cache_read);
  bump(`tok_${t}_cachewrite`, r.usage.cache_write); bump(`tok_${t}_out`, r.usage.out);
  await ctx.store.updateRun(ctx.run.id, {
    counts, model: [...models].join(','), tokens_in: cur.tokens_in + r.usage.in, tokens_out: cur.tokens_out + r.usage.out,
    cost_usd: Math.round((Number(cur.cost_usd) + r.cost) * 10000) / 10000,
  });
}

async function stepNormalize({ store, run }) {
  const stories = (await store.listStories(run.id)).filter((s) => s.status === 'extracted');
  let dropped = 0; const linked = new Set(); const fresh = new Set();
  for (const s of stories) {
    for (const i of s.raw_iocs?.iocs || []) {
      const n = normalizeIoc(i.type, i.value);
      if (n.drop) { dropped++; continue; }
      let row = await store.getIoc(n.type, n.value_norm);
      if (!row) {
        row = await store.insertIoc({ type: n.type, value: i.value, value_norm: n.value_norm, first_seen_run_id: run.id,
          last_seen_run_id: run.id, seen_count: 1, confidence: i.confidence, context: i.context });
      } else if (row.last_seen_run_id !== run.id) {
        // counted once per run, so a crash-and-resume never double-counts
        await store.updateIoc(row.id, { seen_count: row.seen_count + 1, last_seen_run_id: run.id });
      }
      await store.linkStoryIoc(s.id, row.id, (i.role || 'unknown').slice(0, 60));
      linked.add(row.id); if (row.first_seen_run_id === run.id) fresh.add(row.id);
    }
  }
  const { updates, siblings } = await linkStoryUpdates(store, run, stories);
  return { done: true, counts: { link_rule: LINK_RULE, iocs: linked.size, iocs_new: fresh.size, iocs_repeat: linked.size - fresh.size, iocs_dropped: dropped, story_updates: updates, story_siblings: siblings } };
}

/**
 * Mark each story that continues one from the trailing 14 days (stories.updates_story_id), then
 * link same-brief siblings — two items in one brief on one campaign — the later to the earlier,
 * and give such a group its strongest priority (lib/diff.js linkSiblings). Idempotent: a second
 * pass finds the priorities already level and changes nothing.
 */
async function linkStoryUpdates(store, run, stories) {
  const priors = await store.listPriorStories(run.id, 14);
  const links = await store.listStoryIocs([...priors.map((p) => p.id), ...stories.map((s) => s.id)]);
  const iocsOf = (id) => new Set(links.filter((l) => l.story_id === id && l.ioc).map((l) => l.ioc.id));
  const priorSets = priors.map((p) => ({ story: p, iocIds: iocsOf(p.id) }));
  const specific = specificIocIds(links.map((l) => l.ioc));
  const linked = stories.map((s) => ({ ...s, updates_story_id: findUpdatedStory(s, iocsOf(s.id), priorSets, { specific })?.id || null }));
  const sib = linkSiblings(linked, iocsOf, { specific });
  let updates = 0;
  for (const s of linked) {
    const p = sib.get(s.id) || {};
    if (s.updates_story_id || p.updates_story_id) updates++;
    await store.updateStory(s.id, { fingerprint: fingerprint(s), updates_story_id: s.updates_story_id, ...p });
  }
  return { updates, siblings: [...sib.values()].filter((p) => p.updates_story_id).length };
}

/**
 * The version of the linking rules a run's stories were linked under (run.counts.link_rule).
 * 2: a shared specific indicator plus a shared name in the titles (2026-12-07).
 * 3: a CVE ties two stories only when both are about it (lib/diff.js subjectCves, 2026-12-09).
 */
export const LINK_RULE = 3;
// what linkSiblings appends when it raises an item to its group's priority
const SIBLING_RAISE = /\s*\(raised to P(\d): the same brief carries a P\1 item on this campaign\)$/;
/**
 * A sent run linked under older rules gets the current ones once:
 *  - a link of one of its stories that only a listed CVE made, and that no current rule makes, is taken
 *    back: the story gets the link the brief's own pass would give it today (often none). An item that
 *    had been raised to a sibling's priority through such a link goes back down, unless a link it still
 *    has raises it: to P3 when it had been raised to P2, and to P2 when it had been raised to P1 (its
 *    own rating was not kept, so the higher of the two it could have been). Any other link is left alone;
 *  - each story that continues nothing is looked at again against the earlier stories of the trailing 14
 *    days, and a link the current rules find is written (same-brief siblings are left as they were);
 *  - AI cards written from a thread a removed link had made are put right (lib/hype.js restoreSplitCards).
 * What was taken back is written on the run first (`counts.relink`), so a pass that stops before the cards
 * are done finishes them the next time; the run is marked last, and is then read no more.
 * Returns { relinked, ids } — the stories whose link changed — plus { unlinked, cards } when links were removed.
 */
export async function relinkUnlinked(store, run, { now = Date.now() } = {}) {
  if (!run || Number(run.counts?.link_rule || 1) >= LINK_RULE) return { relinked: 0, ids: [] };
  const all = (await store.listStories(run.id)).filter((s) => s.status === 'extracted');
  const ids = [];
  const undone = [...(run.counts?.relink?.undone || [])];
  if (all.length) {
    const priors = await store.listPriorStories(run.id, 14);
    const links = await store.listStoryIocs([...priors.map((p) => p.id), ...all.map((s) => s.id)]);
    const iocsOf = (id) => new Set(links.filter((l) => l.story_id === id && l.ioc).map((l) => l.ioc.id));
    const specific = specificIocIds(links.map((l) => l.ioc));
    const asPrior = (p) => ({ story: p, iocIds: iocsOf(p.id) });
    const earlierThan = (s) => priors.filter((p) => String(p.created_at) < String(s.created_at)).map(asPrior);
    const byId = new Map([...priors, ...all].map((s) => [s.id, s]));
    const up = (c) => String(c).toUpperCase();
    const listsOneOf = (a, b) => { const theirs = new Set((b.cves || []).map(up)); return (a.cves || []).some((c) => theirs.has(up(c))); };
    const stale = all.filter((s) => { const to = byId.get(s.updates_story_id); return to && listsOneOf(s, to) && !findUpdatedStory(s, iocsOf(s.id), [asPrior(to)], { specific }); });
    if (stale.length) {
      const wasRaised = new Map(all.map((s) => [s.id, SIBLING_RAISE.exec(s.priority_reason || '')]).filter(([, m]) => m));
      // the links the brief's own pass would make today, with a raised item at the rating it goes back to
      const lowered = (s) => { const m = wasRaised.get(s.id); const to = Math.min(Number(m[1]) + 1, 3);
        return { priority: to, priority_reason: `${s.priority_reason.replace(SIBLING_RAISE, '')} (${Number(m[1]) === 2 ? 'back to P3' : 'P2'}: the link to another item of the brief that had raised it to P${m[1]} was removed${Number(m[1]) === 2 ? '' : '; its own rating was not kept'})` }; };
      const fresh = all.map((s) => ({ ...s, ...(wasRaised.has(s.id) ? lowered(s) : {}), updates_story_id: findUpdatedStory(s, iocsOf(s.id), earlierThan(s), { specific })?.id || null }));
      const sib = linkSiblings(fresh, iocsOf, { specific });
      const plan = stale.map((s) => {
        const f = fresh.find((x) => x.id === s.id);
        const to = sib.get(s.id)?.updates_story_id || f.updates_story_id || null;
        return { s, patch: { updates_story_id: to, ...(wasRaised.has(s.id) && !sib.get(s.id)?.priority ? { priority: f.priority, priority_reason: f.priority_reason } : {}) } };
      });
      // on the run before anything is changed: a pass that stops part-way still knows every link it set out to remove
      for (const { s, patch } of plan) if (!undone.some((u) => u.id === s.id)) undone.push({ id: s.id, was: s.updates_story_id, now: patch.updates_story_id, ...(patch.priority ? { priority: patch.priority } : {}) });
      const cur = await store.getRun(run.id);
      await store.updateRun(run.id, { counts: { ...(cur?.counts || {}), relink: { rule: LINK_RULE, at: new Date(now).toISOString(), undone } } });
      for (const { s, patch } of plan) { await store.updateStory(s.id, patch); ids.push(s.id); Object.assign(s, patch); }
      // an item whose own link stands, but whose raise came down a chain that no longer reaches a higher item
      for (const s of all.filter((x) => wasRaised.has(x.id) && !stale.includes(x) && !sib.get(x.id)?.priority)) {
        const f = fresh.find((x) => x.id === s.id);
        await store.updateStory(s.id, { priority: f.priority, priority_reason: f.priority_reason });
      }
    }
    for (const s of all.filter((x) => !x.updates_story_id && !stale.includes(x))) {
      const hit = findUpdatedStory(s, iocsOf(s.id), earlierThan(s), { specific });
      if (hit) { await store.updateStory(s.id, { updates_story_id: hit.id }); ids.push(s.id); }
    }
  }
  let cards = null;
  if (undone.length) {
    cards = await restoreSplitCards(store, undone, { now });
    const titles = new Map((await store.getStories([...new Set(undone.flatMap((u) => [u.id, u.was]))])).map((s) => [s.id, String(s.title || '').slice(0, 90)]));
    await postDiscord(`Cutsign ⚠ story links re-checked (rule ${LINK_RULE}: a CVE ties two stories only when both are about it): ${undone.length} link(s) removed.\n`
      + undone.slice(0, 8).map((u) => `• "${titles.get(u.id) || u.id}" no longer continues "${titles.get(u.was) || u.was}"${u.priority ? ` (now P${u.priority})` : ''}`).join('\n')
      + (cards.lines.length ? `\n${cards.lines.map((x) => `• ${x}`).join('\n')}` : ''));
  }
  const cur = await store.getRun(run.id);
  const relink = undone.length ? { relink: { rule: LINK_RULE, at: cur?.counts?.relink?.at || new Date(now).toISOString(), undone, cards: { restored: cards.restored, narrowed: cards.narrowed } } } : {};
  await store.updateRun(run.id, { counts: { ...(cur?.counts || {}), ...relink, link_rule: LINK_RULE } });
  run.counts = { ...(run.counts || {}), ...relink, link_rule: LINK_RULE };
  return { relinked: ids.length, ids, ...(undone.length ? { unlinked: undone.length, cards: { restored: cards.restored.length, narrowed: cards.narrowed.length } } : {}) };
}

const passThrough = async () => ({ done: true });

const QUERY_RESERVE_MS = 170_000; // one proposer call, with its correction turn (Claude Sonnet 5.6 at effort high took 50 to 72 s a call, 2026-12-22)
/**
 * validated → queried: hunt-query proposals (lib/queries.js) for every deep-read P1/P2 story.
 * Idempotent: a story carries `raw_iocs.proposals` once it has been attempted (proposals, a skip,
 * or an error), so a retried or resumed stage never proposes twice. A failed proposal never fails
 * the run — the story simply has none and says why.
 */
async function stepQuery(ctx) {
  const { store, run, remainingMs } = ctx;
  const todo = (await store.listStories(run.id)).filter((s) => proposalEligible(s) && !s.raw_iocs?.proposals);
  // with the Batches API on (lib/batchmode.js) the call is submitted at half price and the brief goes out
  // without waiting; lib/jobs.js lints the answer onto the story on the watch tick
  const batch = await batchMode(store);
  for (const s of todo) {
    if (!batch && remainingMs() < QUERY_RESERVE_MS) return { done: false };
    const cap = num('MAX_MONTHLY_USD', 25);
    const spent = await store.monthCostUsd();
    const [behaviors, evidence] = await Promise.all([store.listBehaviors([s.id]), store.listEvidence([s.id])]);
    const at = new Date().toISOString();
    const input = { story: s, behaviors, guidance: evidence.filter((e) => e.kind === 'guidance'), samples: evidence.filter((e) => e.kind !== 'guidance'), iocs: s.raw_iocs?.iocs || [], spent, cap };
    try {
      if (batch) {
        // a submission the API refuses falls through to the live call below: a proposal is never lost to the batch
        let sub = null;
        try { sub = await submitProposal(input); } catch (e) { sub = null; await postDiscord(`Cutsign ⚠ batch submission failed, proposing live: ${String(e?.message || e).slice(0, 200)}`); }
        if (sub?.skipped) {
          await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), proposed_queries: [], proposals: { at, model_tier: null, model: null, cost_usd: 0, skipped: sub.skipped, dropped: [] } } });
          continue;
        }
        if (sub) {
          const job = await store.insertJob({ kind: 'proposal', run_id: run.id, story_id: s.id, batch_id: sub.batch_id, custom_id: sub.custom_id, model: sub.model, payload: { model_tier: sub.model_tier } });
          await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), proposed_queries: [], proposals: { at, pending: job.id, model_tier: sub.model_tier, batched: true } } });
          continue;
        }
        if (remainingMs() < QUERY_RESERVE_MS) return { done: false };
      }
      const r = await generateQueries(input);
      await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), proposed_queries: r.proposals,
        proposals: { at, model_tier: r.model_tier, model: r.model, cost_usd: Number(r.cost.toFixed(4)), skipped: r.skipped, dropped: r.dropped } } });
      if (r.usage) await addUsage(ctx, { tier: 'propose', cost: r.cost, usage: r.usage, model: r.model });
    } catch (e) {
      await store.updateStory(s.id, { raw_iocs: { ...(s.raw_iocs || {}), proposed_queries: [], proposals: { at, error: String(e?.message || e).slice(0, 400) } } });
    }
  }
  return { done: true, counts: await proposalCounts(store, run.id) };
}

/** The run's proposal counts from its stories (re-read when a batched answer lands, lib/jobs.js). */
export async function proposalCounts(store, runId) {
  const counts = { proposals: 0, proposals_dropped: 0, proposals_failed: 0, proposals_pending: 0 };
  for (const s of await store.listStories(runId)) {
    counts.proposals += (s.raw_iocs?.proposed_queries || []).length;
    counts.proposals_dropped += (s.raw_iocs?.proposals?.dropped || []).length;
    if (s.raw_iocs?.proposals?.error) counts.proposals_failed++;
    if (s.raw_iocs?.proposals?.pending) counts.proposals_pending++;
  }
  return counts;
}

async function stepSend({ store, run, remainingMs, fetchImpl }) {
  const data = await buildDigestData(store, run);
  // the digest goes out once per run: a send step entered again after the mail went out (a card sweep
  // that yielded for time, or an invocation cut off mid-sweep) goes straight back to the sweep
  let sent = {};
  if (!run.counts?.emailed_at) {
    const { subject, html, text } = renderDigest(data);
    const cap = num('MAX_MONTHLY_USD', 25);
    const spent = await store.monthCostUsd();
    if (run.dry) return { done: true, counts: { emailed: false, subject } };
    // today's deep-read stories start (or extend) watches; a watch failure must never block the email
    let watchCounts = {};
    try { watchCounts = await ensureWatches(store, run); } catch (e) { watchCounts = { watch_error: String(e?.message || e).slice(0, 200) }; }
    if (spent > cap) {
      await postDiscord(`Cutsign ⚠ monthly spend $${spent.toFixed(2)} is over the $${cap} cap — extracted but NOT emailing (${data.date}). Raise MAX_MONTHLY_USD to resume.`);
      return { done: true, counts: { emailed: false, over_cap: true, subject, ...watchCounts } };
    }
    await sendDigest({ subject, html, text });
    // written the moment the mail is out, before anything that can fail or run long: this mark is what
    // keeps a re-entered step from sending the digest a second time
    sent = { emailed: true, emailed_at: new Date().toISOString(), subject, ...watchCounts };
    const cur = await store.getRun(run.id);
    await store.updateRun(run.id, { counts: { ...cur.counts, ...sent } });
    if (data.watchEvents.length) await store.markWatchEvents(data.watchEvents.map((e) => e.id), { digested_at: new Date().toISOString() });
    // subscribers get the same read (lib/subscribe.js). After the mark, so a step entered again never sends
    // it twice: an invocation cut off in here leaves some addresses without today's, which is the lesser harm
    try { sent.subscribers_emailed = await notifyDailyReport(store, { subject, html, text, skip: [process.env.EMAIL_TO] }); } catch { sent.subscribers_emailed = 0; }
  }
  // hype sweep: nominate card candidates and draft the strongest (lib/hype.js); never blocks the send.
  // It stops before a draft it has no time to finish and the step yields: the chained invocation
  // re-enters here and the sweep carries on (it is idempotent: what it already wrote is not redone)
  let hype = {};
  const left = remainingMs ? remainingMs() : Infinity;
  const deadline = Number.isFinite(left) ? Date.now() + left : Infinity;
  try { hype = await hypeSweep(store, { run, data, fetchImpl, deadline }); } catch (e) { hype = { hype_error: String(e?.message || e).slice(0, 200) }; }
  if (hype.yielded) return { done: false, counts: { ...sent, hype, hype_yields: (run.counts?.hype_yields || 0) + 1 } };
  return { done: true, counts: { ...sent, hype } };
}

const STEPS = {
  received: stepParse, parsed: stepFetch, fetched: stepExtract, extracted: stepNormalize,
  normalized: passThrough, validated: stepQuery, queried: passThrough, rendered: stepSend,
};

// ---------------------------------------------------------------------------

/**
 * Advance one run as far as the time budget allows.
 * Returns 'sent' | 'yielded' | 'failed'.
 */
export async function advanceRun(store, runId, { deadline, fetchImpl } = {}) {
  const remainingMs = () => (deadline ? deadline - Date.now() : Infinity);
  let run = await store.getRun(runId);
  let stage = run.stage === 'failed' ? STAGES[Math.max(0, STAGES.indexOf(run.failed_stage) - 1)] : run.stage;
  const t0 = Date.now();
  while (stage !== 'sent') {
    const target = next(stage);
    try {
      run = await store.getRun(runId);
      const r = await STEPS[stage]({ store, run, remainingMs, fetchImpl });
      if (r.counts) {
        const cur = await store.getRun(runId);
        await store.updateRun(runId, { counts: { ...cur.counts, ...r.counts } });
      }
      if (!r.done) {
        const cur = await store.getRun(runId);
        await store.updateRun(runId, { counts: { ...cur.counts, active_ms: (cur.counts.active_ms || 0) + (Date.now() - t0) } });
        return 'yielded';
      }
      stage = target;
      await store.updateRun(runId, { stage, error: null, failed_stage: null });
    } catch (e) {
      const cur = await store.getRun(runId);
      const attempts = (cur.attempts || 0) + 1;
      const msg = String(e?.message || e).slice(0, 500);
      await store.updateRun(runId, { stage: 'failed', failed_stage: target, attempts, error: msg, finished_at: new Date().toISOString() });
      const brief = await store.getBrief(cur.brief_id);
      await postDiscord(`Cutsign ✖ ${brief.brief_date || ''} stage=${target} error=${msg.slice(0, 300)} (attempt ${attempts}/${MAX_ATTEMPTS}${attempts >= MAX_ATTEMPTS ? ', giving up' : ', will retry next tick'})`);
      return 'failed';
    }
  }
  const done = await store.getRun(runId);
  const c = { ...done.counts, active_ms: (done.counts.active_ms || 0) + (Date.now() - t0) };
  await store.updateRun(runId, { counts: c, finished_at: new Date().toISOString() });
  const brief = await store.getBrief(done.brief_id);
  const bits = [
    `${c.stories ?? 0} stories (${c.stories_deep ?? 0} deep)`, `${c.iocs ?? 0} IoCs (${c.iocs_new ?? 0} new)`,
    c.stories_failed ? `${c.stories_failed} failed extraction` : null,
    c.sources_suspicious ? `${c.sources_suspicious} suspicious source(s)` : null,
    `${c.sources_ok ?? 0}/${(c.sources_ok ?? 0) + (c.sources_failed ?? 0)} sources`,
    `$${Number(done.cost_usd).toFixed(2)} (deep $${(c.cost_deep || 0).toFixed(2)}${tokLine(c, 'deep')}, quick $${(c.cost_light || 0).toFixed(2)}${tokLine(c, 'light')}${c.calls_propose ? `, proposer $${(c.cost_propose || 0).toFixed(2)}${tokLine(c, 'propose')}` : ''})`,
    c.deep_reused ? `${c.deep_reused} deep read${c.deep_reused === 1 ? '' : 's'} reused` : null,
    c.proposals || c.proposals_failed ? `proposals +${c.proposals || 0}${c.proposals_dropped ? ` (${c.proposals_dropped} dropped by lint)` : ''}${c.proposals_failed ? ` ⚠ ${c.proposals_failed} failed` : ''}` : null,
    c.proposals_pending ? `${c.proposals_pending} proposal${c.proposals_pending === 1 ? '' : 's'} pending (batch)` : null,
    c.watches_created || c.watches_extended ? `watches +${c.watches_created || 0} new / ${c.watches_extended || 0} extended` : null,
    c.watch_error ? `⚠ watches: ${c.watch_error}` : null,
    `${Math.round(c.active_ms / 1000)}s`,
  ].filter(Boolean);
  await postDiscord(`Cutsign ✔ ${brief.brief_date || ''}${done.dry ? ' (dry — no email)' : c.over_cap ? ' (over cap — no email)' : ''} · ${bits.join(' · ')}`);
  return 'sent';
}

const kTok = (n) => (n >= 1000 ? `${Math.round(n / 1000)}k` : String(n || 0));
/** " — 3 calls: in 41k + cached 9k, out 18k" for the Discord line */
function tokLine(c, t) {
  if (!c[`calls_${t}`]) return '';
  return ` — ${c[`calls_${t}`]} calls: in ${kTok(c[`tok_${t}_in`])} + cached ${kTok(c[`tok_${t}_cached`])}`
    + (c[`tok_${t}_cachewrite`] ? ` (+${kTok(c[`tok_${t}_cachewrite`])} cache write)` : '') + `, out ${kTok(c[`tok_${t}_out`])}`;
}

/** Advance every open run, oldest first. Returns true if work remains (caller should chain). */
export async function driveRuns(store, { deadline, fetchImpl } = {}) {
  let remaining = false;
  for (const r of await store.listOpenRuns()) {
    if (deadline && deadline - Date.now() < 30_000) { remaining = true; break; }
    const leaseSecs = deadline ? Math.ceil((deadline - Date.now()) / 1000) + 30 : 900;
    const claimed = await store.claimRun(r.id, leaseSecs);
    if (!claimed) continue; // another invocation has it
    try {
      const out = await advanceRun(store, r.id, { deadline, fetchImpl });
      if (out === 'yielded') remaining = true;
    } finally {
      await store.releaseRun(r.id);
    }
  }
  return remaining;
}
