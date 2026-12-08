// Reader-supplied sources for a story the pipeline already knows: the way to circle back on a story
// that was thin on its day (no source text yet) once the public write-ups exist. lib/intake.js hands
// over a mail from the digest's own recipient whose subject starts with "update:" and names a CVE or
// a quoted title; the body carries links. Each link is fetched like any watched page (robots, size,
// prompt-injection guards), assessed by the light model as a development of that story, stored as a
// watch event, and the card loop then runs for the story's own run, so a card is drafted, published
// or revised on the evidence that just arrived. Nothing in the mail is trusted as fact: the links
// are read, the text is assessed, the model's answer is what the card is built from.

import { createHash } from 'node:crypto';
import { fetchSource, usable, injectionMatch } from './fetch-source.js';
import { assess, isHigh, watchMatchesStory, normUrl, lineHashes, modelFailure, knownContext } from './watch.js';
import { hypeSweep } from './hype.js';
import { postDiscord } from './discord.js';
import { coverageTerms, vendorLink, vendorHost } from './coverage.js';

const DAY = 86_400_000;
const WATCH_DAYS = 14;
export const MAX_URLS = 6;
export const UPDATE_RE = /^\s*(?:re:\s*|fwd?:\s*)*(?:update|circle back|sources?)\b\s*[:\-–—]?\s*(.*)$/i;
const h10 = (s) => createHash('sha1').update(s).digest('hex').slice(0, 10);

/** The addresses an update may come from: UPDATE_SENDER_ALLOWLIST, else the digest's own recipient. */
export const updateSenders = () => String(process.env.UPDATE_SENDER_ALLOWLIST || process.env.EMAIL_TO || '').toLowerCase().split(/[,\s]+/).filter(Boolean);

/**
 * A link as the reader meant it: mail clients wrap links in a redirector (Gmail's google.com/url?q=,
 * Outlook's safelinks ?url=) and a tracker; the wrapped address is the link.
 */
export function unwrapLink(u) {
  let s = String(u || '').replace(/&amp;/g, '&');
  for (let i = 0; i < 3; i++) {
    let p; try { p = new URL(s); } catch { return s; }
    const host = p.hostname.toLowerCase();
    const inner = /(^|\.)google\.[a-z.]+$/.test(host) && p.pathname === '/url' ? p.searchParams.get('q') || p.searchParams.get('url')
      : /safelinks\.protection\.outlook\.com$/.test(host) ? p.searchParams.get('url')
        : /^(l|lm)\.facebook\.com$|^t\.co$|^urldefense\.(com|proofpoint\.com)$/.test(host) ? (p.searchParams.get('u') || null) : null;
    if (!inner || !/^https?:\/\//i.test(inner)) break;
    s = inner;
  }
  return s;
}

/** Is this mail an update? → { cves, urls, title } or null. The subject must start with the keyword. */
export function parseUpdateMail({ subject = '', text = '', html = '' } = {}) {
  const m = String(subject).match(UPDATE_RE);
  if (!m) return null;
  // links live in the text part, in the HTML's visible text, and in its href attributes (an anchor whose text is not the address)
  const hrefs = [...String(html).matchAll(/href="([^"]+)"/gi)].map((x) => x[1].replace(/&amp;/g, '&'));
  const body = `${m[1]}\n${text || String(html).replace(/<[^>]+>/g, ' ')}\n${hrefs.join('\n')}`;
  const cves = [...new Set((body.match(/CVE-\d{4}-\d{4,}/gi) || []).map((c) => c.toUpperCase()))];
  const urls = [...new Set((body.match(/https?:\/\/[^\s<>"')\]]+/gi) || []).map((u) => unwrapLink(u.replace(/[.,;:!?]+$/, ''))))]
    .filter((u, i, a) => a.findIndex((x) => normUrl(x) === normUrl(u)) === i).slice(0, MAX_URLS);
  const title = (m[1].match(/["“](.{4,160}?)["”]/) || [])[1] || null;
  return { cves, urls, title };
}

/**
 * The story the update is about: among extracted stories naming any of the CVEs, the most specific
 * one (a story about this CVE outranks a roundup that lists it among fifteen), newest on a tie; else
 * the newest whose title contains the quoted title.
 */
export async function findStory(store, { cves = [], title = null } = {}) {
  if (cves.length) {
    const want = new Set(cves.map((c) => c.toUpperCase()));
    const rows = await store.listStoriesByCves(cves, 20);
    const fit = (s) => { const mine = (s.cves || []).map((c) => c.toUpperCase()); const hit = mine.filter((c) => want.has(c)).length; return hit / Math.max(1, mine.length); };
    const best = rows.map((s) => ({ s, f: fit(s) })).sort((a, b) => b.f - a.f || String(b.s.created_at).localeCompare(String(a.s.created_at)))[0];
    if (best) return best.s;
  }
  if (title) {
    const want = title.toLowerCase().replace(/\s+/g, ' ').trim();
    const rows = (await store.listPriorStories('', 90)).filter((s) => String(s.title || '').toLowerCase().includes(want));
    if (rows.length) return rows.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))[0];
  }
  return null;
}

/**
 * Read the supplied links as developments of the story, store them on its watch (revived or created
 * when needed), then run the card loop for the story's run. Never throws; posts one Discord line.
 */
export async function applyUpdate(store, opts = {}) {
  const { brief_id = null, from = '' } = opts;
  // the outcome is written back on the mail's own row, so /api/health shows what became of it
  const record = async (text) => { if (brief_id) { try { await store.updateBrief(brief_id, { status_reason: `update mail: ${text}`.slice(0, 500) }); } catch { /* the row is a convenience */ } } };
  try {
    return await applyUpdateInner(store, { ...opts, record });
  } catch (e) {
    // a failure inside is said twice (Discord, the mail's row) and never thrown at a tick
    const msg = String(e?.message || e).slice(0, 200);
    try { await postDiscord(`Cutsign ✖ update mail from ${from || '(unknown)'} failed: ${msg}`); } catch { /* nothing more */ }
    await record(`error: ${msg}`);
    return { ok: false, reason: 'error', error: msg };
  }
}

async function applyUpdateInner(store, { cves = [], urls = [], title = null, story_id = null, hop = false, from = '', record, fetchImpl = fetch, now = Date.now(), sweep = true, origin = 'mail' }) {
  // origin 'mail': a reader's update mail. origin 'advisory': a vendor advisory the CVE record points to
  // (followVendorAdvisory): the same reading, said in its own words, and the card loop is left to the tick
  // origin 'brief': a link of the story's own brief that nobody opened when its card was written; with `hop`,
  // the vendor's own page that link points at is read too (lib/coverage.js vendorLink)
  const what = origin === 'advisory' ? 'vendor advisory' : origin === 'brief' ? 'unread brief link' : 'update';
  const story = story_id ? await store.getStory(story_id) : await findStory(store, { cves, title });
  if (!story) {
    await postDiscord(`Cutsign ⚠ ${origin === 'mail' ? `update mail from ${from || '(unknown)'}` : what}: no stored story names ${cves.join(', ') || (title ? `"${title}"` : story_id ? 'that id' : 'anything to match')}; nothing read.`);
    await record(`no stored story names ${cves.join(', ') || title || 'anything'}`);
    return { ok: false, reason: 'no story' };
  }
  if (!urls.length) {
    await postDiscord(`Cutsign ⚠ update mail for "${story.title}" carried no links; nothing read.`);
    await record('no links in the mail');
    return { ok: false, reason: 'no urls', story_id: story.id };
  }
  const iso = new Date(now).toISOString();
  let w = (await store.listActiveWatches()).find((x) => watchMatchesStory(x, story)) || null;
  if (!w) {
    w = await store.insertWatch({
      story_id: story.id, title: story.title, cves: story.cves || [], actor: story.threat_actor || null, malware: story.malware_family || null,
      urls: [], status: 'active', expires_at: new Date(now + WATCH_DAYS * DAY).toISOString(),
      state: { seeded: true, pages: {}, kev: [], news: [], repos: [], nvd: {}, revived_by: origin === 'mail' ? 'update mail' : what },
    });
  }
  const state = structuredClone(w.state || {}); state.pages ||= {};
  const events = []; const read = []; const skipped = []; let cost = 0;
  let known = null; // what the watch already reported, read once: a supplied page that repeats it is not new
  const queue = urls.slice(0, MAX_URLS); let hopped = false;
  const hopTerms = hop ? coverageTerms({ title: story.title }) : [];
  for (let qi = 0; qi < queue.length; qi++) {
    const url = queue[qi];
    let src;
    try { src = await fetchSource(url, { fetchImpl }); } catch (e) { skipped.push(`${url} (fetch failed)`); continue; }
    if (!usable(src)) { skipped.push(`${url} (${src?.outcome || 'unreadable'}${src?.suspicious ? ', prompt-injection-shaped' : ''})`); continue; }
    if (state.pages[url]?.h === src.content_hash) { skipped.push(`${url} (already read, unchanged)`); continue; } // the same mail sent twice reads nothing twice
    const text = src.clean_text.slice(0, 8000);
    const inj = injectionMatch(text);
    if (inj) { events.push({ kind: 'new_source', level: 'LOW', url, summary: `A supplied source looked like a prompt-injection attempt and was not analyzed ("${inj.slice(0, 60)}").` }); continue; }
    try {
      known ||= await knownContext(store, w, story);
      const { assessment, cost: c } = await assess(w, story, text, url, known);
      cost += c;
      if (assessment.relates === false) { skipped.push(`${url} (not about this story)`); continue; }
      assessment.text_hash = `new_source|${normUrl(url)}|${h10(text)}`;
      if (origin === 'mail') assessment.supplied = true; // a reader pointed at it; it still had to pass the same reading
      else if (origin === 'advisory' || vendorHost(url, hopTerms)) assessment.vendor_advisory = true; // the CVE's own record pointed at it, or it is the vendor's own page
      else assessment.brief_link = true;                 // the story's own brief listed it
      events.push({ kind: 'new_source', level: isHigh(assessment) ? 'HIGH' : 'LOW', url, summary: assessment.summary, assessment, cost_usd: Math.round(c * 10000) / 10000 });
      read.push(url);
      known.reported.push(assessment.summary); known.iocs.push(...assessment.new_iocs);
      state.pages[url] = { h: src.content_hash, l: lineHashes(src.clean_text).slice(0, 4000) };
      // one hop: the page just read links to the vendor's own statement and nobody has read that either
      if (hop && !hopped && !vendorHost(url, hopTerms)) {
        const next = vendorLink(src.links || [], hopTerms, { now, skip: [...queue, ...Object.keys(state.pages)] });
        if (next) { queue.push(next); hopped = true; }
      }
    } catch (e) {
      // the reader asked for this page, so its failure is said (in plain words, never the raw API
      // error) and the page stays unread: the same mail sent again reads it
      skipped.push(`${url} (not assessed: ${modelFailure(e).reason})`);
    }
  }
  if (events.length) await store.insertWatchEvents(events.map((e) => ({ watch_id: w.id, cost_usd: 0, ...e })));
  const material = events.some((e) => e.level === 'HIGH' || e.assessment?.material);
  await store.updateWatch(w.id, {
    state, urls: [...new Set([...(w.urls || []), ...read])].slice(0, 8), last_checked_at: iso, ...(material ? { last_change_at: iso } : {}),
    expires_at: new Date(Math.max(Date.parse(w.expires_at) || 0, now + WATCH_DAYS * DAY)).toISOString(),
  });
  // the card loop for the story's own run: the developments just stored are its evidence now
  let hype = null;
  if (sweep) { try { const run = await store.getRun(story.run_id); if (run) hype = await hypeSweep(store, { run, fetchImpl, now, actions: false }); } catch (e) { hype = { hype_error: String(e?.message || e).slice(0, 200) }; } }
  const high = events.filter((e) => e.level === 'HIGH').length;
  const line = `${read.length} source${read.length === 1 ? '' : 's'} read (${high} HIGH)${skipped.length ? `; skipped: ${skipped.join('; ')}` : ''}`
    + (hype ? `; card loop: ${hype.published || 0} published, ${hype.drafted || 0} drafted, ${hype.revised || 0} revised, ${hype.errors || 0} errors${hype.hype_error ? ` (error: ${hype.hype_error})` : ''}` : '');
  await postDiscord(`Cutsign ▣ ${what} ${origin === 'mail' ? 'applied to' : 'read for'} "${story.title}": ${line}`);
  await record(`${story.title.slice(0, 80)}: ${line}`);
  return { ok: true, story_id: story.id, watch_id: w.id, read, skipped, events: events.length, high, cost, hype };
}

export const VENDOR_TRIES = 3;
/**
 * One vendor advisory a published card's CVE record points to and its thread never read (lib/hype.js
 * pendingVendorAdvisories) is read as a development of that CVE's story: fetched with the usual guards,
 * assessed by the light model against what is known, stored as a watch event on the story's watch
 * (revived or created, so later edits of the advisory are caught like any watched page). The card loop
 * is not run here: a HIGH event keeps the story's run in the watch tick's loop, which revises the card
 * from the advisory's text (lib/hype.js developmentsFor). What became of it is written on the card
 * (`vendor_read[url]`): done once read, judged unrelated or already known; a page that could not be
 * read or assessed is tried again on a later tick, VENDOR_TRIES times in all. Never throws.
 */
export async function followVendorAdvisory(store, item, { fetchImpl = fetch, now = Date.now() } = {}) {
  const out = { url: item.url, cve: item.cve, slug: item.slug || null, done: false };
  let r = null;
  // an item with a CVE is the advisory its record points to; one with a story id is a link of that story's brief nobody opened
  const opts = item.cve ? { cves: [item.cve], from: 'the CVE record', origin: 'advisory' } : { story_id: item.story_id, from: 'the brief', origin: 'brief', hop: true };
  try { r = await applyUpdate(store, { ...opts, urls: [item.url], fetchImpl, now, sweep: false }); } catch (e) { r = { ok: false, reason: 'error', error: String(e?.message || e).slice(0, 160) }; }
  const skipped = (r?.skipped || []).join('; ');
  const settled = !!r?.ok && ((r.read || []).length > 0 || r.events > 0 || /already read|not about this story/.test(skipped));
  const tries = Number(item.tries || 0) + 1;
  out.done = settled || r?.reason === 'no story' || tries >= VENDOR_TRIES;
  out.note = settled ? ((r.read || []).length ? `read${r.high ? ', material' : ', nothing new'}` : skipped.replace(/^.*\((.*)\)$/, '$1') || 'read')
    : r?.reason === 'no story' ? (item.cve ? 'no stored story names the CVE' : 'the story is no longer stored') : `${skipped.replace(/^.*\((.*)\)$/, '$1') || r?.error || r?.reason || 'not read'}${tries >= VENDOR_TRIES ? `; given up after ${VENDOR_TRIES} tries` : ''}`;
  out.high = r?.high || 0; out.cost = r?.cost || 0;
  try {
    const head = await store.getCardDraft(item.head_id);
    if (head) await store.updateCardDraft(head.id, { draft: { ...(head.draft || {}), vendor_read: { ...(head.draft?.vendor_read || {}), [item.url]: { at: new Date(now).toISOString(), tries, done: out.done, note: String(out.note).slice(0, 160) } } } });
  } catch (e) { out.mark_error = String(e?.message || e).slice(0, 120); }
  return out;
}
