// Site load: what the public pages cost, for capacity planning.
//
// The edge caches every page for a few minutes, so most views never reach this code. What does
// reach it is what costs: a function run and its database reads. Each such render is written as one
// row (table site_renders, migration 0009), and once a day the rows of the day before are summed
// into one Discord message. A redirect (below) is a row too, with status 302. A row holds only numbers and words from fixed lists: the kind of page,
// the format, the status, the time taken, the size built, the two-letter country the platform
// resolved, the referrer as a named bucket and whether the client looked like a person or a
// program. Never an IP address, a user agent, a URL, a search term or a referrer's address: a
// referrer can be a private hostname, and nothing here may hold one.
//
// Links shared on social sites arrive with tracking parameters (utm_source, trk, fbclid), and each
// distinct query string is its own cache entry. Those requests are answered with a redirect to the
// same page without them, so every visitor from one post shares one cached page.

import { postDiscord } from './discord.js';

const TRACKING = /^(?:utm_[a-z0-9_]+|trk|trkcampaign|trackingid|lipi|li_fat_id|fbclid|gclid|dclid|gbraid|wbraid|msclkid|twclid|ttclid|yclid|igshid|mc_cid|mc_eid|_hsenc|_hsmi|ref_src|rcm)$/i;
const PRETTY = new Set(['cards', 'actors', 'ics', 'pqc']);
const FEEDS = new Set(['exposure', 'actions']);

/**
 * Where a request that carries tracking parameters is sent: the same page without them, at its short
 * address where vercel.json has one. `query` is the handler's merged query (the rewrite's own
 * parameters included). Returns null when there is nothing to strip.
 */
export function cleanLocation(query = {}) {
  const entries = Object.entries(query || {});
  if (!entries.some(([k]) => TRACKING.test(k))) return null;
  const rest = new Map(entries.filter(([k]) => !TRACKING.test(k)).map(([k, v]) => [k, Array.isArray(v) ? String(v[0] ?? '') : String(v ?? '')]));
  let path = '/';
  const view = rest.get('view');
  if (view === 'card' && /^[a-z0-9-]{1,120}$/.test(rest.get('slug') || '')) { path = `/cards/${rest.get('slug')}`; rest.delete('view'); rest.delete('slug'); }
  else if (PRETTY.has(view)) { path = `/${view}`; rest.delete('view'); }
  else if (FEEDS.has(view)) {
    const f = rest.get('format');
    path = `/${view}${f === 'json' || f === 'tsv' ? `.${f}` : ''}`;
    rest.delete('view'); if (f === 'json' || f === 'tsv') rest.delete('format');
  }
  const qs = new URLSearchParams([...rest]).toString();
  return path + (qs ? `?${qs}` : '');
}

/** The kinds of page a row can name. Anything else is 'other'. */
export const VIEWS = ['home', 'analyst', 'ciso', 'agent', 'iocs', 'exposure', 'actions', 'actors', 'ics', 'pqc', 'cards', 'card', 'draft', 'search', 'other'];
export function viewOf(query = {}) {
  if (String(query.q || '').trim()) return 'search';
  const v = String(query.view || '');
  if (!v) return 'home';
  return VIEWS.includes(v) && !['home', 'search', 'other'].includes(v) ? v : 'other';
}
export const formatOf = (query = {}) => (query.format === 'json' ? 'json' : query.format === 'tsv' ? 'tsv' : 'html');

// [bucket, hostname pattern]: the only referrers ever written. Everything else is 'other'.
const REFERRERS = [
  ['linkedin', /(^|\.)linkedin\.com$|^lnkd\.in$/], ['google', /(^|\.)google\.[a-z.]{2,6}$/], ['bing', /(^|\.)bing\.com$/], ['duckduckgo', /(^|\.)duckduckgo\.com$/],
  ['x', /^t\.co$|(^|\.)twitter\.com$|(^|\.)x\.com$/], ['reddit', /(^|\.)reddit\.com$/], ['hackernews', /^news\.ycombinator\.com$/], ['github', /(^|\.)github\.com$/],
  ['bluesky', /(^|\.)bsky\.app$/], ['facebook', /(^|\.)facebook\.com$|^l\.facebook\.com$/], ['discord', /(^|\.)discord(app)?\.com$/],
];
// A phone app's in-app browser names the app, not a site: android-app://com.linkedin.android/. The package's
// owner is the bucket; an app not listed here is 'other' like any unlisted site.
const APPS = [['linkedin', /^com\.linkedin\./], ['x', /^com\.twitter\./], ['reddit', /^com\.reddit\./], ['facebook', /^com\.facebook\./], ['discord', /^com\.discord$/],
  ['google', /^com\.google\.android\.googlequicksearchbox$/], ['duckduckgo', /^com\.duckduckgo\./], ['bluesky', /^xyz\.blueskyweb\./], ['github', /^com\.github\./]];
/** A Referer header as one of the named buckets: 'none' (no header), 'self' (this site), a named site, or 'other'. The address itself goes nowhere. */
export function referrerBucket(referer, host = '') {
  if (!referer) return 'none';
  let h = '';
  let app = false;
  try { const u = new URL(String(referer)); h = u.hostname.toLowerCase(); app = u.protocol === 'android-app:'; } catch { return 'other'; }
  if (app) return (APPS.find(([, re]) => re.test(h)) || ['other'])[0];
  if (h && host && h === String(host).toLowerCase().replace(/:\d+$/, '')) return 'self';
  for (const [name, re] of REFERRERS) if (re.test(h)) return name;
  return 'other';
}
const BOT = /bot\b|bot[\/;) ]|crawl|spider|slurp|preview|fetch|monitor|headless|scrape|python|curl|wget|go-http|okhttp|axios|node|undici|java\/|ruby|libwww|httpclient|feed|scan|check|lighthouse|facebookexternalhit|embedly|whatsapp|telegram|slack/i;
/** A utm_source value as one of the same named buckets, or null. A link shared with ?utm_source=linkedin is counted as LinkedIn even when the app sends no Referer. */
export function sourceBucket(value) {
  const v = String(Array.isArray(value) ? value[0] : value || '').trim().toLowerCase();
  if (!v) return null;
  const alias = { twitter: 'x', hn: 'hackernews', ycombinator: 'hackernews', fb: 'facebook', bsky: 'bluesky', ddg: 'duckduckgo' };
  const name = alias[v] || v;
  return REFERRERS.some(([n]) => n === name) ? name : null;
}
/** 'bot' for a program (a crawler, a link previewer, a script, no user agent at all), else 'human'. The user agent itself goes nowhere. */
export const agentKind = (ua) => (!ua || BOT.test(String(ua)) ? 'bot' : 'human');
export const countryOf = (headers = {}) => { const c = String(headers['x-vercel-ip-country'] || '').trim().toUpperCase(); return /^[A-Z]{2}$/.test(c) ? c : null; };

/** The row for one render. Every field is a number or a word from a fixed list. */
export function renderRow({ query = {}, headers = {}, status = 200, ms = 0, bytes = 0, now = Date.now() } = {}) {
  const from = referrerBucket(headers.referer || headers.referrer, headers['x-forwarded-host'] || headers.host);
  return {
    at: new Date(now).toISOString(), view: viewOf(query), format: formatOf(query),
    status: Number(status) || 0, ms: Math.max(0, Math.round(ms)), bytes: Math.max(0, Math.round(bytes)),
    country: countryOf(headers), referrer: ['none', 'self', 'other'].includes(from) ? sourceBucket(query.utm_source) || from : from, agent: agentKind(headers['user-agent']),
  };
}
/** A row for a tracking-link redirect (it names the page the link led to), as against a page that was built. */
export const isRedirect = (row) => Number(row?.status) === 302;

const missingTable = (e) => /site_renders/.test(String(e?.message || e)) && /does not exist|could not find|schema cache/i.test(String(e?.message || e));
let off = false; // this instance found the table missing: it stops asking until the platform recycles it
export const _resetSiteLog = () => { off = false; };

/**
 * Wraps the page handler. A request with tracking parameters is redirected (302) to the page without
 * them (GET and HEAD only); the redirect is itself a row, so arrivals by a tagged link are counted. Otherwise the page is rendered as before, and the moment it is about to be
 * sent one row is written; the response waits for that write, 300 ms at most, because the platform
 * may stop the function once the response has gone. Nothing here can fail a page: with the table
 * missing, the store down or SITE_METRICS=0 the page is sent exactly as the handler wrote it.
 * @param store  () => a store with insertRender(row)
 */
export function withSiteLog(render, { store, maxWaitMs = 300 } = {}) {
  return async function handler(req, res) {
    const query = req.query || {};
    let to = null;
    try { to = ['GET', 'HEAD'].includes(String(req.method || 'GET').toUpperCase()) ? cleanLocation(query) : null; } catch { to = null; }
    const t0 = Date.now();
    let pending = null;
    if (process.env.SITE_METRICS !== '0' && !off && typeof store === 'function') {
      try {
        const end = res.end;
        res.end = function patchedEnd(chunk, ...rest) {
          res.end = end; // once
          const send = () => end.call(res, chunk, ...rest);
          try {
            let bytes = 0;
            try { bytes = chunk == null || typeof chunk === 'function' ? 0 : Buffer.byteLength(chunk); } catch { bytes = 0; }
            const row = renderRow({ query, headers: req.headers || {}, status: res.statusCode, ms: Date.now() - t0, bytes });
            let timer;
            const write = Promise.resolve().then(() => store().insertRender(row)).catch((e) => { if (missingTable(e)) off = true; });
            const wait = new Promise((r) => { timer = setTimeout(r, maxWaitMs); });
            pending = Promise.race([write, wait]).then(() => { clearTimeout(timer); send(); }, () => { clearTimeout(timer); send(); });
          } catch { send(); }
          return res;
        };
      } catch { /* a response object that cannot be patched is sent unrecorded */ }
    }
    try {
      if (to) {
        res.statusCode = 302;
        res.setHeader('Location', to);
        res.setHeader('Cache-Control', 'no-store'); // each arrival by a tagged link is counted; it costs one function run and no page read
        res.setHeader('X-Robots-Tag', 'noindex, nofollow');
        res.end('');
      } else await render(req, res);
    } finally { if (pending) await pending; }
  };
}

const fmtN = (n) => Number(n).toLocaleString('en-US');
const p95 = (xs) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.ceil(s.length * 0.95) - 1)]; };
const tally = (rows, key) => { const m = new Map(); for (const r of rows) m.set(r[key] ?? '—', (m.get(r[key] ?? '—') || 0) + 1); return [...m].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))); };
const top = (pairs, n) => pairs.slice(0, n).map(([k, v]) => `${k} ${fmtN(v)}`).join(' · ') + (pairs.length > n ? ` · ${pairs.length - n} more ${fmtN(pairs.slice(n).reduce((a, [, v]) => a + v, 0))}` : '');

/** One day's rows as figures: { built, redirects, human, bot, views, links, referrers, countries, busiest, p95_ms, slowest, bytes }. Pure. */
export function summarize(rows = []) {
  const built = rows.filter((r) => !isRedirect(r));
  const redirects = rows.filter(isRedirect);
  const hours = tally(built.map((r) => ({ h: String(r.at).slice(11, 13) })), 'h');
  const byView = new Map();
  for (const r of built) { const k = r.format === 'html' ? r.view : `${r.view}.${r.format}`; if (!byView.has(k)) byView.set(k, []); byView.get(k).push(r.ms); }
  const slow = [...byView].filter(([, ms]) => ms.length >= 3).map(([k, ms]) => [k, p95(ms)]).sort((a, b) => b[1] - a[1])[0] || null;
  return {
    built: built.length, redirects: redirects.length,
    links: tally(redirects.filter((r) => r.agent === 'human').map((r) => ({ k: `${r.referrer === 'none' || r.referrer === 'other' ? 'untagged' : r.referrer} → ${r.view}` })), 'k'),
    human: built.filter((r) => r.agent === 'human').length, bot: built.filter((r) => r.agent !== 'human').length,
    views: [...byView].map(([k, ms]) => [k, ms.length]).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
    referrers: tally(rows.filter((r) => r.referrer !== 'none' && r.referrer !== 'self'), 'referrer'),
    countries: tally(built.filter((r) => r.country), 'country'),
    busiest: hours[0] ? { hour: hours[0][0], built: hours[0][1] } : null,
    p95_ms: p95(built.map((r) => r.ms)), slowest: slow ? { view: slow[0], p95_ms: slow[1] } : null,
    bytes: built.reduce((a, r) => a + (r.bytes || 0), 0),
  };
}

export const KEEP_DAYS = 90;
export const READ_LIMIT = 20_000;
const secs = (ms) => `${(ms / 1000).toFixed(1)} s`;
const size = (b) => (b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.round(b / 1e3)} KB`);

/**
 * The daily message: yesterday (UTC) in figures, the six days before it as counts, and rows past
 * KEEP_DAYS deleted. Called once a day by the self-check cron. With the table missing it says which
 * migration to apply. Never throws. Returns { day, built } or { skipped }.
 */
export async function siteLoadDigest(store, { now = Date.now() } = {}) {
  if (process.env.SITE_METRICS === '0') return { skipped: 'off' };
  const DAY = 86_400_000;
  const start = Date.parse(new Date(now).toISOString().slice(0, 10)) - DAY;
  const day = new Date(start).toISOString().slice(0, 10);
  try {
    const rows = await store.listRenders({ since: new Date(start).toISOString(), until: new Date(start + DAY).toISOString(), limit: READ_LIMIT });
    const s = summarize(rows);
    const week = [];
    for (let i = 6; i >= 1; i--) week.push(await store.countRenders({ since: new Date(start - i * DAY).toISOString(), until: new Date(start - (i - 1) * DAY).toISOString() }));
    const lines = [`Cutsign ◔ site load ${day} UTC: ${fmtN(s.built)}${rows.length >= READ_LIMIT ? '+' : ''} pages built (${fmtN(s.human)} for people, ${fmtN(s.bot)} for programs)${s.redirects ? `, ${fmtN(s.redirects)} arrivals by a tagged link` : ''}. Views served from the edge cache are not counted.`];
    if (s.links.length) lines.push(`• tagged links (people): ${top(s.links, 6)}`);
    if (s.built) {
      lines.push(`• pages: ${top(s.views, 7)}`);
      if (s.referrers.length) lines.push(`• arriving from: ${top(s.referrers, 6)}`);
      if (s.countries.length) lines.push(`• countries: ${top(s.countries, 6)}`);
      lines.push(`• busiest hour ${s.busiest.hour}:00Z: ${fmtN(s.busiest.built)} built · 95% of pages within ${secs(s.p95_ms)}${s.slowest ? ` · slowest ${s.slowest.view} (${secs(s.slowest.p95_ms)})` : ''} · ${size(s.bytes)} built`);
    }
    lines.push(`• the six days before: ${week.map(fmtN).join(', ')}`);
    await postDiscord(lines.join('\n'));
    try { await store.pruneRenders(new Date(now - KEEP_DAYS * DAY).toISOString()); } catch { /* next day */ }
    return { day, built: s.built };
  } catch (e) {
    if (missingTable(e)) { await postDiscord('Cutsign ◔ site load is not recorded yet: apply supabase/migrations/0009_site_renders.sql in the Supabase SQL editor.'); return { skipped: 'table missing' }; }
    return { skipped: String(e?.message || e).slice(0, 160) };
  }
}
