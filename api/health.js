// Liveness + config check. Reports which env vars are present (names only, never values).

const BASE = ['CRON_SECRET', 'SUPABASE_URL', 'SUPABASE_SERVICE_KEY', 'EMAIL_API_KEY', 'EMAIL_FROM', 'EMAIL_TO', 'BRIEF_SENDER_ALLOWLIST', 'DISCORD_WEBHOOK_URL', 'ANTHROPIC_API_KEY'];
const BY_SOURCE = { resend: ['BRIEF_INBOUND_ADDRESS'], gmail: ['GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_REFRESH_TOKEN'] };

// Optional tables (added by later migrations); reported as ok | missing so an unapplied migration
// is visible without database access. Never fails the health check.
const OPTIONAL_TABLES = ['watches', 'card_drafts', 'card_subscribers', 'llm_jobs', 'site_renders'];

export default async function handler(req, res) {
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('Cache-Control', 'no-store');
  const source = process.env.INBOUND_SOURCE === 'gmail' ? 'gmail' : 'resend';
  const missing = [...BASE, ...BY_SOURCE[source]].filter((k) => !process.env[k]);
  const tables = {};
  let lastWatchTick = null; // when the watch tick last read a watch (once a day since 2026-11-12): the one liveness signal readable without logs
  let lastMail = null;
  try {
    const { createClient } = await import('@supabase/supabase-js');
    const sb = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
    for (const t of OPTIONAL_TABLES) {
      // a real GET of one id, not a HEAD: a HEAD answer carries no body, so a missing table's error is lost and the probe said "ok"
      const { error } = await sb.from(t).select('id').limit(1);
      tables[t] = !error ? 'ok' : /does not exist|could not find|schema cache/i.test(error.message) ? 'missing' : 'error';
    }
    if (tables.watches === 'ok') {
      const { data } = await sb.from('watches').select('last_checked_at').not('last_checked_at', 'is', null).order('last_checked_at', { ascending: false }).limit(1);
      lastWatchTick = data?.[0]?.last_checked_at || null;
    }
    // the newest inbound mail as the pipeline classified it (when, what became of it; never who sent it or what it said)
    const { data: mail } = await sb.from('briefs').select('received_at,status,status_reason').order('received_at', { ascending: false }).limit(1);
    if (mail?.[0]) lastMail = { received_at: mail[0].received_at, status: mail[0].status, reason: mail[0].status_reason || null };
  } catch { for (const t of OPTIONAL_TABLES) tables[t] = 'unknown'; }
  // optional integrations, verified live: GitHub code search for the coverage check (lib/coverage.js).
  // The probe is a code search itself (one tiny query against a public rule repository), because any
  // token passes the rate-limit endpoint while a fine-grained one is refused by code search (HTTP 422).
  // Says whether the token set is usable, never what it is.
  let github = 'unset';
  if (process.env.GITHUB_TOKEN) {
    try {
      const r = await fetch('https://api.github.com/search/code?q=' + encodeURIComponent('sigma repo:SigmaHQ/sigma') + '&per_page=1', { headers: { Authorization: `Bearer ${process.env.GITHUB_TOKEN}`, Accept: 'application/vnd.github+json', 'User-Agent': 'cutsign-health' }, signal: AbortSignal.timeout(8000) });
      github = r.status === 200 ? 'ok' : r.status === 401 ? 'unauthorized' : r.status === 422 ? 'no code search (fine-grained token? use a classic token)' : r.status === 403 || r.status === 429 ? 'rate limited (token accepted)' : `http ${r.status}`;
    } catch { github = 'unreachable'; }
  }
  // Shodan, for the exposure-query counts (lib/shodan.js): the key's own account record. Reports the
  // plan name and credits left (neither is a secret), never the key.
  let shodan = 'unset';
  if (process.env.SHODAN_API_KEY) {
    try {
      const r = await fetch(`https://api.shodan.io/api-info?key=${encodeURIComponent(process.env.SHODAN_API_KEY)}`, { headers: { Accept: 'application/json', 'User-Agent': 'cutsign-health' }, signal: AbortSignal.timeout(8000) });
      if (r.status === 200) {
        const j = await r.json().catch(() => ({}));
        // whether the plan's vuln: filter answers, learned the way lib/shodan.js does: a count of a CVE tagged for a decade
        let vuln = 'unknown';
        try {
          const p = await fetch(`https://api.shodan.io/shodan/host/count?key=${encodeURIComponent(process.env.SHODAN_API_KEY)}&query=${encodeURIComponent('vuln:CVE-2014-0160')}`, { headers: { Accept: 'application/json', 'User-Agent': 'cutsign-health' }, signal: AbortSignal.timeout(8000) });
          if (p.status === 200) vuln = (Number((await p.json().catch(() => ({}))).total) || 0) > 0 ? 'on' : 'off (not in this plan; its zeros are marked unconfirmed)';
        } catch { /* stays unknown */ }
        shodan = `ok (plan ${j.plan || '?'}, ${j.query_credits ?? '?'} query credits left; counts spend none; vuln: filter ${vuln})`;
      }
      else shodan = r.status === 401 ? 'unauthorized (key not accepted)' : r.status === 429 ? 'rate limited (key accepted)' : `http ${r.status}`;
    } catch { shodan = 'unreachable'; }
  }
  const optional = { github, shodan, card_autopublish: process.env.CARD_AUTOPUBLISH === '0' ? 'off' : 'on' };
  return res.json({ ok: true, service: 'cutsign', version: 'v0', inbound: source, paused: process.env.PAUSED === '1', missing_env: missing, tables, last_watch_tick: lastWatchTick, last_mail: lastMail, optional });
}
