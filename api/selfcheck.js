// Daily self-check of the public contracts the site and verdict cards depend on.
//   GET /api/selfcheck    Authorization: Bearer $CRON_SECRET  (Vercel cron, see vercel.json)
//
// Today's views are coupled: verdict cards fetch /?q= and /?view=agent JSON on page load,
// the analyst collapse and jump anchor key off render.js markup, and search deep-links off
// story anchors. All of it degrades silently, so this endpoint fails loudly instead: it
// fetches production's own pages, validates each contract, and posts to Discord on any miss.

import { authorized } from '../lib/auth.js';
import { postDiscord } from '../lib/discord.js';
import { CARDS, archiveCandidates, PUBLISHED_MAX, ARCHIVE_QUIET_DAYS } from '../lib/cards.js';
import { DIGEST_ROW, MIGRATION } from '../lib/cardchecks.js';
import { supabaseStore } from '../lib/db.js';
import { siteLoadDigest } from '../lib/sitelog.js';

const BASE = process.env.SELFCHECK_BASE || 'https://cutsign.vercel.app';

async function get(path) {
  const r = await fetch(BASE + path, { headers: { 'Cache-Control': 'no-cache' } });
  return { status: r.status, text: await r.text() };
}

export default async function handler(req, res) {
  if (!authorized(req)) { res.statusCode = 401; return res.json({ ok: false, error: 'unauthorized' }); }
  const failures = [];
  const check = (cond, label) => { if (!cond) failures.push(label); };

  try {
    // root = CISO view; analyst day page renders with story anchors (search deep links + jump anchor depend on them)
    const root = await get('/');
    check(root.status === 200 && root.text.includes('<span>CISO</span>'), 'GET / -> ' + root.status + ' (expected CISO view)');
    const home = await get('/?view=analyst');
    check(home.status === 200, 'GET /?view=analyst -> ' + home.status);
    check(/<h1>20\d\d-\d\d-\d\d/.test(home.text), '/ missing day <h1>');
    check(home.text.includes('id="s-'), '/ missing story anchors (search deep links broken)');

    // agent JSON: the contract the cards' live-guidance fetch depends on
    const agent = await get('/?view=agent&format=json');
    check(agent.status === 200, 'agent json -> ' + agent.status);
    try {
      const a = JSON.parse(agent.text);
      const s = (a.stories || [])[0] || {};
      check(typeof s.id === 'string' && !!s.brief_date, 'agent json: stories missing id/brief_date');
      check('verdict_card' in s, 'agent json: stories missing verdict_card');
      check(Array.isArray(s.detection_guidance), 'agent json: stories missing detection_guidance[]');
    } catch { failures.push('agent json: not parseable'); }

    // search JSON: the contract the cards' staleness strip + guidance day-list depend on
    const q = await get('/?q=cve&format=json');
    try {
      const sj = JSON.parse(q.text);
      check(sj.kind === 'cutsign.search', 'search json: wrong kind');
      const st = (sj.stories || [])[0];
      check(!st || (typeof st.id === 'string' && 'brief_date' in st), 'search json: stories missing id/brief_date');
      const io = (sj.iocs || [])[0];
      check(!io || Array.isArray(io.stories), 'search json: iocs missing stories[]');
    } catch { failures.push('search json: not parseable'); }

    // corpus JSON
    const iocs = await get('/?view=iocs&format=json');
    try { check(JSON.parse(iocs.text).kind === 'cutsign.iocs', 'iocs json: wrong kind'); }
    catch { failures.push('iocs json: not parseable'); }

    // cards: index lists every manifest slug; each card page serves with its live hooks intact
    const cardsPage = await get('/?view=cards');
    check(cardsPage.status === 200, 'cards view -> ' + cardsPage.status);
    for (const c of CARDS) {
      check(cardsPage.text.includes(`/cards/${c.slug}.html`), `cards view missing ${c.slug}`);
      const page = await get(`/cards/${c.slug}.html`);
      check(page.status === 200, `card ${c.slug} -> ${page.status}`);
      check(page.text.includes('id="pubguid"') && page.text.includes('id="since"'),
        `card ${c.slug} missing live sections (pubguid/since)`);
      check(page.text.includes('Public OSINT only'), `card ${c.slug} missing OSINT footer`);
    }
    // cards the pipeline published: listed in the cards JSON with a coverage check, served at /cards/<slug>
    try {
      const cj = JSON.parse((await get('/?view=cards&format=json')).text);
      check(cj.kind === 'cutsign.cards' && Array.isArray(cj.cards), 'cards json: wrong shape');
      // every active one, and the three most recently archived: an archived card keeps its URL, not its daily check
      const ai = (cj.cards || []).filter((x) => x.source === 'ai');
      const old = ai.filter((x) => x.status !== 'active').sort((a, b) => String(b.archived_on || '').localeCompare(String(a.archived_on || ''))).slice(0, 3);
      for (const c of [...ai.filter((x) => x.status === 'active'), ...old]) {
        const page = await get(c.url);
        check(page.status === 200, `AI card ${c.slug} -> ${page.status}`);
        check(page.text.includes('published automatically'), `AI card ${c.slug} missing its AI banner`);
        if (c.status === 'active') check(!!c.coverage?.lanes?.length, `AI card ${c.slug} has no coverage check`);
        else check(page.text.includes('Archived ' + c.archived_on), `archived AI card ${c.slug} missing its archive note`);
      }
    } catch { failures.push('cards json: not parseable'); }
  } catch (e) {
    failures.push('selfcheck crashed: ' + String(e?.message || e).slice(0, 200));
  }

  if (failures.length) await postDiscord(`Cutsign selfcheck ✖ ${failures.length} failure${failures.length === 1 ? '' : 's'}:\n` + failures.map((f) => '• ' + f).join('\n'));

  // the stale-card checks (lib/cardchecks.js) need their table: said here once a day until migration 0008 is applied
  let cardChecks = null;
  try {
    const rows = await supabaseStore().listCardChecks();
    cardChecks = { cards: rows.filter((r) => r.slug !== DIGEST_ROW).length, open_flags: rows.reduce((n, r) => n + (r.state?.flags || []).length, 0) };
  } catch (e) {
    if (/card_checks/.test(String(e?.message)) && /does not exist|could not find|schema cache/i.test(String(e?.message))) {
      cardChecks = { off: `apply ${MIGRATION}` };
      await postDiscord(`Cutsign ▣ stale-card checks are off until ${MIGRATION} is applied.`);
    } else cardChecks = { error: String(e?.message || e).slice(0, 160) };
  }

  // Mondays: nominate quiet cards for archiving (a human decides; nothing changes here)
  let candidates = []; let published = null;
  if (new Date().getUTCDay() === 1) {
    try {
      const active = CARDS.filter((c) => c.status === 'active');
      const rows = await supabaseStore().watchFacts(active.flatMap((c) => c.story_ids));
      candidates = archiveCandidates(active, rows);
      if (candidates.length) await postDiscord(`Cutsign ▣ ${candidates.length} card${candidates.length === 1 ? '' : 's'} eligible to archive (set status in lib/cards.js):\n` + candidates.map((c) => `• ${c.slug} — ${c.reason}`).join('\n'));
    } catch (e) { failures.push('archive check crashed: ' + String(e?.message || e).slice(0, 200)); }
    // and say when the active AI cards near what the site loads (lib/cards.js PUBLISHED_MAX). Quiet ones
    // archive themselves (lib/hype.js archiveQuiet), so this is the cards of about a month; past the
    // limit the oldest active ones would drop off the site and the daily check without a word
    try {
      const st = supabaseStore();
      published = (await st.listCardDrafts({ status: 'promoted', archived: false, limit: 1000, columns: 'id' }).catch(() => st.listCardDrafts({ status: 'promoted', limit: 1000, columns: 'id' }))).length;
      if (published >= PUBLISHED_MAX * 0.75) await postDiscord(`Cutsign ▣ ${published} active AI cards; the site carries the newest ${PUBLISHED_MAX}. Quiet cards archive themselves after ${ARCHIVE_QUIET_DAYS} days, so this many at once means more cards a month than the limit was set for: raise PUBLISHED_MAX in lib/cards.js before the oldest active ones drop off the Cards, Exposure and Response tabs.`);
    } catch { /* table missing: nothing published */ }
  }
  // yesterday's site load in one line (lib/sitelog.js); it never throws and never fails the check
  const siteLoad = await siteLoadDigest(supabaseStore());

  return res.json({ ok: failures.length === 0, checked: new Date().toISOString(), failures, archive_candidates: candidates, published_ai_cards: published, card_checks: cardChecks, site_load: siteLoad });
}
