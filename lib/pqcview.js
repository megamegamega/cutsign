// The PQC tab (api/page.js ?view=pqc): every stored story the PQC tag applies to (lib/pqc.js), drawn
// as a tracker, since this topic gives a reader nothing to hunt and several things to plan for:
//   - dates ahead: every date later than its brief that a tagged story's own summary states
//   - the stories grouped by what they are (a government statement, a research claim, a platform
//     change, adversary use, analysis), each with the status its summary states (theoretical, no
//     attack established, algorithms not named): the topic is prone to overstatement
// Everything here is read from the title and summary Cutsign wrote. A filter over the same stories
// the day pages show: no priority, no lane, no card of its own, and no model call.

import { pqcSignals } from './pqc.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---- what a story is ----
export const KINDS = [
  ['guidance', 'Government statements and guidance'],
  ['research', 'Research and claims'],
  ['platform', 'Platform and vendor changes'],
  ['adversary', 'Adversary use'],
  ['analysis', 'Analysis and explainers'],
  ['other', 'Other coverage'],
];
const KIND_RULES = [
  ['analysis', /\bexplainer\b|\bopinion\b|\bvendor blog\b|\bsponsored\b|\bcontributed\b|\bcommentary\b|\banalysis (?:argues|says|finds)\b|\broundup\b/i],
  ['platform', /\bto distrust\b|\bwill (?:distrust|stop trusting|deprecate|remove|disable|block|ship|require)\b|\bdistrusts?\b|\bships?\b|\bshipping\b|\bby default\b|\bdefault(?:s)? (?:security|to|on)\b|\bends? support\b|\badds? support\b|\brolls? out\b|\bannounces\b/i],
  ['guidance', /\b(?:NSA|CISA|ONCD|NIST|NCSC|ACSC|ASD|BSI|ANSSI|ENISA|GCHQ|FBI|CSE|Feds|White House|government|agenc(?:y|ies))\b[^.]{0,120}\b(?:publish(?:es|ed)?|releas(?:es|ed)|issu(?:es|ed)|warns?|urges?|confirms?|directs?|recommends?|advis(?:es|ed|ory)|guidance|stat(?:es|ed|ement)|mandates?|requires?|sets?)\b/],
  ['research', /\bresearch\b|\bresearchers?\b|\bpapers?\b|\btheoretical\b|\battack on\b|\battacking\b|\bweakness(?:es)?\b|\bdiscover(?:y|ies|ed|s)\b|\breduces? (?:the )?cost\b|\bfinds?\b|\bfound\b|\bdemonstrat/i],
];
/** One kind per story: adversary when an actor or malware is named, else the first rule the title meets, else the first the summary meets. */
export function pqcKind(story = {}) {
  if (story.threat_actor || story.malware_family) return 'adversary';
  for (const text of [story.title || '', story.summary || '']) for (const [kind, re] of KIND_RULES) if (re.test(text)) return kind;
  return 'other';
}

// ---- the status a story's own words state ----
const STATUS = [
  ['theoretical', /\btheoretical(?:ly)?\b/i],
  ['not practical', /\bnot practical\b|\bimpractical\b|\bgalactic\b/i],
  ['no practical attack established', /\bno practical\b[^.]{0,40}\battack|\bno (?:known )?attack\b[^.]{0,30}\bestablished/i],
  ['not demonstrated', /\bnot (?:implemented|demonstrated)\b|\b(?:were|was) not factored\b|\bnot been broken\b|\bdoes not say\b[^.]{0,60}\bbroken/i],
  ['algorithms not named', /\b(?:declined to name|without (?:identifying|naming)|did not (?:name|identify)|unnamed|undisclosed)\b/i],
  ['no immediate threat stated', /\bno immediate\b|\bnot (?:present )?an immediate\b|\bdo(?:es)? not present an immediate\b/i],
  ['no attacks reported', /\bno (?:confirmed |observed |known )?(?:exploitation|attacks?|attack activity|threat activity|adversary activity|threat actor activity)\b|\bno public evidence\b/i],
];
export const pqcStatus = (story = {}) => { const text = `${story.title || ''}\n${story.summary || ''}`; return STATUS.filter(([, re]) => re.test(text)).map(([label]) => label); };

// ---- dates ahead ----
const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
const SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const MON = '(January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)\\.?';
const monthNo = (name) => { const k = String(name).toLowerCase().slice(0, 3); return MONTHS.findIndex((m) => m.startsWith(k)) + 1; };
const two = (n) => String(n).padStart(2, '0');
const validDay = (y, m, d) => m >= 1 && m <= 12 && d >= 1 && d <= new Date(Date.UTC(y, m, 0)).getUTCDate();

/** Dates a sentence states: [{ key: 'YYYY-MM-DD' | 'YYYY-MM' | 'YYYY', precision }]. A year alone counts only after a word that makes it a date ("by 2030"). */
export function datesIn(sentence) {
  let s = String(sentence || '');
  const out = [];
  const take = (re, read) => { s = s.replace(re, (...m) => { const d = read(m); if (d) out.push(d); return d ? ' '.repeat(m[0].length) : m[0]; }); };
  take(/\b(20\d\d)-(\d\d)-(\d\d)\b/g, ([, y, m, d]) => (validDay(+y, +m, +d) ? { key: `${y}-${m}-${d}`, precision: 'day' } : null));
  take(new RegExp(`\\b${MON} (\\d{1,2})(?:st|nd|rd|th)?,? (20\\d\\d)\\b`, 'g'), ([, mo, d, y]) => (validDay(+y, monthNo(mo), +d) ? { key: `${y}-${two(monthNo(mo))}-${two(d)}`, precision: 'day' } : null));
  take(new RegExp(`\\b(\\d{1,2})(?:st|nd|rd|th)? ${MON},? (20\\d\\d)\\b`, 'g'), ([, d, mo, y]) => (validDay(+y, monthNo(mo), +d) ? { key: `${y}-${two(monthNo(mo))}-${two(d)}`, precision: 'day' } : null));
  take(new RegExp(`\\b${MON} (20\\d\\d)\\b`, 'g'), ([, mo, y]) => ({ key: `${y}-${two(monthNo(mo))}`, precision: 'month' }));
  take(/\b(?:by|in|from|until|before|after|through|during|starting(?: in)?|(?:the )?end of|early|mid|late|expected|planned for|GA)[ -](20\d\d)\b/gi, ([, y]) => ({ key: y, precision: 'year' }));
  return out;
}
const sentences = (text) => String(text || '').split(/(?<=[.!?])\s+(?=[A-Z"'(\d])/).map((x) => x.trim()).filter(Boolean);
const whenText = (key) => { const [y, m, d] = key.split('-'); return d ? `${Number(d)} ${SHORT[m - 1]} ${y}` : m ? `${SHORT[m - 1]} ${y}` : y; };
// the last day the stated period covers: a month or a year has not passed until it is over
const lastDay = (key) => { const [y, m, d] = key.split('-').map(Number); return d ? key : m ? `${y}-${two(m)}-${two(new Date(Date.UTC(y, m, 0)).getUTCDate())}` : `${y}-12-31`; };

/**
 * Every date later than its brief that a tagged story states, soonest first. A date two stories state
 * is one row, worded by the newer brief; a month a story states joins a day in that month another
 * story states. `passed` says the date is behind `now`.
 */
export function pqcDeadlines(stories = [], { now = Date.now() } = {}) {
  const today = new Date(now).toISOString().slice(0, 10);
  const rows = new Map();
  for (const s of stories) {
    const brief = String(s.brief_date || '').slice(0, 10);
    if (!brief) continue;
    for (const [i, sentence] of [s.title || '', ...sentences(s.summary)].entries()) {
      const headline = i === 0; // a title states the date among other clauses; a sentence of the summary says it better
      for (const d of datesIn(sentence)) {
        if (lastDay(d.key).slice(0, d.key.length) <= brief.slice(0, d.key.length)) continue; // not ahead of the brief that states it
        if (!rows.has(d.key)) rows.set(d.key, { date: d.key, precision: d.precision, when: whenText(d.key), what: sentence, from: brief, headline, stories: [] });
        const row = rows.get(d.key);
        if (brief > row.from || (brief === row.from && row.headline && !headline)) { row.what = sentence; row.from = brief; row.headline = headline; }
        if (!row.stories.some((x) => x.id === s.id)) row.stories.push({ id: s.id, title: s.title, brief_date: brief });
      }
    }
  }
  const days = [...rows.values()].filter((r) => r.precision === 'day');
  for (const r of [...rows.values()].filter((x) => x.precision === 'month')) {
    const day = days.find((d) => d.date.startsWith(r.date));
    if (!day) continue;
    for (const st of r.stories) if (!day.stories.some((x) => x.id === st.id)) day.stories.push(st);
    rows.delete(r.date);
  }
  return [...rows.values()].map(({ from, headline, ...r }) => ({ ...r, what: r.what.length > 280 ? `${r.what.slice(0, 277).trimEnd()}…` : r.what, passed: lastDay(r.date) < today,
    stories: r.stories.sort((a, b) => b.brief_date.localeCompare(a.brief_date)) }))
    .sort((a, b) => a.date.padEnd(10, '-99').localeCompare(b.date.padEnd(10, '-99')));
}

/** rows: store.listPqcStories(). Keeps the rows the rule tags, newest brief first, then by priority. */
export function pqcReport(rows = [], { now = Date.now() } = {}) {
  const stories = [];
  for (const r of rows) {
    const why = pqcSignals(r);
    if (!why.length) continue;
    stories.push({ ...r, why, kind: pqcKind(r), status: pqcStatus(r) });
  }
  stories.sort((a, b) => String(b.brief_date || '').localeCompare(String(a.brief_date || '')) || (a.priority ?? 3) - (b.priority ?? 3)
    || String(a.title || '').localeCompare(String(b.title || '')));
  const kinds = Object.fromEntries(KINDS.map(([k]) => [k, stories.filter((s) => s.kind === k).length]));
  const deadlines = pqcDeadlines(stories, { now });
  return {
    stories, deadlines,
    totals: { stories: stories.length, ...kinds, dates_ahead: deadlines.filter((d) => !d.passed).length, candidates: rows.length },
    first: stories.length ? stories[stories.length - 1].brief_date || null : null,
    last: stories.length ? stories[0].brief_date || null : null,
  };
}

export const PQC_NOTE = 'Stories about the move to post-quantum cryptography, and about weaknesses, deprecations and dates for the public-key algorithms in use today, across every stored brief. '
  + 'The tag marks what a story is about; it does not change a story\'s priority, and each story says why it was tagged and what its sources state about how real the risk is. '
  + 'Dates are the ones the stories themselves state. It covers only what the daily brief carried: it is not a register of every standards deadline.';

const storyUrl = (base, s) => (s.brief_date ? `${base}/?d=${encodeURIComponent(s.brief_date)}&view=analyst#s-${String(s.id).slice(0, 8)}` : null);

export function pqcJson(report, { base = 'https://cutsign.vercel.app' } = {}) {
  return {
    kind: 'cutsign.pqc', generated: new Date().toISOString(), note: `Public OSINT only. ${PQC_NOTE}`, totals: report.totals,
    kinds: Object.fromEntries(KINDS),
    dates: report.deadlines.map((d) => ({ date: d.date, precision: d.precision, passed: d.passed, stated: d.what, stories: d.stories.map((s) => ({ id: s.id, title: s.title, brief_date: s.brief_date, url: storyUrl(base, s) })) })),
    stories: report.stories.map((s) => ({
      id: s.id, title: s.title, brief_date: s.brief_date || null, priority: s.priority ?? 3, deep_read: !!s.selected, kind: s.kind, status: s.status, tagged_for: s.why,
      cves: s.cves || [], threat_actor: s.threat_actor || null, malware_family: s.malware_family || null, summary: s.summary || '',
      updates_story_id: s.updates_story_id || null, url: storyUrl(base, s),
    })),
  };
}

/** `chipsFor(story)` supplies the page's own link chips (verdict card), so this module needs no card index. */
export function pqcBody(report, { chipsFor = () => '' } = {}) {
  const t = report.totals;
  const sid = (id) => `s-${String(id).slice(0, 8)}`;
  const chip = (c) => `<span class="c">${esc(c)}</span>`;
  const link = (s) => (s.brief_date ? `<a href="/?d=${encodeURIComponent(s.brief_date)}&view=analyst#${sid(s.id)}">brief ${esc(s.brief_date)}</a>` : esc(s.title || ''));
  const parts = [`<div class="hero"><h1>PQC · the cryptography transition</h1>
    <p class="sub">${t.stories} stor${t.stories === 1 ? 'y' : 'ies'}${report.first ? ` · ${esc(report.first)} to ${esc(report.last)}` : ''} · ${t.dates_ahead} date${t.dates_ahead === 1 ? '' : 's'} ahead · ${t.guidance} government · ${t.research} research · ${t.platform} platform</p></div>`,
  `<p class="s" style="margin:14px 0 0">${esc(PQC_NOTE)} Machine-readable: <a href="/?view=pqc&amp;format=json">/?view=pqc&amp;format=json</a>.</p>`];
  if (!report.stories.length) { parts.push('<p class="s" style="margin-top:20px">No stored story is tagged PQC yet.</p>'); return parts.join('\n'); }

  const ahead = report.deadlines.filter((d) => !d.passed); const behind = report.deadlines.filter((d) => d.passed);
  const dateRows = (list) => list.map((d) => `<tr><td class="v" style="white-space:nowrap;word-break:normal">${esc(d.when)}</td><td>${esc(d.what)}<br><span class="s">${d.stories.map(link).join(' · ')}</span></td></tr>`).join('');
  parts.push('<h2 style="font-size:16px;margin:26px 0 4px">Dates ahead</h2>',
    ahead.length ? `<div class="card"><table>${dateRows(ahead)}</table></div>` : '<p class="s">No tagged story states a date that is still ahead.</p>');
  if (behind.length) parts.push(`<details><summary class="s">Dates that have passed (${behind.length})</summary><div class="card"><table>${dateRows(behind)}</table></div></details>`);

  for (const [kind, label] of KINDS) {
    const list = report.stories.filter((s) => s.kind === kind);
    if (!list.length) continue;
    parts.push(`<h2 style="font-size:16px;margin:26px 0 0">${esc(label)} <span class="s">(${list.length})</span></h2>`);
    for (const s of list) {
      const p = s.priority ?? 3;
      const a = sid(s.id);
      const d = s.brief_date ? encodeURIComponent(s.brief_date) : '';
      parts.push(`<div class="card" id="${a}"><div class="chead"><span class="pri p${p}">P${p}</span><h3>${esc(s.title || '(untitled)')}</h3></div>`,
        `<div>${d ? `<a class="c" href="/?d=${d}&view=analyst#${a}">brief ${esc(s.brief_date)}</a>` : ''}`
        + (d && (s.selected || p <= 2) ? `<a class="c" href="/?d=${d}&view=ciso#${a}">CISO card</a>` : '')
        + chipsFor(s)
        + [...s.status, s.threat_actor && `actor: ${s.threat_actor}`, s.malware_family && `malware: ${s.malware_family}`, ...(s.cves || [])].filter(Boolean).map(chip).join('')
        + '</div>',
        `<p style="margin:8px 0 0">${esc(s.summary || '')}</p>`,
        `<p class="s" style="margin:6px 0 0">Tagged for: ${s.why.map(esc).join(', ')}</p></div>`);
    }
  }
  return parts.filter(Boolean).join('\n');
}
