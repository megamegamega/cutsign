// The ICS / OT tab (api/page.js ?view=ics): every stored story the ICS tag applies to (lib/ics.js),
// newest first, each saying why it was tagged. A filter over the same stories the day pages show:
// it adds no priority, no lane and no card of its own.

import { icsSignals } from './ics.js';
import { isIcsTechnique, normTechnique, techniqueName, ATTACK_ICS_VERSION } from './attack.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const attackUrl = (id) => `https://attack.mitre.org/techniques/${String(id).replace('.', '/')}/`;

/** rows: store.listIcsStories(). Keeps the rows the rule tags, newest brief first, then by priority. */
export function icsReport(rows = []) {
  const stories = [];
  for (const r of rows) {
    const why = icsSignals(r);
    if (!why.length) continue;
    const ics_techniques = [...new Set((r.attack_techniques || []).filter(isIcsTechnique).map(normTechnique))]
      .map((id) => ({ id, name: techniqueName(id), url: attackUrl(id) }));
    stories.push({ ...r, why, ics_techniques });
  }
  stories.sort((a, b) => String(b.brief_date || '').localeCompare(String(a.brief_date || '')) || (a.priority ?? 3) - (b.priority ?? 3)
    || String(a.title || '').localeCompare(String(b.title || '')));
  const pri = (p) => stories.filter((s) => (s.priority ?? 3) === p).length;
  return {
    stories,
    totals: { stories: stories.length, p1: pri(1), p2: pri(2), p3: pri(3), with_ics_techniques: stories.filter((s) => s.ics_techniques.length).length, candidates: rows.length },
    first: stories.length ? stories[stories.length - 1].brief_date || null : null,
    last: stories.length ? stories[0].brief_date || null : null,
    attack_ics_version: ATTACK_ICS_VERSION,
  };
}

export const ICS_NOTE = 'Stories about industrial control systems and operational technology, across every stored brief. '
  + 'The tag marks the kind of environment a story touches; it does not change a story\'s priority, and each story says why it was tagged. '
  + 'It covers only what the daily brief carried: it is not a feed of every ICS advisory.';

export function icsJson(report, { base = 'https://cutsign.vercel.app' } = {}) {
  return {
    kind: 'cutsign.ics', generated: new Date().toISOString(), note: `Public OSINT only. ${ICS_NOTE}`,
    attack_ics_version: report.attack_ics_version, totals: report.totals,
    stories: report.stories.map((s) => ({
      id: s.id, title: s.title, brief_date: s.brief_date || null, priority: s.priority ?? 3, deep_read: !!s.selected, severity: s.severity || null,
      cves: s.cves || [], threat_actor: s.threat_actor || null, malware_family: s.malware_family || null, summary: s.summary || '',
      tagged_for: s.why, attack_ics: s.ics_techniques.map(({ id, name }) => ({ id, name })),
      attack_enterprise: (s.attack_techniques || []).filter((id) => !isIcsTechnique(id)), ioc_count: s.ioc_count || 0,
      updates_story_id: s.updates_story_id || null,
      url: s.brief_date ? `${base}/?d=${encodeURIComponent(s.brief_date)}&view=analyst#s-${String(s.id).slice(0, 8)}` : null,
    })),
  };
}

/** `chipsFor(story)` supplies the page's own link chips (verdict card), so this module needs no card index. */
export function icsBody(report, { chipsFor = () => '' } = {}) {
  const t = report.totals;
  const sid = (id) => `s-${String(id).slice(0, 8)}`;
  const chip = (c) => `<span class="c">${esc(c)}</span>`;
  const parts = [`<div class="hero"><h1>ICS / OT</h1>
    <p class="sub">${t.stories} stor${t.stories === 1 ? 'y' : 'ies'}${report.first ? ` · ${esc(report.first)} to ${esc(report.last)}` : ''} · ${t.p1} P1 · ${t.p2} P2 · ${t.p3} P3 · ${t.with_ics_techniques} with ATT&amp;CK for ICS techniques</p></div>`,
  `<p class="s" style="margin:14px 0 0">${esc(ICS_NOTE)} Machine-readable: <a href="/?view=ics&amp;format=json">/?view=ics&amp;format=json</a>.</p>`];
  if (!report.stories.length) parts.push('<p class="s" style="margin-top:20px">No stored story is tagged ICS / OT yet.</p>');
  for (const s of report.stories) {
    const p = s.priority ?? 3;
    const a = sid(s.id);
    const d = s.brief_date ? encodeURIComponent(s.brief_date) : '';
    parts.push(`<div class="card" id="${a}"><div class="chead"><span class="pri p${p}">P${p}</span><h3>${esc(s.title || '(untitled)')}</h3></div>`,
      `<div>${d ? `<a class="c" href="/?d=${d}&view=analyst#${a}">brief ${esc(s.brief_date)}</a>` : ''}`
      + (d && (s.selected || p <= 2) ? `<a class="c" href="/?d=${d}&view=ciso#${a}">CISO card</a>` : '')
      + (s.ioc_count ? `<a class="c" href="/?view=iocs#${a}">IoC card (${s.ioc_count})</a>` : '')
      + chipsFor(s)
      + [s.selected ? 'deep read' : 'quick read', s.severity, s.threat_actor && `actor: ${s.threat_actor}`, s.malware_family && `malware: ${s.malware_family}`, ...(s.cves || [])].filter(Boolean).map(chip).join('')
      + '</div>',
      `<p style="margin:8px 0 0">${esc(s.summary || '')}</p>`,
      s.ics_techniques.length ? `<p class="s" style="margin:8px 0 0">ATT&amp;CK for ICS: ${s.ics_techniques.map((x) => `<a href="${esc(x.url)}">${esc(x.id)}${x.name ? ` ${esc(x.name)}` : ''}</a>`).join(' · ')}</p>` : '',
      `<p class="s" style="margin:6px 0 0">Tagged for: ${s.why.map(esc).join(', ')}</p></div>`);
  }
  return parts.filter(Boolean).join('\n');
}
