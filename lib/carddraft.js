// AI-generated verdict-card drafts shaped on the DAIR model (Joshua Wright, Dynamic Incident
// Response: Detect, Verify and Triage, the Scope/Contain/Eradicate/Recover loop, Debrief). One
// Opus call assembles a draft from a story thread's stored summaries, behaviors, published guidance,
// evidence samples, IoCs and sources; when the thread's evidence changes, the draft is revised from
// the prior version with a change list. Drafts are scrubbed with the repo's hygiene rules, stored
// (card_drafts) and shown at /?view=draft&id=… behind an "AI-generated, unreviewed" banner.
// Promotion to public/cards/ is a human edit.

import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { callStructured } from './llm.js';
import { lintEsql } from './lint.js';
import { coverageTable, nucleiTemplates, NUCLEI_ADVICE } from './coverage.js';
import { exposureTable } from './exposure.js';
import { expandActions, actionsTable, storedActions } from './actions.js';
import { isIcsStory } from './ics.js';

export const SYSTEM_PROMPT = readFileSync(new URL('../prompts/carddraft.system.md', import.meta.url), 'utf8');
export const DAIR_URL = 'https://dynamicincidentresponse.com/';
// appended to the system prompt for a thread the ICS / OT tag applies to (lib/ics.js): another reader,
// an `ics` block, and rules for a card about a running process. Other cards are drafted as before.
export const ICS_PROMPT = readFileSync(new URL('../prompts/carddraft.ics.md', import.meta.url), 'utf8');

// No length bounds in the schema: each one grows the grammar the API compiles from it, and the
// draft schema is wide enough that bounds tipped it over the API's size limit (a 400, no draft).
// The caps live in LIMITS and are applied after validation by trimming, which costs nothing.
const nstr = z.string().nullable();
const strs = () => z.array(z.string());
// The cap on one draft answer, thinking included. 10000 until 2026-12-22: Claude Sonnet 5.6 thinks before it
// writes (1,300 to 2,900 tokens at effort medium, measured that day) and its largest draft came to 8,112, too
// near the cap for a card with more to say. A cap is not a spend: only tokens written are billed.
export const DRAFT_MAX_TOKENS = 16000;
export const DraftSchema = z.object({
  title: z.string().describe('Headline, under 110 characters; claim outcomes only as strongly as the sources confirm'),
  verdict: z.string().describe('One or two sentences: what it is and what to do today'),
  lane: z.string().describe('Patch now | Patch | Hunt / IR | Hunt + harden | Prepare, or a short combination'),
  confidence: z.enum(['low', 'medium', 'high']),
  confidence_reason: z.string(),
  what_happened: strs().describe('Two to six bullets, each ending with its [S#] reference'),
  timeline: z.array(z.object({ date: z.string(), event: z.string(), source: nstr })),
  detect: z.array(z.object({
    name: z.string(), log_source: z.string(),
    spl: z.string().describe('One Splunk search; index=* only'),
    esql: z.string().nullable().describe('The same hunt as ES|QL: FROM logs-* with ECS field names; null only when ES|QL cannot express it'),
    hit_means: z.string(),
  })).describe('At most four hunts'),
  verify: strs().describe('How to confirm a hit is real; known benign look-alikes'),
  triage: z.object({ priority: z.enum(['P1', 'P2', 'P3']), why: z.string() }),
  scope: z.object({
    affected: strs(), only_if: strs(), not_affected_if: strs(), fixed_in: nstr,
    enumerate: strs().describe('What to enumerate to learn the full extent'),
  }),
  contain: strs().describe('Ordered; stop new harm first; say what cannot be undone'),
  eradicate: strs(),
  recover: strs(),
  reenter_when: strs().describe('Concrete triggers that send the team back to Scope'),
  debrief: strs().describe('What to record; gaps the sources leave'),
  coverage_checks: z.array(z.object({ category: z.string(), check: z.string() }))
    .describe('What the analyst should look up per product category; never a coverage claim'),
  open_questions: strs(),
  changes_since_prior: strs().describe('Empty for a first draft'),
  sources: z.array(z.object({ ref: z.string(), url: z.string(), publisher: nstr })),
});
// How far an industrial incident has gone, least to most severe. The steps from `data` on are ATT&CK
// for ICS impact techniques, so each links to its definition.
export const ICS_LADDER = [
  { key: 'access', label: 'Unauthorised access', techniques: [] },
  { key: 'data', label: 'Industrial information taken', techniques: ['T0882'] },
  { key: 'view', label: 'Loss of view', techniques: ['T0829'] },
  { key: 'control', label: 'Loss of control', techniques: ['T0827'] },
  { key: 'manipulation', label: 'Manipulation of control', techniques: ['T0831'] },
  { key: 'physical', label: 'Physical damage or safety', techniques: ['T0879', 'T0880'] },
];
const LADDER_KEYS = ['none', ...ICS_LADDER.map((s) => s.key)];
export const ICS_REACH = {
  it_only: 'business systems only; the sources state no path to the process',
  remote_access: 'the boundary: remote access, a jump host or an exposed management interface',
  control_network: 'the control network: HMIs, engineering workstations, historians, SCADA servers',
  field_devices: 'field devices: controllers, safety systems, RTUs, drives',
  unknown: 'not stated by the sources',
};
// the order an operator checks in, with the general question printed when the sources give nothing specific
export const ICS_CHECKS = [
  ['exposure', 'Exposure', 'Is the affected interface reachable from the internet, or from the business network?'],
  ['credentials', 'Credentials', 'Are default, hardcoded or shared credentials still in use on the affected devices?'],
  ['remote_access', 'Remote access', 'Which remote-access path reaches these devices, and is multi-factor authentication enforced at that chokepoint?'],
  ['manual_operation', 'Manual operation', 'Can the process run in manual, or the device be isolated, if it has to come off the network?'],
  ['patch_window', 'Patch window', 'Is there a fix, does it need an outage, and can it wait for the next maintenance window?'],
];
export const ICS_OPERATIONS_NOTE = 'Any change to a running process is decided with operations and safety engineering, not by security alone. Prefer closing the network path to changing the device.';
export const ICS_ACTIVE_CHECK_NOTE = 'This is a control-system story: do not run an active check against a live controller, safety system or field device. Use a spare or offline unit, or the vendor\'s own tool, and agree it with operations first.';
const IcsBlock = z.object({
  consequence_confirmed: z.enum(LADDER_KEYS).describe('The furthest step the sources confirm happened; none when no intrusion is reported'),
  consequence_confirmed_why: z.string(),
  consequence_possible: z.enum(LADDER_KEYS).describe('The furthest step the sources say this could reach'),
  consequence_possible_why: z.string(),
  reach: z.enum(Object.keys(ICS_REACH)),
  do_today: z.object({ exposure: nstr, credentials: nstr, remote_access: nstr, manual_operation: nstr, patch_window: nstr }),
});
/** The draft schema for an ICS / OT thread: the same card, plus the `ics` block. */
export const IcsDraftSchema = DraftSchema.extend({ ics: IcsBlock });
/** Was this coverage check made for a control-system card (it asked CISA's ICS advisories)? True for an ICS card drafted before the `ics` block existed, once it has been re-checked. */
export const isIcsCoverage = (cov) => (cov?.lanes || []).some((l) => l.id === 'cisa_ics');
/** Is this a thread the ICS card shape applies to: any of its stories carries the tag, or the draft being revised already has the block. */
export const isIcsThread = (thread = [], prior = null) => thread.some((r) => isIcsStory(r)) || !!prior?.draft?.ics;

export const MAX_DEVELOPMENTS = 4;       // developments a draft is given
export const DEVELOPMENT_CHARS = 6000;   // of each one's page text
const LIMITS = { what_happened: 6, timeline: 12, detect: 4, verify: 6, contain: 8, eradicate: 6, recover: 6, reenter_when: 6, debrief: 6, coverage_checks: 6, open_questions: 8, changes_since_prior: 10 };
const SCOPE_LIMITS = { affected: 8, only_if: 8, not_affected_if: 8, enumerate: 6 };
/** Trim every list to its cap and the title to its width (the schema no longer bounds them). */
export function capLists(draft) {
  const out = structuredClone(draft);
  for (const [k, n] of Object.entries(LIMITS)) if (Array.isArray(out[k])) out[k] = out[k].slice(0, n);
  if (out.scope) for (const [k, n] of Object.entries(SCOPE_LIMITS)) if (Array.isArray(out.scope[k])) out.scope[k] = out.scope[k].slice(0, n);
  if (typeof out.title === 'string' && out.title.length > 110) out.title = out.title.slice(0, 109).trimEnd() + '…';
  if (typeof out.lane === 'string' && out.lane.length > 40) out.lane = out.lane.slice(0, 40).trimEnd();
  if ((out.what_happened || []).length < 2) throw new Error('card draft has fewer than two what_happened bullets');
  return out;
}

const trunc = (s, n) => (String(s || '').length > n ? String(s).slice(0, n) + '…' : String(s || ''));

/** The proposer's hunts across a thread, newest story first, de-duplicated by name. */
export function threadProposals(thread) {
  const seen = new Set(); const out = [];
  for (const r of [...thread].reverse()) for (const p of r.raw_iocs?.proposed_queries || []) {
    if (!p?.name || seen.has(p.name)) continue;
    seen.add(p.name); out.push(p);
  }
  return out;
}

/** Detect entries built from proposals: the queries verbatim (they passed lint), the model's hit_means where it wrote one. */
export function detectFromProposals(hunts, modelDetect = []) {
  return hunts.slice(0, 4).map((p) => {
    const m = modelDetect.find((d) => d.name === p.name);
    return {
      name: p.name, log_source: (p.stages || []).map((s) => s.log_source_key).join(' → '), spl: p.splunk, esql: p.elastic,
      hit_means: m?.hit_means || p.hypothesis, noise_hint: p.noise_hint, confidence: p.confidence, proposal_id: p.id,
    };
  });
}

/**
 * The brief links of a story that nobody opened. A quick read fetches a story's first link only
 * (lib/pipeline.js stepFetch); a deep read rewrites the list to the pages it read.
 */
export const unreadUrls = (r) => (r && r.selected === false ? (r.source_urls || []).slice(1).filter(Boolean) : []);
/** `[S2]` taken out of every string of a draft, for sources the writer was never given (see buildDraftInput `unread`). */
export function dropRefs(value, refs = []) {
  if (!refs.length) return value;
  const re = new RegExp(`\\s*\\[(?:${refs.map((r) => String(r).replace(/[^\w]/g, '')).filter(Boolean).join('|')})\\]`, 'g');
  const walk = (v) => (typeof v === 'string' ? v.replace(re, '') : Array.isArray(v) ? v.map(walk) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v);
  return walk(value);
}

/** The user message: the thread's stored facts, numbered sources, the prior draft when revising. Nothing fetched live. */
export function buildDraftInput({ story, thread, data, score, reasons, prior = null, changes = [], card = null, developments = [] }) {
  const sources = []; const refOf = new Map();
  const ref = (url, publisher) => {
    if (!url) return null;
    if (!refOf.has(url)) { refOf.set(url, `S${sources.length + 1}`); sources.push({ ref: refOf.get(url), url, publisher: publisher || null }); }
    return refOf.get(url);
  };
  for (const r of thread) for (const s of r.sources || []) ref(s.url, s.publisher);
  for (const r of thread) for (const u of r.source_urls || []) ref(u, null);
  for (const g of story.guidance || []) ref(g.url, null);
  // after everything else, so the numbers a prior draft cites keep pointing at the same pages
  const devs = (developments || []).filter((x) => x && x.url).slice(0, MAX_DEVELOPMENTS);
  for (const x of devs) ref(x.url, x.publisher || null);
  // A link nobody opened is listed, marked, and cited for nothing (2026-12-08: a card built from one
  // article cited the brief's second link, unread, for "no vendor statement"; that link quoted the
  // vendor's bulletin). It stops being unread once a development brought its text, and a prior
  // draft that lists it unmarked keeps it so.
  const readSince = new Set([...devs.map((x) => x.url), ...((prior?.draft?.sources || []).filter((x) => x && !x.unread).map((x) => x.url))]);
  const unread = new Set(thread.flatMap(unreadUrls).filter((u) => !readSince.has(u)));
  for (const x of sources) if (unread.has(x.url)) x.unread = true;

  const lines = [];
  lines.push(`<context>Brief date ${data.date}. Hype score ${score}: ${reasons.join('; ')}. The thread below is oldest first; the last story is today's.</context>`);
  if (card) {
    // a hand-written verdict card exists; this draft is the re-issue candidate that folds in what moved
    lines.push(`<existing_card slug="${card.slug}" as_of="${card.date}">A published verdict card exists (${card.title}; lane ${card.lane}). Its summary: ${trunc(card.summary, 600)}. Developments after its as-of date are listed in <changes>; write the full revised draft and put what the card must fold in into changes_since_prior.</existing_card>`);
  }
  if (prior || card) {
    if (prior) lines.push(`<prior_draft version="${prior.version || 1}">${trunc(JSON.stringify({ ...prior.draft, actions: undefined, subscribers_mailed: undefined }), 12000)}</prior_draft>`);
    lines.push(`<changes>${changes.length ? changes.join('; ') : 'evidence changed'}</changes>`);
  }
  for (const r of thread) {
    const day = r.brief_date || r.day || (r === story ? data.date : String(r.created_at || '').slice(0, 10));
    lines.push(`<story date="${day}"${r === story ? ' today="true"' : ''}>`);
    lines.push(`title: ${r.title}`);
    if (r.summary) lines.push(`summary: ${trunc(r.summary, 1200)}`);
    if (r.priority) lines.push(`priority: P${r.priority}${r.priority_reason ? ` — ${trunc(r.priority_reason, 300)}` : ''}`);
    if (r.cves?.length) lines.push(`cves: ${r.cves.join(', ')}`);
    if (r.threat_actor) lines.push(`actor: ${r.threat_actor}`);
    if (r.malware_family) lines.push(`malware: ${r.malware_family}`);
    const srcs = [...(r.sources || []).map((s) => s.url), ...(r.source_urls || [])].filter(Boolean);
    if (srcs.length) lines.push(`sources: ${[...new Set(srcs)].map((u) => `[${refOf.get(u)}] ${u}${unread.has(u) ? ' (not read)' : ''}`).join(' ')}`);
    lines.push('</story>');
  }
  // what was reported since the card was written (a watch development, a vendor advisory the CVE record
  // points to): the one-line reading the light model stored and, where it could be fetched, the page's own
  // text, so a revision is written from what the source says and not from the news that something changed
  if (devs.length) {
    lines.push('<developments>');
    for (const x of devs) {
      lines.push(`<development ref="${refOf.get(x.url)}"${x.day ? ` date="${x.day}"` : ''}${x.kind ? ` kind="${String(x.kind).replace(/[^\w-]/g, '')}"` : ''}>`);
      if (x.summary) lines.push(`reading: ${trunc(x.summary, 600)}`);
      if (x.excerpt) lines.push(`<source_text>${trunc(String(x.excerpt).replace(/<\/?(source_text|development|developments)>/gi, ' '), DEVELOPMENT_CHARS)}</source_text>`);
      lines.push('</development>');
    }
    lines.push('</developments>');
  }
  const ex = story.raw_iocs?.exposure;
  if (ex) lines.push(`<exposure>${trunc(JSON.stringify(ex), 1500)}</exposure>`);
  // hunts the proposer (lib/queries.js) already wrote and lint-checked for this thread: the draft's
  // Detect section is these, not a second set the draft model invents
  const hunts = threadProposals(thread);
  if (hunts.length) {
    lines.push('<proposed_hunts>');
    for (const p of hunts) lines.push(`- ${p.name} [${(p.stages || []).map((s) => s.log_source_key).join(' → ')}] ${p.confidence}: ${trunc(p.hypothesis, 300)}\n  spl: ${trunc(p.splunk, 600)}\n  noise: ${trunc(p.noise_hint, 300)}`);
    lines.push('</proposed_hunts>');
  }
  const behs = story.behaviors || [];
  if (behs.length) {
    lines.push('<behaviors>');
    for (const b of behs) lines.push(`- ${b.attack_technique || ''} ${b.pattern_kind}: parent=${b.parent || '?'} children=${(b.children || []).join(',')} log_source=${b.log_source || '?'} ${b.vendor_stated ? 'vendor-stated' : 'inferred'}${b.source_quote_ref ? ` (${trunc(b.source_quote_ref, 160)})` : ''}`);
    lines.push('</behaviors>');
  }
  const guid = story.guidance || [];
  if (guid.length) {
    lines.push('<published_guidance>');
    for (const g of guid) lines.push(`[${refOf.get(g.url) || '?'}]${g.publisher_tier ? ` tier ${g.publisher_tier}` : ''}${g.log_source ? ` ${g.log_source}` : ''}: ${trunc(g.raw, 1200)}`);
    lines.push('</published_guidance>');
  }
  const samples = (story.samples || []).slice(0, 12);
  if (samples.length) {
    lines.push('<evidence_samples>');
    for (const e of samples) lines.push(`- ${e.kind}${e.log_source ? ` (${e.log_source})` : ''}: ${trunc(e.raw, 400)}`);
    lines.push('</evidence_samples>');
  }
  const iocs = [...(story.newIocs || []), ...(story.repeatIocs || [])].slice(0, 60);
  if (iocs.length) lines.push(`<iocs>${iocs.map((i) => `${i.type}:${i.value_norm}`).join(' ')}</iocs>`);
  lines.push(`<sources>${sources.map((s) => `[${s.ref}] ${s.url}${s.publisher ? ` (${s.publisher})` : ''}${s.unread ? ' — NOT READ: this page was never opened and nothing in this input comes from it. Do not cite it, do not count it among the sources, and do not say what it does or does not report.' : ''}`).join('\n')}</sources>`);
  return { text: lines.join('\n'), sources };
}

// The repo's hygiene rules, applied to machine text before it is stored.
const INTERNAL_HOST = /\b[a-z0-9-]+\.(corp|internal|intranet|lan)(\.[a-z0-9-]+)+\b/gi;
const LISTS = ['what_happened', 'verify', 'contain', 'eradicate', 'recover', 'reenter_when', 'debrief', 'open_questions', 'changes_since_prior'];
const FROM_LIST = /\bFROM\s+([^|\n]+?)(\s*)(?=\||\n|$)/i;
// ES|QL reads FROM logs-* (the twin of index=*) or the proposer's FROM <key>; any concrete index or
// data-stream name becomes the wildcard, as fixSpl does on the Splunk side
const fixEsql = (s) => (s == null ? null : String(s).replace(FROM_LIST, (m, list, tail) => {
  const kept = [...new Set(list.split(',').map((x) => x.trim()).filter(Boolean).map((x) => (/^<[\w-]+>$/.test(x) || x.includes('*') ? x : 'logs-*')))];
  return `FROM ${kept.join(', ')}${tail}`;
}).replace(INTERNAL_HOST, '<host>'));
export function scrub(draft) {
  const fixSpl = (s) => String(s).replace(/\bindex\s*=\s*(?!\*)[a-z_][\w-]*/gi, 'index=*')
    .replace(/\b(sourcetype)\s*=\s*"?([a-z]+):([a-z][\w:]*)"?/gi, '$1=<$2:$3>')
    .replace(INTERNAL_HOST, '<host>');
  const fixText = (s) => String(s).replace(INTERNAL_HOST, '<host>');
  const out = structuredClone(draft);
  out.detect = (out.detect || []).map((h) => ({ ...h, spl: fixSpl(h.spl), esql: fixEsql(h.esql), hit_means: fixText(h.hit_means), log_source: fixText(h.log_source) }));
  for (const k of LISTS) out[k] = (out[k] || []).map(fixText);
  if (out.scope) for (const k of ['affected', 'only_if', 'not_affected_if', 'enumerate']) out.scope[k] = (out.scope[k] || []).map(fixText);
  out.verdict = fixText(out.verdict); out.title = fixText(out.title);
  if (out.ics) {
    out.ics.consequence_confirmed_why = fixText(out.ics.consequence_confirmed_why); out.ics.consequence_possible_why = fixText(out.ics.consequence_possible_why);
    for (const [k] of ICS_CHECKS) if (out.ics.do_today?.[k] != null) out.ics.do_today[k] = fixText(out.ics.do_today[k]);
  }
  return out;
}

/**
 * The draft call for a thread: { input, messages, args } for callStructured (live) or submitStructured (batched).
 * `prior` is the draft row being revised (its version and draft JSON) and `changes` the evidence deltas.
 * A revision edits the prior draft against the change list: low effort; a first draft composes: medium.
 */
export function draftRequest({ story, thread, data, score, reasons, prior = null, changes = [], card = null, developments = [] }) {
  const input = buildDraftInput({ story, thread, data, score, reasons, prior, changes, card, developments });
  const ics = isIcsThread(thread, prior);
  return {
    input, messages: [{ role: 'user', content: input.text }],
    args: { tier: 'deep', effort: prior ? 'low' : 'medium', system: ics ? SYSTEM_PROMPT + ICS_PROMPT : SYSTEM_PROMPT, schema: ics ? IcsDraftSchema : DraftSchema, schemaName: ics ? 'card_draft_ics' : 'card_draft', maxTokens: DRAFT_MAX_TOKENS },
  };
}

/**
 * From the model's first answer (live or batched): validated against DraftSchema — one live correction turn
 * when it fails — capped, hunts from the proposer, scrubbed, sources kept to the ones offered.
 * Returns { draft, cost, model }; throws when the model cannot produce a valid draft after the correction.
 */
export async function finishDraftAnswer(req, r, { thread, prior = null, changes = [], card = null }) {
  // the schema the request was made with: an ICS thread's draft must carry its `ics` block
  const Schema = req.args?.schema || DraftSchema;
  let cost = r.cost || 0; let parsed = Schema.safeParse(r.data);
  if (!parsed.success) {
    const messages = [...req.messages, { role: 'assistant', content: r.text }, { role: 'user', content: `The draft failed validation: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}. Return the corrected object only.` }];
    r = await callStructured({ ...req.args, messages }); cost += r.cost || 0; parsed = Schema.safeParse(r.data);
    if (!parsed.success) throw new Error('card draft failed validation twice: ' + parsed.error.issues.slice(0, 3).map((i) => i.path.join('.')).join(', '));
  }
  const input = req.input;
  const capped = capLists(parsed.data);
  // the proposer's hunts are the Detect section whenever the thread has them: lint-clean, parameterised,
  // in both dialects; the model contributes only what a hit means
  const hunts = threadProposals(thread);
  if (hunts.length) capped.detect = detectFromProposals(hunts, capped.detect);
  const draft = scrub(capped);
  // keep only sources the input actually offered (the model may not invent URLs)
  const offered = new Set(input.sources.map((s) => s.url));
  draft.sources = draft.sources.filter((s) => offered.has(s.url));
  for (const s of input.sources) if (!draft.sources.some((x) => x.url === s.url)) draft.sources.push(s);
  // a source nobody opened stays in the list, says so, and is cited nowhere
  const unread = input.sources.filter((s) => s.unread);
  if (unread.length) {
    const kept = draft.sources.map((x) => (unread.some((u) => u.url === x.url) ? { ...x, unread: true } : x));
    Object.assign(draft, dropRefs({ ...draft, sources: undefined }, unread.map((u) => u.ref)), { sources: kept });
  }
  // a first draft has nothing to be "since"; a re-issue draft's change list is what the card must fold in
  if (!prior) draft.changes_since_prior = card ? [...changes] : [];
  return { draft, cost, model: r.model };
}

/** One deep call, live, validated and scrubbed (draftRequest + finishDraftAnswer). */
export async function draftCard(opts) {
  const req = draftRequest(opts);
  return finishDraftAnswer(req, await callStructured({ ...req.args, messages: req.messages }), opts);
}

// ---- the ES|QL twin for hunts stored before the dialect existed -----------------------------------
// A draft written before 2026-11-04 stores each hunt with `spl` only: the key `esql` is absent. (null
// is different: the model said the hunt has no ES|QL twin.) Such a card gets its twins once, in
// place, from one low-effort call that translates the Splunk searches; the card's text does not
// change, so no new version is issued. A translation that fails the ES|QL lint is stored as null.

/** The hunts of a draft that have no ES|QL slot yet. */
export function huntsWithoutEsql(draft) {
  return (draft?.detect || []).filter((h) => h && typeof h.spl === 'string' && h.esql === undefined);
}

export const EsqlTwinSchema = z.object({ hunts: z.array(z.object({ name: z.string(), esql: z.string().nullable() })) });
const ESQL_TWIN_SYSTEM = `You translate Splunk hunt searches into Elastic ES|QL for a public threat-intelligence site.
For each hunt return the same hunt as one ES|QL query, or null when ES|QL cannot express it.
Rules: read FROM logs-* and never a named index or data stream; use ECS field names (host.name, process.name,
process.parent.name, process.command_line, user.name, source.ip, destination.ip, url.path, http.request.method,
file.path, dns.question.name, event.action, event.outcome); keep the hunt's time window, filters and aggregation;
use only FROM, WHERE, STATS, EVAL, KEEP, DROP, RENAME, SORT, LIMIT, DISSECT, GROK, MV_EXPAND; no literal hostnames,
IP addresses, usernames or e-mail addresses that the Splunk search does not already contain; keep the Splunk
search's <placeholders> as they are. Return every hunt by its exact name.`;

/** lintEsql with the public wildcard sources (logs-*) accepted where a proposal must use a <key>. */
export function lintPublicEsql(q) {
  const probe = String(q).replace(FROM_LIST, (m, list, tail) => `FROM ${list.split(',').map((x) => x.trim()).filter(Boolean).map((x) => (x.includes('*') ? '<logs>' : x)).join(', ')}${tail}`);
  return lintEsql(probe);
}

/**
 * Give every hunt of `draft` that lacks the ES|QL slot its twin: one call, the answers scrubbed and
 * linted (a failed one is stored as null, so the hunt is not asked again). Returns { draft, cost,
 * translated, dropped }; throws when the model does not answer in shape, so the caller retries another day.
 */
export async function backfillEsql(draft) {
  const todo = huntsWithoutEsql(draft);
  if (!todo.length) return { draft, cost: 0, translated: 0, dropped: 0 };
  const r = await callStructured({
    tier: 'deep', effort: 'low', system: ESQL_TWIN_SYSTEM, schema: EsqlTwinSchema, schemaName: 'esql_twins', maxTokens: 8000,
    messages: [{ role: 'user', content: JSON.stringify({ hunts: todo.map((h) => ({ name: h.name, log_source: h.log_source, spl: h.spl })) }) }],
  });
  const parsed = EsqlTwinSchema.safeParse(r.data);
  if (!parsed.success) throw new Error('ES|QL twins failed validation: ' + parsed.error.issues.slice(0, 3).map((i) => i.path.join('.')).join(', '));
  const byName = new Map(parsed.data.hunts.map((h) => [h.name, h.esql]));
  let translated = 0; let dropped = 0;
  const out = structuredClone(draft);
  out.detect = (out.detect || []).map((h) => {
    if (!h || typeof h.spl !== 'string' || h.esql !== undefined) return h;
    let esql = fixEsql(byName.get(h.name) ?? null);
    if (esql && !lintPublicEsql(esql).ok) { esql = null; dropped++; }
    if (esql) translated++;
    return { ...h, esql };
  });
  return { draft: out, cost: r.cost || 0, translated, dropped };
}

// ---- web rendering (api/page.js wraps this in the site chrome) ------------------------------

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeHref = (u) => (/^https?:\/\//i.test(String(u || '')) ? esc(u) : '');

/** The ICS block of a card: how far along (the ladder, with the confirmed and the possible step marked), where, and what to check today. */
function icsBlock(d, withRefs) {
  const x = d.ics;
  const label = (k) => (k === 'none' ? 'no intrusion reported' : ICS_LADDER.find((s) => s.key === k)?.label || k);
  const steps = ICS_LADDER.map((s, i) => {
    const conf = s.key === x.consequence_confirmed; const poss = s.key === x.consequence_possible;
    const style = conf ? 'border:2px solid var(--bad);font-weight:700' : poss ? 'border:2px dashed var(--acc)' : '';
    const tech = s.techniques.map((t) => `<a href="https://attack.mitre.org/techniques/${esc(t)}/">${esc(t)}</a>`).join(' ');
    return `<span class="c"${style ? ` style="${style}"` : ''}>${i + 1}. ${esc(s.label)}${tech ? ` ${tech}` : ''}${conf ? ' · confirmed' : ''}${poss && !conf ? ' · possible' : ''}${poss && conf ? ' · furthest possible' : ''}</span>`;
  });
  const checks = ICS_CHECKS.map(([k, name, general]) => `<li><b>${esc(name)}.</b> ${x.do_today?.[k] ? withRefs(x.do_today[k]) : `<span class="s">${esc(general)}</span>`}${k === 'exposure' && d.coverage?.exposure ? ' <span class="s">(Scanner queries for it are under Exposure queries below.)</span>' : ''}</li>`);
  return `<h3>How far along</h3><div>${steps.join('')}</div>`
    + `<p style="margin:8px 0 0"><b>Confirmed by the sources:</b> ${esc(label(x.consequence_confirmed))}. ${withRefs(x.consequence_confirmed_why || '')}</p>`
    + `<p style="margin:4px 0 0"><b>Could reach:</b> ${esc(label(x.consequence_possible))}. ${withRefs(x.consequence_possible_why || '')}</p>`
    + `<p class="s" style="margin:4px 0 0">Where it sits: ${esc(ICS_REACH[x.reach] || ICS_REACH.unknown)}. The steps run from least to most severe; those with an ID are ATT&amp;CK for ICS impact techniques.</p>`
    + `<h3>Check today, in this order</h3><ol>${checks.join('')}</ol><p class="s">${esc(ICS_OPERATIONS_NOTE)}</p>`;
}

/**
 * Inner HTML for one draft row ({ id, created_at, version, score, reasons, draft, status, surfaced_at, supersedes }).
 * `published`: render as the pipeline's auto-published verdict card (its banner, the automated
 * coverage table in place of the model's "what to check" list).
 */
export function draftBody(row, { published = false } = {}) {
  const d = row.draft;
  const srcLink = (ref) => { const s = (d.sources || []).find((x) => x.ref === ref); return s && safeHref(s.url) ? `<a href="${safeHref(s.url)}">${esc(ref)}</a>` : esc(ref); };
  const withRefs = (t) => esc(t).replace(/\[(S\d+)\]/g, (m, r) => `[${srcLink(r)}]`);
  const list = (arr, empty = 'None stated by the sources.') => (arr?.length ? `<ul>${arr.map((x) => `<li>${withRefs(x)}</li>`).join('')}</ul>` : `<p class="s">${esc(empty)}</p>`);
  const v = row.version || 1;
  const day = esc(String(row.created_at).slice(0, 10));
  const parts = [];
  if (published) {
    const dayOne = (row.reasons || []).some((r) => /^P1: card on day one/.test(String(r)));
    parts.push(`<div class="exec" style="border-color:var(--acc)"><b>AI-generated verdict card, published automatically by the pipeline${dayOne ? ' on day one because the brief rated the story P1' : ''}.</b> Version ${v}, as of ${day}${row.score ? `; hype score ${esc(String(row.score))}${dayOne ? ' (below the usual publish bar: early read from few sources, revised as the story develops)' : ''}` : ''}. Written by a model from the stored public sources and not reviewed by a person; re-issued in place when the evidence changes (the URL stays). The detection-coverage table below is checked automatically from public sources and re-checked daily.${row.supersedes ? ` Supersedes <a href="/?view=draft&id=${esc(row.supersedes)}">version ${v - 1}</a>.` : ''} <a href="/?view=cards">All cards</a>${(d.cves || []).length ? ` · news: ${d.cves.map((c) => `<a href="/?q=${encodeURIComponent(c)}">${esc(c)}</a>`).join(' ')}` : ''}</div>`);
  } else {
    parts.push(`<div class="exec" style="border-color:var(--bad)"><b>AI-generated draft, unreviewed.</b> Version ${v}, written by a model from the stored public sources on ${day}; hype score ${esc(String(row.score))}. It is regenerated when the evidence changes and is published as a verdict card under <code>/cards/</code> once it crosses the publish bar. Status: ${esc(row.status || 'draft')}.${row.supersedes ? ` Supersedes <a href="/?view=draft&id=${esc(row.supersedes)}">version ${v - 1}</a>.` : ''}</div>`);
  }
  parts.push(`<div class="card"><div class="chead"><h3>${esc(d.title)}</h3></div><div><span class="c">${esc(d.lane)}</span><span class="c">${esc(d.triage?.priority || '')}</span><span class="c">confidence: ${esc(d.confidence)}</span>${(row.reasons || []).map((r) => `<span class="c">${esc(r)}</span>`).join('')}</div>`
    + `<p style="margin:8px 0"><b>${withRefs(d.verdict)}</b></p><p class="s"><b>Triage:</b> ${withRefs(d.triage?.why || '')}</p><p class="s">${esc(d.confidence_reason)}</p></div>`);
  if (d.ics) parts.push(icsBlock(d, withRefs));
  if (d.changes_since_prior?.length) parts.push(`<h3>Changed since version ${v - 1}</h3>${list(d.changes_since_prior)}`);
  parts.push(`<h3>What happened</h3>${list(d.what_happened)}`);
  if (d.timeline?.length) parts.push(`<h3>Timeline</h3><table>${d.timeline.map((t) => `<tr><td>${esc(t.date)}</td><td>${withRefs(t.event)}${t.source ? ` ${srcLink(t.source)}` : ''}</td></tr>`).join('')}</table>`);
  parts.push(`<h3>Detect</h3>` + (d.detect?.length ? d.detect.map((h) => `<p class="k">${esc(h.name)} <span class="s">· ${esc(h.log_source)}${h.proposal_id ? ` · proposer hunt, ${esc(h.confidence || '')}` : ''}</span></p><div class="qs"><pre data-q="spl">${esc(h.spl)}</pre>${h.esql ? `<pre data-q="esql">${esc(h.esql)}</pre>` : ''}</div><p class="s">A hit means: ${withRefs(h.hit_means)}${h.noise_hint ? ` · Noise: ${esc(h.noise_hint)}` : ''}</p>`).join('') : '<p class="s">No hunt the sources support yet.</p>'));
  parts.push(`<h3>Verify</h3>${list(d.verify)}`);
  parts.push(`<h3>Scope</h3><p class="k">Affected</p>${list(d.scope?.affected)}<p class="k">Only if</p>${list(d.scope?.only_if)}<p class="k">Not affected if</p>${list(d.scope?.not_affected_if)}${d.scope?.fixed_in ? `<p class="s">Fixed in: ${esc(d.scope.fixed_in)}</p>` : ''}<p class="k">Enumerate</p>${list(d.scope?.enumerate)}`);
  // the same steps as data, once a sweep has classified them (lib/actions.js); a draft has none
  parts.push(`<h3>Contain</h3>${list(d.contain)}${published ? actionsTable(expandActions(row.promoted_slug || '', storedActions(d), d.enrich)) : ''}`);
  parts.push(`<h3>Eradicate</h3>${list(d.eradicate)}`);
  parts.push(`<h3>Recover</h3>${list(d.recover)}`);
  parts.push(`<h3>Re-enter the loop when</h3>${list(d.reenter_when)}`);
  parts.push(`<h3>Debrief</h3>${list(d.debrief)}`);
  if (d.coverage) {
    const tpl = nucleiTemplates(d.coverage);
    if (tpl.length) parts.push(`<h3>Check your own hosts</h3><p class="s">A public Nuclei template exists for ${tpl.map((t) => `<a href="${esc(t.url)}">${esc(t.cve)}</a>`).join(', ')}. ${esc(NUCLEI_ADVICE)}</p>`
      + (d.ics || isIcsCoverage(d.coverage) ? `<p class="s"><b>${esc(ICS_ACTIVE_CHECK_NOTE)}</b></p>` : '')
      + `<pre>${tpl.map((t) => esc(t.command)).join('\n')}</pre>`);
    parts.push(`<h3>Detection coverage — checked automatically</h3>${coverageTable(d.coverage)}`
      + (d.coverage_checks?.length ? `<details><summary class="s">What a person would still look up (${d.coverage_checks.length})</summary><table>${d.coverage_checks.map((c) => `<tr><td>${esc(c.category)}</td><td>${esc(c.check)}</td></tr>`).join('')}</table></details>` : ''));
  } else {
    parts.push(`<h3>Detection coverage, to check</h3>${d.coverage_checks?.length ? `<table>${d.coverage_checks.map((c) => `<tr><td>${esc(c.category)}</td><td>${esc(c.check)}</td></tr>`).join('')}</table>` : '<p class="s">None listed.</p>'}<p class="s">The model never claims coverage; the automated check fills this table from public sources once it has run.</p>`);
  }
  // the external-attack-surface half the pipeline can write: generic scanner queries, scope left to the reader's own tool
  if (d.coverage?.exposure) parts.push(`<h3>Exposure queries — generated automatically</h3>${exposureTable(d.coverage.exposure)}`);
  parts.push(`<h3>Open questions</h3>${list(d.open_questions, 'None.')}`);
  parts.push(`<h3>Sources</h3><ul class="s">${(d.sources || []).map((s) => `<li>[${esc(s.ref)}] ${safeHref(s.url) ? `<a href="${safeHref(s.url)}">${esc(s.url)}</a>` : esc(s.url)}${s.publisher ? ` · ${esc(s.publisher)}` : ''}${s.unread ? ' · listed in the brief, not read when this version was written' : ''}</li>`).join('')}</ul>`);
  parts.push(`<p class="s" style="margin-top:28px">Public OSINT only. AI-generated by the pipeline; structure follows the DAIR model from <a href="${DAIR_URL}">Dynamic Incident Response</a> (Joshua Wright). ${published ? 'Published automatically; a dismissed draft unpublishes it.' : 'Published automatically once it crosses the publish bar.'}</p>`);
  return parts.join('\n');
}
