// Claude calls with structured output, cost accounting, and record/replay for offline tests.
//
//   LLM_MODE=live    call the API (default in production)
//   LLM_MODE=record  call the API and save each response to fixtures/llm/<key>.json
//   LLM_MODE=replay  never touch the network; load fixtures/llm/<key>.json or fail loudly
//
// The key is a hash of (model, system, user, schema name), so a prompt edit invalidates recordings
// on purpose — re-record after tuning the prompt.

import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import Anthropic from '@anthropic-ai/sdk';
import { zodOutputFormat } from '@anthropic-ai/sdk/helpers/zod';
import * as z from 'zod/v4';
import { postDiscord } from './discord.js';

// deep: the exploited/TTP stories most likely to carry huntable behavior. light: everything else.
// propose: the hunt-query proposer (lib/queries.js), 2–4 calls a day on the deep-read P1/P2 stories;
// it falls back to `deep` when month-to-date spend passes 80% of the cap. It ran on Claude Fable 5.1
// until 2026-11-04 (about $0.90 a day at effort high); the proposals are lint-gated either way, and
// Opus 5.5 was already the fallback, so it became the default (LLM_MODEL_PROPOSE=claude-fable-5-1 restores it).
// 2026-11-12, cost cut: deep and propose default to Claude Sonnet 5.5, half Opus 5.5's price per token.
// The outputs are gated the same either way (schema, lint, card validators). LLM_MODEL_DEEP and
// LLM_MODEL_PROPOSE=claude-opus-5-5 restore Opus without a deploy of code.
// 2026-12-22: deep and propose default to Claude Sonnet 5.6 (out 2026-12-21 at Sonnet 5.5's prices), efforts
// unchanged. Measured that day on one saved brief, the same requests on both models: every answer valid, no
// schema stop, but about 58% more spend per brief ($1.09 against $0.69), because 5.6 always thinks, thinks two
// to three times as much at the same effort, and writes longer answers (about 60% more extracted rows). Its
// thinking is output, so the output caps were raised where an answer came near one (lib/queries.js,
// lib/carddraft.js). LLM_MODEL_DEEP / LLM_MODEL_PROPOSE=claude-sonnet-5-5 put a tier back without a deploy of
// code (Vercel reads a changed variable at the next deployment); claude-opus-5-6 is priced below too.
export const MODELS = {
  deep: () => process.env.LLM_MODEL_DEEP || 'claude-sonnet-5-6',
  light: () => process.env.LLM_MODEL_LIGHT || 'claude-haiku-5-5',
  propose: () => process.env.LLM_MODEL_PROPOSE || 'claude-sonnet-5-6',
};

// $ per million tokens: [input, output, cache read, cache write (5-min)]
// Source: platform.claude.com/docs/en/about-claude/pricing, read 2026-12-21 (Opus 5.6 and Sonnet 5.6 added at
// their predecessors' prices; the Sonnet cache read corrected from 0.2: both Sonnets read at 0.05x input).
export const PRICES = {
  'claude-fable-5-1': [10, 50, 0.25, 12.5],
  'claude-opus-5-6': [4, 20, 0.2, 5],
  'claude-opus-5-5': [4, 20, 0.2, 5],
  'claude-sonnet-5-6': [2, 10, 0.1, 2.5],
  'claude-sonnet-5-5': [2, 10, 0.1, 2.5],
  'claude-haiku-5-5': [0.1, 0.5, 0.01, 0.125],
};

/** Dollars for one answer's usage; the Batches API bills every token at half the list price. */
export function costOf(model, u = {}, { batch = false } = {}) {
  // an id the table does not carry (a dated snapshot, a newer point release) is priced as its family;
  // only a name from no known family falls back to the Opus row
  const family = Object.keys(PRICES).find((k) => String(model || '').includes(k.split('-')[1]));
  const p = PRICES[model] || PRICES[family] || PRICES['claude-opus-5-5'];
  const usd = ((u.input_tokens || 0) * p[0] + (u.output_tokens || 0) * p[1]
    + (u.cache_read_input_tokens || 0) * p[2] + (u.cache_creation_input_tokens || 0) * p[3]) / 1e6;
  return batch ? usd / 2 : usd;
}

const FIXTURE_DIR = new URL('../fixtures/llm/', import.meta.url);
const keyOf = (o) => createHash('sha256').update(JSON.stringify(o)).digest('hex').slice(0, 20);

let _client;
const client = () => (_client ||= new Anthropic({ timeout: 170_000, maxRetries: 1 }));
export function _setClient(c) { _client = c; }

// Tests may inject a fake: (request) => ({ text, usage, model })
let override = null;
export function _setLLM(fn) { override = fn; }

// The API compiles a structured-output schema into a grammar and refuses one it judges too large
// ("The compiled grammar is too large… Simplify your tool schemas"). A rich schema such as the card
// draft can trip it. The fallback is the same call without the grammar: the schema goes into the
// system prompt as text and the JSON is validated by the caller's zod schema exactly as before.
export const GRAMMAR_TOO_LARGE = /grammar is too large|compiled grammar/i;
const jsonSchemaText = (schema) => { try { return JSON.stringify(z.toJSONSchema(schema)); } catch { return ''; } };
/**
 * Best-effort JSON from model text: strips code fences and any prose around the outermost object. When the
 * text is several objects in a row (seen 2026-12-22 from Claude Sonnet 5.6 without a grammar: an empty
 * skeleton of the record, then the record), the last one is the answer; the caller's schema judges it as
 * it judges any other.
 */
export function parseJsonText(text) {
  const t = String(text || '').replace(/^\s*```(?:json)?\s*/i, '').replace(/\s*```\s*$/, '');
  try { return JSON.parse(t); } catch { /* fall through */ }
  const a = t.indexOf('{'); const b = t.lastIndexOf('}');
  if (a < 0 || b <= a) return null;
  try { return JSON.parse(t.slice(a, b + 1)); } catch { /* fall through */ }
  const parts = topLevelObjects(t);
  return parts.length > 1 ? parts.at(-1) : null;
}
/** Every complete top-level {...} of a text that parses, in order (braces inside strings are not counted). */
function topLevelObjects(t) {
  const out = []; let depth = 0; let start = -1; let inStr = false; let esc = false;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (inStr) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false; continue; }
    if (c === '"') { if (depth) inStr = true; continue; }
    if (c === '{') { if (!depth) start = i; depth++; continue; }
    if (c === '}' && depth) { depth--; if (!depth) { try { out.push(JSON.parse(t.slice(start, i + 1))); } catch { /* not one */ } } }
  }
  return out;
}

// The system prompt is the stable prefix of every call and is cached; the story text after it is unique.
const sys = (text) => [{ type: 'text', text, cache_control: { type: 'ephemeral' } }];
/** The request body of one structured call. The Batches API takes the same shape (minus the server-side fallback, which it rejects). */
function requestOf({ model, system, messages, schema, effort, maxTokens, grammarless = false }) {
  const base = { model, max_tokens: maxTokens, messages };
  if (!grammarless) return { ...base, system: sys(system), output_config: { effort, format: zodOutputFormat(schema) } };
  return {
    ...base,
    system: sys(`${system}\n\nOutput format: reply with one JSON object only — no prose, no code fences — that validates against this JSON Schema:\n${jsonSchemaText(schema)}`),
    output_config: { effort },
  };
}
// Security write-ups can trip the cyber classifier; route declines to the server's fallback chain
// (Haiku has no server-side fallback — a refusal there just fails that one story).
const fallbackFor = (model) => (/haiku/.test(model) ? {} : { betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' });
// Models later than Claude 5.5 (Sonnet 5.6, Opus 5.6) do not guarantee an answer that fits the schema: the
// response can end, billed, with this stop reason and unfinished or no JSON. It is discarded, never parsed
// and never sent back in a correction turn (platform.claude.com/docs/en/build-with-claude/structured-outputs/
// output-that-never-matches, read 2026-12-21). Earlier models never send it.
export const SCHEMA_STOP = 'schema_enforcement_failed';
// The second try runs inside the same serverless function as the first (300 s at most, with the caller's own
// deadlines inside that): it is made only when the first answer came back within this long, so a slow call
// is never doubled. A slower one fails like a cut-off answer does, and its caller's retry path takes over.
let schemaRetryWindowMs = 75_000;
export function _setSchemaRetryWindow(ms) { schemaRetryWindowMs = ms ?? 75_000; }
/** The answer's text, or the reason there is none. */
function textOf(r) {
  if (r.stop_reason === 'refusal') throw new Error(`model refused (${r.stop_details?.category || 'unknown'})`);
  if (r.stop_reason === 'max_tokens') throw new Error('model output hit max_tokens (truncated JSON)');
  if (r.stop_reason === SCHEMA_STOP) throw Object.assign(new Error(`model output never matched the schema (${SCHEMA_STOP})`), { schemaStop: true });
  return (r.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('');
}
/** Two answers' token counts as one (the first try that was discarded is billed too). */
const addUsage = (a = {}, b = {}) => {
  const out = { ...b };
  for (const k of ['input_tokens', 'output_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens']) out[k] = (a[k] || 0) + (b[k] || 0);
  return out;
};

/**
 * One structured-output call. Returns { data (unvalidated JSON), text, usage, model, cost }.
 * `messages` is the full conversation (for the retry turn); `system` is cached.
 */
export async function callStructured({ tier = 'deep', system, messages, schema, schemaName, effort = 'medium', maxTokens = 16000 }) {
  const model = MODELS[tier]();
  const key = keyOf({ model, system, messages, schemaName });
  const mode = process.env.LLM_MODE || 'live';
  let res;
  if (override) {
    res = await override({ model, tier, system, messages, schemaName, effort });
  } else if (mode === 'replay') {
    const f = new URL(`${key}.json`, FIXTURE_DIR);
    if (!existsSync(f)) throw new Error(`LLM_MODE=replay: no recording ${key}.json for ${schemaName} (re-record with LLM_MODE=record)`);
    res = JSON.parse(readFileSync(f, 'utf8'));
  } else {
    const req = { model, system, messages, schema, effort, maxTokens };
    let r; let grammarless = false;
    const ask = async () => {
      if (!grammarless) {
        try { return await client().beta.messages.create({ ...requestOf(req), ...fallbackFor(model) }); }
        catch (e) { if (!GRAMMAR_TOO_LARGE.test(String(e?.message || e))) throw e; grammarless = true; }
      }
      return client().beta.messages.create({ ...requestOf({ ...req, grammarless }), ...fallbackFor(model) });
    };
    let text; let spent = 0; let usage = null;
    // An answer that never matched its schema is discarded and the same request is sent once more (it is
    // valid, so it can succeed); both answers are billed and both are counted. Discord hears of every one:
    // a model that does this often is costing double and is worth knowing about.
    for (let attempt = 1; ; attempt++) {
      const t0 = Date.now();
      r = await ask();
      // a refusal or a cut-off answer was answered and billed: the caller can charge it and count the try
      try { text = textOf(r); } catch (e) {
        spent += costOf(r.model || model, r.usage);
        if (e.schemaStop) {
          const again = attempt === 1 && Date.now() - t0 <= schemaRetryWindowMs;
          try { await postDiscord(`Cutsign ⚠ ${r.model || model} gave no answer that fits the ${schemaName} schema (${SCHEMA_STOP}); ${again ? 'asking once more' : attempt === 1 ? 'the answer took too long to ask again in this run, giving up on this call' : 'second time, giving up on this call'}`); } catch { /* the call goes on */ }
          if (again) { usage = r.usage; continue; }
        }
        e.cost = spent; throw e;
      }
      break;
    }
    res = { text, usage: usage ? addUsage(usage, r.usage) : r.usage, model: r.model, grammarless, ...(usage ? { schema_retried: true } : {}) };
    if (mode === 'record') {
      mkdirSync(FIXTURE_DIR, { recursive: true });
      writeFileSync(new URL(`${key}.json`, FIXTURE_DIR), JSON.stringify({ schemaName, ...res }, null, 2));
    }
  }
  const data = parseJsonText(res.text); // null → the caller treats it as a schema failure
  // (a discarded first answer's tokens are inside res.usage, so the cost below covers both)
  return { data, text: res.text, usage: res.usage || {}, model: res.model || model, cost: costOf(res.model || model, res.usage), grammarless: !!res.grammarless, ...(res.schema_retried ? { schema_retried: true } : {}) };
}

// ---- the Batches API: the same call at half price, answered within a day -----------------------------
// Work that can wait an hour goes this way (hunt proposals, card drafts); lib/jobs.js keeps the rows and
// collects the answers on the watch tick. One request per batch keeps every answer independent.

let batchApi = null;
/** Tests inject a fake { create, retrieve, results, cancel }. */
export function _setBatchAPI(api) { batchApi = api; }
const batches = () => batchApi || client().beta.messages.batches;

/**
 * Submit one structured call. Returns { batch_id, custom_id, model, grammarless }. Throws when the API refuses
 * the request. A batch has no second try: a schema the API cannot compile ("grammar is too large") comes back
 * hours later as an errored answer, where the live call falls back at once. `grammarless` submits the form
 * that fallback uses (the schema as text in the system prompt, validated by the caller as always), for a
 * schema whose last batch said so (lib/batchmode.js batchGrammarless).
 */
export async function submitStructured({ tier = 'deep', system, messages, schema, schemaName, effort = 'medium', maxTokens = 16000, grammarless = false }) {
  const model = MODELS[tier]();
  const custom_id = `${schemaName}-${randomUUID()}`;
  const b = await batches().create({ requests: [{ custom_id, params: requestOf({ model, system, messages, schema, effort, maxTokens, grammarless }) }] });
  return { batch_id: b.id, custom_id, model, grammarless: !!grammarless };
}

/**
 * Look for the answer: { status: 'pending' } while the batch runs; { status: 'ok', data, text, usage, model, cost }
 * (cost at the batch rate); { status: 'failed', error } when the API could not answer (an error, a refusal,
 * an expired or cancelled request) — the caller then makes the call live, once. `api: true` marks an answer
 * the API itself returned as an error, with its own words in `error`.
 */
export async function collectStructured({ batch_id, custom_id }) {
  const b = await batches().retrieve(batch_id);
  if (b.processing_status !== 'ended') return { status: 'pending' };
  for await (const r of await batches().results(batch_id)) {
    if (r.custom_id !== custom_id) continue;
    if (r.result.type !== 'succeeded') {
      // an errored result carries the API's error response, { type: 'error', error: { type, message } }: the
      // reason is one level down (2026-12-09: read at the top, every errored card draft since 5 November was
      // recorded as "error: " and nobody saw why)
      const e = r.result.error?.error || r.result.error;
      return r.result.type === 'errored'
        ? { status: 'failed', api: true, error: `${e?.type || 'error'}: ${String(e?.message || 'no message').slice(0, 200)}` }
        : { status: 'failed', error: r.result.type };
    }
    const m = r.result.message;
    let text;
    try { text = textOf(m); } catch (e) { return { status: 'failed', error: String(e.message) }; }
    return { status: 'ok', data: parseJsonText(text), text, usage: m.usage || {}, model: m.model || 'unknown', cost: costOf(m.model, m.usage, { batch: true }) };
  }
  return { status: 'failed', error: 'the batch ended without an answer for this request' };
}

/** Stop a batch nobody will wait for any longer; already-ended batches are left alone. */
export async function cancelBatch(batch_id) {
  try { await batches().cancel(batch_id); } catch { /* ended, or gone */ }
}
