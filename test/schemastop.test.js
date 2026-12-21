// Models later than Claude 5.5 (Sonnet 5.6, Opus 5.6) can end a structured answer, billed, with the stop
// reason schema_enforcement_failed and unfinished or no JSON. lib/llm.js discards that answer and asks
// once more; this file holds that, the prices of the two new models, and the rule those models add for
// the schemas themselves (a keyword outside JSON Schema is a 400).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import * as z from 'zod/v4';
import { zodOutputFormat } from '@anthropic-ai/sdk/helpers/zod';
import { callStructured, collectStructured, costOf, PRICES, SCHEMA_STOP, _setClient, _setLLM, _setBatchAPI, _setSchemaRetryWindow } from '../lib/llm.js';
import { _setDiscordSink } from '../lib/discord.js';
import { ActionsSchema } from '../lib/actions.js';
import { NamesSchema } from '../lib/scannernames.js';
import { WatchAssessment, TitleCheck } from '../lib/watch.js';
import { DraftSchema, IcsDraftSchema, EsqlTwinSchema } from '../lib/carddraft.js';
import { ProposalSchema, ExtractionSchema } from '../lib/schemas.js';

const Schema = z.object({ title: z.string() });
const U = { input_tokens: 1000, output_tokens: 200, cache_read_input_tokens: 400, cache_creation_input_tokens: 0 };
const good = (model) => ({ stop_reason: 'end_turn', model, usage: U, content: [{ type: 'text', text: '{"title":"t"}' }] });
const stopped = (model) => ({ stop_reason: SCHEMA_STOP, stop_details: null, model, usage: U, content: [{ type: 'text', text: '{"title":' }] });

async function live(answers, fn) {
  const prev = { mode: process.env.LLM_MODE, deep: process.env.LLM_MODEL_DEEP };
  process.env.LLM_MODE = 'live'; process.env.LLM_MODEL_DEEP = 'claude-sonnet-5-6';
  const log = []; const said = [];
  _setLLM(null); _setDiscordSink((line) => said.push(line));
  _setClient({ beta: { messages: { create: async (req) => { log.push(req); return answers[Math.min(log.length, answers.length) - 1]; } } } });
  try { await fn({ log, said }); }
  finally {
    process.env.LLM_MODE = prev.mode;
    if (prev.deep === undefined) delete process.env.LLM_MODEL_DEEP; else process.env.LLM_MODEL_DEEP = prev.deep;
    _setClient(undefined); _setDiscordSink(null);
  }
}
const ask = () => callStructured({ tier: 'deep', system: 'sys', messages: [{ role: 'user', content: 'go' }], schema: Schema, schemaName: 'extraction' });

test('an answer that never matched its schema is discarded and the same request is sent once more', async () => {
  const m = 'claude-sonnet-5-6';
  await live([stopped(m), good(m)], async ({ log, said }) => {
    const r = await ask();
    assert.equal(log.length, 2);
    assert.equal(JSON.stringify(log[1]), JSON.stringify(log[0]), 'the second request is the first, unchanged: the cut-off JSON is never sent back');
    assert.equal(log[1].messages.length, 1);
    assert.deepEqual(r.data, { title: 't' }); assert.equal(r.schema_retried, true);
    // both answers were billed: the tokens and the dollars cover the discarded one too
    assert.equal(r.usage.input_tokens, 2000); assert.equal(r.usage.output_tokens, 400); assert.equal(r.usage.cache_read_input_tokens, 800);
    assert.ok(Math.abs(r.cost - 2 * costOf(m, U)) < 1e-12);
    assert.equal(said.length, 1);
    assert.match(said[0], /claude-sonnet-5-6/); assert.match(said[0], /extraction schema/); assert.match(said[0], /asking once more/);
  });
});

test('a second schema stop gives up on the call, with both answers charged', async () => {
  const m = 'claude-sonnet-5-6';
  await live([stopped(m), stopped(m), good(m)], async ({ log, said }) => {
    let err = null;
    try { await ask(); } catch (e) { err = e; }
    assert.ok(err, 'the call fails'); assert.match(err.message, /never matched the schema/);
    assert.equal(log.length, 2, 'two tries, never a third');
    assert.ok(Math.abs(err.cost - 2 * costOf(m, U)) < 1e-12);
    assert.equal(said.length, 2); assert.match(said[1], /giving up/);
  });
});

test('a schema stop on an answer that was slow to come is not asked again in the same run', async () => {
  const m = 'claude-sonnet-5-6';
  _setSchemaRetryWindow(-1); // every answer counts as slow
  try {
    await live([stopped(m), good(m)], async ({ log, said }) => {
      let err = null;
      try { await ask(); } catch (e) { err = e; }
      assert.match(err.message, /never matched the schema/);
      assert.equal(log.length, 1, 'one try only');
      assert.ok(Math.abs(err.cost - costOf(m, U)) < 1e-12);
      assert.equal(said.length, 1); assert.match(said[0], /took too long to ask again/);
    });
  } finally { _setSchemaRetryWindow(); }
});

test('an answer that ends normally is one request, one charge and no Discord line', async () => {
  const m = 'claude-sonnet-5-6';
  await live([good(m)], async ({ log, said }) => {
    const r = await ask();
    assert.equal(log.length, 1); assert.equal(said.length, 0);
    assert.equal(r.schema_retried, undefined);
    assert.equal(r.usage.input_tokens, 1000); assert.ok(Math.abs(r.cost - costOf(m, U)) < 1e-12);
  });
});

test('a refusal or a cut-off answer is still not retried here', async () => {
  for (const [stop, re] of [['refusal', /refused/], ['max_tokens', /max_tokens/]]) {
    await live([{ ...good('claude-sonnet-5-6'), stop_reason: stop }], async ({ log, said }) => {
      await assert.rejects(ask, re);
      assert.equal(log.length, 1); assert.equal(said.length, 0);
    });
  }
});

test('a batched answer with the schema stop is a failed answer, so the caller makes the call live', async () => {
  _setBatchAPI({
    retrieve: async () => ({ processing_status: 'ended' }),
    results: async () => (async function* () { yield { custom_id: 'c1', result: { type: 'succeeded', message: stopped('claude-sonnet-5-6') } }; })(),
  });
  try {
    const r = await collectStructured({ batch_id: 'b1', custom_id: 'c1' });
    assert.equal(r.status, 'failed'); assert.match(r.error, /schema_enforcement_failed/);
    assert.equal(r.data, undefined, 'the unfinished JSON is not handed on');
  } finally { _setBatchAPI(null); }
});

test('Sonnet 5.6 and Opus 5.6 are priced from their own rows, at the published rates', () => {
  assert.deepEqual(PRICES['claude-sonnet-5-6'], [2, 10, 0.1, 2.5]);
  assert.deepEqual(PRICES['claude-opus-5-6'], [4, 20, 0.2, 5]);
  // cache reads on both Sonnets are 0.05x the input price (the table said 0.2 until 2026-12-21)
  assert.equal(PRICES['claude-sonnet-5-5'][2], 0.1);
  const u = { input_tokens: 1e6, output_tokens: 1e6, cache_read_input_tokens: 1e6, cache_creation_input_tokens: 1e6 };
  assert.ok(Math.abs(costOf('claude-sonnet-5-6', u) - 14.6) < 1e-9);
  assert.ok(Math.abs(costOf('claude-opus-5-6', u) - 29.2) < 1e-9);
  assert.ok(Math.abs(costOf('claude-sonnet-5-6', u, { batch: true }) - 7.3) < 1e-9);
});

// ---- the schemas themselves ---------------------------------------------------------------------------
// On the later models most keywords that are not part of JSON Schema return a 400 naming the keyword
// (OpenAPI's `nullable`, zod's .meta() keys, a custom x-…). Every schema this system sends is walked here
// in the form it is sent in, so a schema edit that adds one fails the build and not a morning's run.
const SENT = {
  card_actions: ActionsSchema, scanner_names: NamesSchema, watch_assessment: WatchAssessment, title_check: TitleCheck,
  card_draft: DraftSchema, card_draft_ics: IcsDraftSchema, esql_twins: EsqlTwinSchema, proposal: ProposalSchema, extraction: ExtractionSchema,
};
const KEYWORDS = new Set(['$schema', '$id', '$ref', '$defs', '$comment', 'definitions', 'type', 'properties', 'required', 'additionalProperties',
  'items', 'prefixItems', 'anyOf', 'allOf', 'enum', 'const', 'title', 'description', 'format', 'pattern',
  'minLength', 'maxLength', 'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf', 'minItems', 'maxItems']);
const MAPS = new Set(['properties', '$defs', 'definitions']);
const ONE = new Set(['items', 'additionalProperties']);
const MANY = new Set(['anyOf', 'allOf', 'prefixItems']);
function strangers(node, path = '$', out = []) {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return out;
  for (const [k, v] of Object.entries(node)) {
    if (!KEYWORDS.has(k)) out.push(`${path}.${k}`);
    if (MAPS.has(k)) for (const [name, child] of Object.entries(v || {})) strangers(child, `${path}.${k}.${name}`, out);
    else if (ONE.has(k)) strangers(v, `${path}.${k}`, out);
    else if (MANY.has(k)) v.forEach((child, i) => strangers(child, `${path}.${k}[${i}]`, out));
  }
  return out;
}

test('the keyword walk finds a keyword that is not JSON Schema, wherever it sits', () => {
  assert.deepEqual(strangers({ type: 'object', properties: { a: { type: 'string', nullable: true } }, required: ['a'] }), ['$.properties.a.nullable']);
  assert.deepEqual(strangers({ type: 'array', items: { anyOf: [{ type: 'string', 'x-order': 1 }, { type: 'null' }] } }), ['$.items.anyOf[0].x-order']);
  assert.deepEqual(strangers({ $defs: { T: { type: 'object', properties: { nullable: { type: 'string' } } } } }), [], 'a property may be called anything');
});

test('every schema sent to the model carries JSON Schema keywords only', () => {
  for (const [name, schema] of Object.entries(SENT)) {
    const f = zodOutputFormat(schema);
    assert.equal(f.type, 'json_schema', name);
    assert.deepEqual(strangers(f.schema), [], `${name} carries a keyword the later models reject`);
  }
});

test('every structured call in lib/ is in that list', () => {
  const named = new Set();
  for (const f of readdirSync(new URL('../lib/', import.meta.url)).filter((x) => x.endsWith('.js'))) {
    const src = readFileSync(new URL(`../lib/${f}`, import.meta.url), 'utf8');
    for (const m of src.matchAll(/schemaName: (?:[\w.]+ \? )?'([a-z_]+)'(?: : '([a-z_]+)')?/g)) { named.add(m[1]); if (m[2]) named.add(m[2]); }
  }
  assert.deepEqual([...named].sort(), Object.keys(SENT).sort(), 'a new schemaName needs its schema added to SENT above');
});
