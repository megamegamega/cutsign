// One read of the live cards shared inside a watch tick (lib/cardrows.js): what is shared, what
// drops the copy, and that a step is never handed rows the database would not have returned.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { sharedCardRows, SHARE_MS } from '../lib/cardrows.js';
import { publishedRows, PUBLISHED_MAX } from '../lib/cards.js';
import { actionsOnlySweep, enrichOnlySweep } from '../lib/hype.js';

const LIVE = { status: 'promoted', archived: false, limit: PUBLISHED_MAX };
const card = (slug, extra = {}) => ({ story_id: `s-${slug}`, thread_ids: [`s-${slug}`], title: slug, score: 10, reasons: [], version: 1, status: 'promoted', promoted_slug: slug, draft: { title: slug, contain: ['Step'], cves: [] }, ...extra });

/** A memory store that counts the reads of the card rows it is asked for, by shape. */
function counted() {
  const base = memoryStore();
  const asked = [];
  const store = { ...base, async listCardDrafts(opts = {}) { asked.push(opts); return base.listCardDrafts(opts); } };
  const full = () => asked.filter((o) => o.status === 'promoted' && o.archived === false && (o.columns ?? '*') === '*' && !o.storyIds && !o.slug).length;
  return { base, store, asked, full };
}

test('the live cards are read once and handed out as separate copies', async () => {
  const { store, full } = counted();
  for (const s of ['a-2026', 'b-2026', 'c-2026']) await store.insertCardDraft(card(s));
  const shared = sharedCardRows(store);
  const one = await shared.listCardDrafts(LIVE);
  const two = await shared.listCardDrafts(LIVE);
  const three = await shared.listCardDrafts({ ...LIVE });
  assert.equal(full(), 1);
  assert.deepEqual(two, one); assert.deepEqual(three, one);
  assert.equal(one.length, 3);
  // what one step does to its rows in memory is not seen by the next
  const asRead = JSON.stringify(one);
  one[0].draft.title = 'changed in memory'; one.pop(); two[1].draft = null; three[2].draft.contain.push('added in memory'); three.reverse();
  const four = await shared.listCardDrafts(LIVE);
  assert.equal(JSON.stringify(four), asRead);
  assert.notEqual(four[0], three[2]);
  assert.deepEqual(shared.cardRowReads(), { read: 1, reused: 3 });
  // publishedRows is the caller in lib/hype.js: its full read of the active cards is this read
  await publishedRows(shared, { archived: false });
  assert.equal(full(), 1);
});

test('only the full read of the live cards is shared: every other read goes to the store', async () => {
  const { store, asked } = counted();
  const a = await store.insertCardDraft(card('a-2026'));
  await store.insertCardDraft(card('old-2026', { draft: { title: 'old', archived_on: '2026-11-01' } }));
  await store.insertCardDraft(card('d-2026', { status: 'draft', promoted_slug: null }));
  const shared = sharedCardRows(store);
  const others = [
    { status: 'promoted', limit: PUBLISHED_MAX },                                   // archived cards too
    { status: 'promoted', archived: true, limit: 500 },                             // the archived ones
    { status: 'promoted', archived: false, limit: PUBLISHED_MAX, columns: 'id,title' }, // a short read
    { status: 'promoted', archived: false, limit: 1, slug: 'a-2026' },               // one card's page
    { status: 'promoted', archived: false, limit: 5, storyIds: [a.story_id] },       // one thread's versions
    { status: 'draft', archived: false, limit: 50 },                                 // the drafts
    { archived: false, limit: 50 },                                                  // every status
    { limit: 1000, columns: 'promoted_slug' },                                       // taken slugs
    {},
  ];
  for (const o of others) {
    const n = asked.length;
    const x = await shared.listCardDrafts(o); const y = await shared.listCardDrafts(o);
    assert.equal(asked.length, n + 2, JSON.stringify(o));
    assert.deepEqual(x, await store.listCardDrafts(o)); assert.deepEqual(y, x);
  }
  assert.equal(await shared.listCardDrafts().then((r) => r.length), 3, 'no arguments at all');
  assert.deepEqual(shared.cardRowReads(), { read: 0, reused: 0 });
  // a different limit is a different read
  await shared.listCardDrafts(LIVE);
  const n = asked.length;
  assert.equal((await shared.listCardDrafts({ ...LIVE, limit: 1 })).length, 1);
  assert.equal(asked.length, n + 1);
});

test('a card written by the tick drops the copy: the next step reads what the database holds', async () => {
  const { base, store, full } = counted();
  const a = await store.insertCardDraft(card('a-2026'));
  const b = await store.insertCardDraft(card('b-2026'));
  const shared = sharedCardRows(store);
  const truth = () => base.listCardDrafts(LIVE);
  await shared.listCardDrafts(LIVE);
  // a part of one card
  await shared.updateCardDraft(a.id, { draft: { ...a.draft, coverage: { checked_at: '2026-12-15T15:00:00Z' } } });
  let rows = await shared.listCardDrafts(LIVE);
  assert.equal(full(), 2);
  assert.equal(rows.find((r) => r.id === a.id).draft.coverage.checked_at, '2026-12-15T15:00:00Z');
  assert.deepEqual(rows, await truth());
  // a card archived leaves the read, one superseded leaves it, a new one joins it
  await shared.updateCardDraft(a.id, { draft: { ...a.draft, archived_on: '2026-12-15' } });
  assert.deepEqual((await shared.listCardDrafts(LIVE)).map((r) => r.promoted_slug), ['b-2026']);
  await shared.updateCardDraft(b.id, { status: 'superseded' });
  assert.deepEqual(await shared.listCardDrafts(LIVE), []);
  const c = await shared.insertCardDraft(card('c-2026'));
  assert.ok(c.id, 'an insert answers with the row, as the store does');
  assert.deepEqual((await shared.listCardDrafts(LIVE)).map((r) => r.promoted_slug), ['c-2026']);
  assert.equal(full(), 5);
  // a draft published: it was not in the copy, and it is in the next read
  const d = await shared.insertCardDraft(card('d-2026', { status: 'draft', promoted_slug: null }));
  await shared.listCardDrafts(LIVE);
  await shared.updateCardDraft(d.id, { status: 'promoted', promoted_slug: 'd-2026' });
  assert.deepEqual((await shared.listCardDrafts(LIVE)).map((r) => r.promoted_slug).sort(), ['c-2026', 'd-2026']);
  assert.deepEqual(await shared.listCardDrafts(LIVE), await truth());
});

test('a write that fails drops the copy too, and a read in flight during a write is not kept', async () => {
  const { base, store, full } = counted();
  const a = await store.insertCardDraft(card('a-2026'));
  // the write lands and then the call throws (a timeout after the database took it)
  const flaky = { ...store, async updateCardDraft(id, patch) { await base.updateCardDraft(id, patch); throw new Error('timeout'); }, async insertCardDraft(row) { await base.insertCardDraft(row); throw new Error('timeout'); } };
  const shared = sharedCardRows(flaky);
  await shared.listCardDrafts(LIVE);
  await assert.rejects(shared.updateCardDraft(a.id, { draft: { ...a.draft, enrich: { k: 1 } } }), /timeout/);
  assert.deepEqual((await shared.listCardDrafts(LIVE))[0].draft.enrich, { k: 1 });
  await assert.rejects(shared.insertCardDraft(card('b-2026')), /timeout/);
  assert.equal((await shared.listCardDrafts(LIVE)).length, 2);
  assert.equal(full(), 3);

  // a read that started before a write and answers after it holds the rows from before the write
  let release; const gate = new Promise((r) => { release = r; });
  const slow = { ...store, async listCardDrafts(opts) { const rows = await store.listCardDrafts(opts); await gate; return rows; } };
  const s2 = sharedCardRows(slow);
  const early = s2.listCardDrafts(LIVE);
  await s2.updateCardDraft(a.id, { draft: { ...a.draft, late: true } });
  release();
  assert.equal((await early)[0].draft.late, undefined, 'the caller gets what its own read returned');
  assert.equal((await s2.listCardDrafts(LIVE)).find((r) => r.id === a.id).draft.late, true, 'and it is not kept for the next step');

  // a read made while a write is still on its way is not kept either, whether the write lands or fails
  for (const fails of [false, true]) {
    let land; const landed = new Promise((r) => { land = r; });
    const w = counted();
    const row = await w.store.insertCardDraft(card('w-2026'));
    const held = { ...w.store, async updateCardDraft(id, patch) { await landed; await w.base.updateCardDraft(id, patch); if (fails) throw new Error('timeout'); } };
    const s3 = sharedCardRows(held);
    await s3.listCardDrafts(LIVE);
    const write = s3.updateCardDraft(row.id, { draft: { ...row.draft, landed: true } });
    assert.equal((await s3.listCardDrafts(LIVE))[0].draft.landed, undefined, 'read before the write landed');
    assert.equal(w.full(), 2, 'with a write on its way the copy is not used: the database is asked');
    land();
    if (fails) await assert.rejects(write, /timeout/); else await write;
    assert.equal((await s3.listCardDrafts(LIVE))[0].draft.landed, true, `the write is seen by the next read (fails: ${fails})`);
    assert.equal(w.full(), 3);
  }
});

test('the copy lasts a minute: a card written by another function is seen by the next read after that', async () => {
  const { base, store, full } = counted();
  const a = await store.insertCardDraft(card('a-2026'));
  let t = 1_000_000;
  const shared = sharedCardRows(store, { clock: () => t });
  assert.equal(SHARE_MS, 60_000);
  await shared.listCardDrafts(LIVE);
  // another function writes straight to the database: this tick's store never sees the write
  await base.updateCardDraft(a.id, { draft: { ...a.draft, vendor_read: { x: 1 } } });
  t += SHARE_MS;
  assert.equal((await shared.listCardDrafts(LIVE))[0].draft.vendor_read, undefined, 'inside the minute the copy answers');
  t += 1;
  assert.deepEqual((await shared.listCardDrafts(LIVE))[0].draft.vendor_read, { x: 1 });
  assert.equal(full(), 2);
  // the minute runs from the read, not from the last use
  t += SHARE_MS - 5; await shared.listCardDrafts(LIVE); t += 10; await shared.listCardDrafts(LIVE);
  assert.equal(full(), 3);
  assert.deepEqual(shared.cardRowReads(), { read: 3, reused: 2 });
});

test('whatever the tick does, a shared read equals a fresh one (500 random steps)', async () => {
  const { base, store } = counted();
  let seed = 20261215; const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  let t = 0;
  const shared = sharedCardRows(store, { clock: () => t });
  const ids = [];
  for (let i = 0; i < 6; i++) ids.push((await shared.insertCardDraft(card(`c${i}-2026`))).id);
  let reads = 0;
  for (let step = 0; step < 500; step++) {
    const id = ids[rnd(ids.length)];
    const row = await base.getCardDraft(id);
    switch (rnd(9)) {
      case 0: await shared.updateCardDraft(id, { draft: { ...row.draft, coverage: { n: step } } }); break;
      case 1: { const { archived_on, ...rest } = row.draft; await shared.updateCardDraft(id, { draft: rnd(2) ? { ...rest, archived_on: '2026-12-15' } : rest }); break; } // archived, or live again
      case 2: await shared.updateCardDraft(id, { status: ['promoted', 'superseded', 'draft'][rnd(3)] }); break;
      case 3: await shared.updateCardDraft(id, { cost_usd: step / 100, fingerprint: `f${step}` }); break;
      case 4: ids.push((await shared.insertCardDraft(card(`n${step}-2026`, rnd(2) ? {} : { status: 'draft', promoted_slug: null }))).id); break;
      case 5: t += rnd(40_000); break;
      case 6: await shared.listCardDrafts({ status: 'draft', limit: 50 }); break;
      default: {
        // a step reads the live cards and changes them in memory, as the sweeps do
        const rows = await shared.listCardDrafts(LIVE);
        assert.deepEqual(rows, await base.listCardDrafts(LIVE), `step ${step}`);
        reads++;
        for (const r of rows) if (rnd(3) === 0) r.draft = { ...r.draft, scratch: step };
        if (rows.length && rnd(4) === 0) rows.splice(rnd(rows.length), 1);
      }
    }
  }
  const seen = shared.cardRowReads();
  assert.equal(seen.read + seen.reused, reads);
  assert.ok(seen.reused > 20 && seen.read > 20, JSON.stringify(seen));
});

test('a quiet tick: the actions step and the lookups step read the live cards once between them', async () => {
  const before = process.env.CARD_ACTIONS;
  process.env.CARD_ACTIONS = '0'; // no model in this test: the step still reads the cards, for the vendor advisories
  try {
    const run = async (wrap) => {
      const { base, store, full } = counted();
      for (const s of ['a-2026', 'b-2026']) await store.insertCardDraft(card(s));
      await store.insertCardDraft(card('old-2026', { draft: { title: 'old', archived_on: '2026-11-01' } }));
      const tick = wrap ? sharedCardRows(store) : store;
      const actions = await actionsOnlySweep(tick, {});
      const enrich = await enrichOnlySweep(tick, { fetchImpl: async () => { throw new Error('no lookup is due'); } });
      return { actions, enrich, reads: full(), rows: (await base.listCardDrafts({ limit: 10 })).map(({ id, created_at, ...r }) => r).sort((x, y) => x.title.localeCompare(y.title)) };
    };
    const plain = await run(false); const shared = await run(true);
    assert.equal(plain.reads, 2); assert.equal(shared.reads, 1);
    assert.deepEqual(shared.actions, plain.actions); assert.deepEqual(shared.enrich, plain.enrich);
    assert.deepEqual(shared.rows, plain.rows, 'and the cards are left exactly as they were without it');
    assert.equal(shared.enrich.errors, 0);
  } finally { if (before === undefined) delete process.env.CARD_ACTIONS; else process.env.CARD_ACTIONS = before; }
});

test('switched off, the store is returned untouched', async () => {
  const store = memoryStore();
  process.env.SHARED_CARD_READ = '0';
  try { assert.equal(sharedCardRows(store), store); } finally { delete process.env.SHARED_CARD_READ; }
  const on = sharedCardRows(store);
  assert.notEqual(on, store);
  // every other method is the store's own, and a method that calls another through `this` still works
  for (const k of Object.keys(store)) if (!['listCardDrafts', 'insertCardDraft', 'updateCardDraft'].includes(k)) assert.equal(on[k], store[k], k);
  assert.deepEqual(await on.listIcsStories(), []);
});

test('wiring: the watch tick wraps its store, and a card row is written through the two wrapped methods only', () => {
  const tick = readFileSync(new URL('../api/watch.js', import.meta.url), 'utf8');
  assert.ok(tick.includes('const store = sharedCardRows(supabaseStore());'));
  assert.equal(tick.match(/supabaseStore\(\)/g).length, 1, 'no second store in the tick: every step writes through the wrapped one');
  assert.equal(tick.split('card_rows: cardRows').length - 1, 2, 'the counts are in the log line and in the answer');
  // every step that can write a card is handed the tick's store
  for (const step of ['hypeSweep(store,', 'collectJobs(store,', 'actionsOnlySweep(store,', 'enrichOnlySweep(store,', 'applyUpdate(store,', 'followVendorAdvisory(store,', 'coverageOnlySweep(store,', 'icsCatchUp(store,', 'publishStrandedDrafts(store)', 'relinkUnlinked(store,', 'runWatchTick(store,', 'cardChecksSweep(store,']) assert.ok(tick.includes(step), step);
  // a write to card_drafts that is not one of the two wrapped methods would leave the copy stale
  for (const file of ['../lib/db.js', '../lib/store-memory.js']) {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    const lines = src.split('\n').filter((l) => (/from\('card_drafts'\)\.(insert|update|upsert|delete)\(/.test(l) || /t\.card_drafts(\.push\(|\.splice\(|\s*=[^=])/.test(l) || /Object\.assign\(t\.card_drafts/.test(l)));
    assert.ok(lines.length >= 2, file);
    for (const l of lines) assert.match(l, /async (insertCardDraft|updateCardDraft)\(/, `${file}: ${l.trim().slice(0, 100)}`);
  }
  // no library builds a store of its own: a step cannot write a card behind the tick's back
  for (const f of ['hype.js', 'jobs.js', 'update.js', 'watch.js', 'pipeline.js', 'cardchecks.js', 'cards.js', 'intake.js', 'subscribe.js']) {
    assert.ok(!/supabaseStore\(/.test(readFileSync(new URL(`../lib/${f}`, import.meta.url), 'utf8')), f);
  }
});
