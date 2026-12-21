// A brief that arrives after the morning polls is started by the watch tick, and a weekday with no
// brief is said once (lib/latebrief.js). Quiet whenever nothing is off.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { intake } from '../lib/intake.js';
import { lateBriefStep } from '../lib/latebrief.js';
import { STAGES } from '../lib/pipeline.js';
import { captureOutputs, fixtureMessage } from './helpers.js';

const MON = Date.parse('2026-12-21T14:31:00Z'); // a Monday
const kicker = (answer = true) => { const k = async () => { k.calls++; return answer; }; k.calls = 0; return k; };

/** A store with one brief the inbox poll has just recorded: accepted, its run not started. */
async function recorded() {
  const store = memoryStore();
  const c = await intake(store, { messages: [fixtureMessage('netscaler-style.eml', { receivedAt: '2026-12-21T13:12:39Z' })] });
  assert.equal(c.accepted, 1, JSON.stringify(c));
  const [run] = await store.listOpenRuns();
  assert.equal(run.stage, 'received');
  return { store, run, brief: await store.getBriefHead(run.brief_id) };
}

test('a brief recorded by the watch tick is started at the end of that tick, and Discord is told once', async () => {
  const { discord } = captureOutputs();
  const { store, brief } = await recorded();
  const kick = kicker();
  const out = await lateBriefStep(store, { now: MON, kick });
  assert.deepEqual(out, { waiting: 1, started: true });
  assert.equal(kick.calls, 1);
  assert.equal(discord.length, 1, discord.join('\n'));
  assert.match(discord[0], /^Cutsign · the brief for \d{4}-\d{2}-\d{2} \(received 13:12 UTC\) arrived after the morning polls\. Its run was started from the watch tick at 14:31 UTC/);
  assert.ok(discord[0].includes(brief.brief_date));
  assert.ok(!discord[0].includes('@'), 'no address in the line');
});

test('the start failing is said, and the next tick tries again', async () => {
  const { discord } = captureOutputs();
  const { store } = await recorded();
  const down = kicker(false);
  assert.deepEqual(await lateBriefStep(store, { now: MON, kick: down }), { waiting: 1, started: false });
  assert.match(discord[0], /^Cutsign ⚠ the brief for .* could not be started from the watch tick\. The next watch tick tries again; the 17:00 UTC poll runs it in any case\.$/);
  // a kick that throws is the caller's to catch (api/watch.js does); one that answers anything but true is a failure
  assert.deepEqual(await lateBriefStep(store, { now: MON, kick: async () => undefined }), { waiting: 1, started: false });
  const up = kicker();
  assert.deepEqual(await lateBriefStep(store, { now: MON + 3_600_000, kick: up }), { waiting: 1, started: true });
  assert.equal(up.calls, 1); assert.equal(discord.length, 3);
});

test('only a run that is recorded and not started is started: never one being worked on, under way, failed or sent', async () => {
  const { discord } = captureOutputs();
  const { store, run } = await recorded();
  const kick = kicker();
  // a poll holds it right now (the 17:00 poll claimed it a moment ago)
  assert.ok(await store.claimRun(run.id, 300));
  const held = await store.getRun(run.id);
  assert.deepEqual(await lateBriefStep(store, { now: Date.parse(held.lease_until) - 1000, kick, firstTick: false }), { waiting: 0, started: false });
  // a lease that ran out (the function that held it died) no longer protects it
  assert.equal((await lateBriefStep(store, { now: Date.parse(held.lease_until) + 1000, kick: kicker() })).waiting, 1);
  await store.releaseRun(run.id);
  // every later stage: the polls and their chain own a run that is under way
  for (const stage of STAGES.filter((s) => s !== 'received')) {
    await store.updateRun(run.id, { stage });
    assert.equal((await lateBriefStep(store, { now: MON, kick })).waiting, 0, stage);
  }
  await store.updateRun(run.id, { stage: 'failed', failed_stage: 'parsed', attempts: 1 });
  assert.equal((await lateBriefStep(store, { now: MON, kick })).waiting, 0, 'failed: its retries stay with the polls');
  await store.updateRun(run.id, { stage: 'received', attempts: 1 });
  assert.equal((await lateBriefStep(store, { now: MON, kick })).waiting, 0, 'tried before');
  assert.equal(kick.calls, 0);
  assert.equal(discord.length, 1, 'only the expired-lease start spoke');
});

test('quiet when nothing is waiting; the first tick of a weekday says once that no brief has come', async () => {
  const { discord } = captureOutputs();
  const store = memoryStore();
  const kick = kicker();
  // a later tick, or a weekend: nothing is said
  assert.deepEqual(await lateBriefStep(store, { now: MON, kick }), { waiting: 0, started: false });
  for (const day of ['2026-12-19', '2026-12-20']) assert.deepEqual(await lateBriefStep(store, { now: Date.parse(`${day}T14:31:00Z`), kick, firstTick: true }), { waiting: 0, started: false }, day);
  assert.equal(discord.length, 0);
  // Monday to Friday, first tick, no brief for today
  for (const day of ['2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24', '2026-12-25']) {
    const out = await lateBriefStep(store, { now: Date.parse(`${day}T14:52:00Z`), kick, firstTick: true });
    assert.deepEqual(out, { waiting: 0, started: false, no_brief: day });
    assert.equal(discord.at(-1), `Cutsign · no brief for ${day} is on file at 14:52 UTC. If the sender skipped today there is nothing to do; if it comes later, the watch tick that finds it starts its run.`);
  }
  assert.equal(discord.length, 5); assert.equal(kick.calls, 0);
  // today's brief was read this morning: quiet (yesterday's does not count for today)
  await store.insertBrief({ message_id: '<y@x>', brief_date: '2026-12-20', status: 'accepted' });
  assert.equal((await lateBriefStep(store, { now: MON, kick, firstTick: true })).no_brief, '2026-12-21');
  await store.insertBrief({ message_id: '<t@x>', brief_date: '2026-12-21', status: 'accepted' });
  assert.deepEqual(await lateBriefStep(store, { now: MON, kick, firstTick: true }), { waiting: 0, started: false });
  // a brief that was refused is not a brief for today
  const other = memoryStore();
  await other.insertBrief({ message_id: '<r@x>', brief_date: '2026-12-21', status: 'rejected' });
  assert.equal((await lateBriefStep(other, { now: MON, kick, firstTick: true })).no_brief, '2026-12-21');
  assert.equal(discord.length, 7);
});

test('a late brief found on the first tick is started, not reported missing', async () => {
  const { discord } = captureOutputs();
  const { store } = await recorded();
  const out = await lateBriefStep(store, { now: MON, kick: kicker(), firstTick: true });
  assert.deepEqual(out, { waiting: 1, started: true });
  assert.equal(discord.length, 1); assert.ok(!/no brief/.test(discord[0]));
});

test('switched off, the step reads nothing, starts nothing and says nothing', async () => {
  const { discord } = captureOutputs();
  const { store } = await recorded();
  const kick = kicker();
  let reads = 0;
  const counting = { ...store, async listOpenRuns() { reads++; return store.listOpenRuns(); }, async acceptedBriefForDate(d) { reads++; return store.acceptedBriefForDate(d); } };
  process.env.LATE_BRIEF_START = '0';
  try { assert.deepEqual(await lateBriefStep(counting, { now: MON, kick, firstTick: true }), { off: true }); } finally { delete process.env.LATE_BRIEF_START; }
  assert.equal(reads + kick.calls + discord.length, 0);
  // and on: one read of the open runs on a tick with nothing waiting, nothing more
  const quiet = memoryStore(); let n = 0;
  await lateBriefStep({ ...quiet, async listOpenRuns() { n++; return quiet.listOpenRuns(); }, async acceptedBriefForDate() { n += 10; return null; }, async getBriefHead() { n += 100; } }, { now: MON, kick });
  assert.equal(n, 1);
});

test('wiring: the step is the last thing the watch tick does, a failure in it never fails the tick, and the polls are unchanged', () => {
  const tick = readFileSync(new URL('../api/watch.js', import.meta.url), 'utf8');
  const at = tick.indexOf("late = await lateBriefStep(store, { firstTick: new URL(req.url, 'http://x').searchParams.get('h') === '14' });");
  assert.ok(at > 0);
  assert.ok(at > tick.indexOf('await coverageOnlySweep(store,') && at > tick.indexOf('hypeSweep(store, { run: r,'), 'after the card work');
  assert.ok(at > tick.indexOf('const rec = await intake(store, {});'), 'after the inbox poll that records the brief');
  assert.match(tick.slice(at - 40, at + 260), /try \{ late = await lateBriefStep[^\n]*\}\n\s*catch \(e\) \{ late = \{ error:/);
  assert.equal(tick.split('late_brief: late').length - 1, 2, 'in the log line and in the answer');
  // the day's first tick is the 14:30 one
  const crons = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8')).crons;
  const watch = crons.filter((c) => c.path.startsWith('/api/watch')).sort((a, b) => a.schedule.localeCompare(b.schedule, 'en', { numeric: true }));
  assert.equal(watch.map((c) => Number(c.schedule.split(' ')[1])).sort((a, b) => a - b)[0], 14);
  assert.ok(crons.some((c) => c.path === '/api/watch?h=14' && c.schedule === '30 14 * * *'));
  assert.equal(crons.length, 16, 'no tick was added for this');
  // the start goes through the endpoint the polls chain to, which leases a run before working on it
  const lib = readFileSync(new URL('../lib/latebrief.js', import.meta.url), 'utf8');
  assert.ok(lib.includes("import { kickAdvance } from './auth.js';") && lib.includes('kick = kickAdvance'));
  const drive = readFileSync(new URL('../lib/pipeline.js', import.meta.url), 'utf8');
  assert.ok(drive.includes('const claimed = await store.claimRun(r.id, leaseSecs);') && drive.includes('if (!claimed) continue;'));
});
