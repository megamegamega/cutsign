// Site load (lib/sitelog.js): the tracking-parameter redirect, the one row per page built, and the
// daily summary. Offline: memory store, fake request and response, captured Discord lines.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { memoryStore } from '../lib/store-memory.js';
import { _setDiscordSink } from '../lib/discord.js';
import {
  cleanLocation, viewOf, formatOf, referrerBucket, sourceBucket, agentKind, countryOf, renderRow, isRedirect,
  withSiteLog, _resetSiteLog, summarize, siteLoadDigest, VIEWS, KEEP_DAYS,
} from '../lib/sitelog.js';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';

function fakeRes() {
  const res = { statusCode: 200, headers: {}, body: undefined, ended: 0 };
  res.setHeader = (k, v) => { res.headers[k.toLowerCase()] = v; };
  res.end = function end(chunk) { res.ended += 1; res.body = chunk; return res; };
  res.status = (c) => { res.statusCode = c; return res; };
  res.send = (b) => res.end(b);
  return res;
}
const fakeReq = (query = {}, headers = {}, method = 'GET') => ({ method, query, headers: { host: 'cutsign.example.test', 'user-agent': CHROME, ...headers } });

test('tracking parameters are stripped to the page\'s short address, and nothing else is', () => {
  assert.equal(cleanLocation({ utm_source: 'linkedin', utm_medium: 'social' }), '/');
  assert.equal(cleanLocation({ view: 'card', slug: 'abc-2026', trk: 'public_post' }), '/cards/abc-2026');
  assert.equal(cleanLocation({ view: 'cards', fbclid: 'x' }), '/cards');
  assert.equal(cleanLocation({ view: 'ics', UTM_Campaign: 'x' }), '/ics');
  assert.equal(cleanLocation({ view: 'exposure', format: 'json', gclid: '1', card: 'a b' }), '/exposure.json?card=a+b');
  assert.equal(cleanLocation({ view: 'actions', format: 'tsv', msclkid: '1' }), '/actions.tsv');
  assert.equal(cleanLocation({ view: 'iocs', format: 'json', utm_source: 'x' }), '/?view=iocs&format=json');
  assert.equal(cleanLocation({ q: 'cve-2026-1', d: '2026-12-01', utm_content: ['a', 'b'] }), '/?q=cve-2026-1&d=2026-12-01');
  // a slug that is not a slug is not put in a path; a value cannot break out of the query string
  assert.equal(cleanLocation({ view: 'card', slug: '../x', utm_source: 'a' }), '/?view=card&slug=..%2Fx');
  const odd = cleanLocation({ q: 'a\r\nSet-Cookie: x=1', utm_source: 'a' });
  assert.ok(odd.startsWith('/?q=') && !/[\r\n]/.test(odd) && !odd.startsWith('//'));
  // nothing to strip: no redirect. A parameter that only resembles a tracking one stays.
  for (const q of [{}, { view: 'iocs' }, { q: 'utm_source' }, { reference: 'x' }, { utmost: '1' }, { view: 'card', slug: 'a' }]) assert.equal(cleanLocation(q), null, JSON.stringify(q));
});

test('a row names the page, the format, the referrer and the client only in words from fixed lists', () => {
  assert.equal(viewOf({}), 'home'); assert.equal(viewOf({ view: 'card', slug: 'x' }), 'card'); assert.equal(viewOf({ view: 'iocs', q: ' x ' }), 'search');
  assert.equal(viewOf({ view: 'nonsense' }), 'other'); assert.equal(viewOf({ view: 'other' }), 'other'); assert.equal(viewOf({ view: 'home' }), 'other');
  assert.equal(formatOf({ format: 'json' }), 'json'); assert.equal(formatOf({ format: 'tsv' }), 'tsv'); assert.equal(formatOf({ format: 'xml' }), 'html');
  const host = 'cutsign.example.test';
  for (const [ref, want] of [
    [undefined, 'none'], ['', 'none'], ['https://www.linkedin.com/feed/', 'linkedin'], ['https://lnkd.in/abc', 'linkedin'], ['https://www.google.co.uk/', 'google'],
    ['https://t.co/x', 'x'], ['https://news.ycombinator.com/item?id=1', 'hackernews'], ['https://old.reddit.com/r/x', 'reddit'], ['https://cutsign.example.test/cards', 'self'],
    ['android-app://com.linkedin.android/', 'linkedin'], ['android-app://com.twitter.android', 'x'], ['android-app://com.example.internalapp/', 'other'], ['https://com.linkedin.android/', 'other'],
    ['https://wiki.example.test/page/secret-project', 'other'], ['https://notlinkedin.com/', 'other'], ['https://linkedin.com.example.test/', 'other'], ['not a url', 'other'],
  ]) assert.equal(referrerBucket(ref, host), want, String(ref));
  assert.equal(sourceBucket('LinkedIn'), 'linkedin'); assert.equal(sourceBucket('twitter'), 'x'); assert.equal(sourceBucket(['hn']), 'hackernews');
  assert.equal(sourceBucket('newsletter-q4'), null); assert.equal(sourceBucket(''), null);
  assert.equal(agentKind(CHROME), 'human');
  assert.equal(agentKind('Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [LinkedInApp]'), 'human');
  for (const ua of [undefined, '', 'LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'curl/8.7.1', 'node', 'python-requests/2.32', 'Slackbot-LinkExpanding 1.0', 'Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)']) assert.equal(agentKind(ua), 'bot', String(ua));
  assert.equal(countryOf({ 'x-vercel-ip-country': 'us' }), 'US'); assert.equal(countryOf({ 'x-vercel-ip-country': 'USA' }), null); assert.equal(countryOf({}), null);

  // everything a request could carry that is not ours to keep, and none of it in the row
  const secret = ['wiki.example.test', 'secret-project', '203.0.113.9', 'AcmeBrowser', 'who@example.test', 'needle', 'campaign-77'];
  const row = renderRow({
    query: { view: 'card', slug: 'needle', q: '', utm_source: 'campaign-77', utm_term: 'who@example.test' },
    headers: { referer: 'https://wiki.example.test/page/secret-project', 'user-agent': `${CHROME} AcmeBrowser/1`, 'x-forwarded-for': '203.0.113.9', 'x-real-ip': '203.0.113.9', 'x-vercel-ip-country': 'DE', 'x-vercel-ip-city': 'needle', host: 'cutsign.example.test' },
    status: 200, ms: 41.6, bytes: 1234, now: Date.parse('2026-12-07T15:04:05Z'),
  });
  assert.deepEqual(row, { at: '2026-12-07T15:04:05.000Z', view: 'card', format: 'html', status: 200, ms: 42, bytes: 1234, country: 'DE', referrer: 'other', agent: 'human' });
  for (const s of secret) assert.ok(!JSON.stringify(row).includes(s), s);
  // a named referrer wins; without one, a utm_source that names a listed site is used
  assert.equal(renderRow({ query: { utm_source: 'linkedin' }, headers: {} }).referrer, 'linkedin');
  assert.equal(renderRow({ query: { utm_source: 'linkedin' }, headers: { referer: 'https://www.reddit.com/' } }).referrer, 'reddit');
  assert.equal(renderRow({ query: { utm_source: 'someone' }, headers: {} }).referrer, 'none');
  // the columns the migration declares are exactly the row's fields, and its lists are the code's
  const sql = read('../supabase/migrations/0009_site_renders.sql');
  for (const k of Object.keys(row)) assert.match(sql, new RegExp(`^  ${k}\\s`, 'm'), k);
  const columns = [...sql.split('create table')[1].split(');')[0].matchAll(/^  ([a-z_]+)\s/gm)].map((m) => m[1]);
  assert.deepEqual(columns, ['id', ...Object.keys(row)], 'no column beyond the row\'s fields: nothing that could hold an address, a user agent or a URL');
  for (const k of ['view', 'format', 'country', 'referrer', 'agent']) assert.match(sql, new RegExp(`^  ${k}\\s+text[^\\n]*check \\(`, 'm'), `${k} is held to its list by the table itself`);
  for (const v of VIEWS) assert.match(v, /^[a-z]{2,12}$/);
  assert.ok(sql.includes('enable row level security') && sql.includes("revoke all on table %I from anon, authenticated"));
});

test('the wrapper writes one row per page built, redirects tracking links, and can never fail a page', async () => {
  _resetSiteLog();
  const store = memoryStore();
  let rendered = 0;
  const page = async (req, res) => { rendered += 1; res.setHeader('Content-Type', 'text/html'); res.status(req.query.view === 'card' ? 404 : 200).send('<p>héllo</p>'); };
  const handler = withSiteLog(page, { store: () => store, maxWaitMs: 50 });

  // a page: sent as the handler wrote it, once, and one row for it
  let res = fakeRes();
  await handler(fakeReq({ view: 'iocs', format: 'json' }, { referer: 'https://www.linkedin.com/feed/', 'x-vercel-ip-country': 'US' }), res);
  assert.equal(res.ended, 1); assert.equal(res.body, '<p>héllo</p>'); assert.equal(res.statusCode, 200);
  assert.equal(store._tables.site_renders.length, 1);
  // the response is its own again afterwards: ending it a second time writes no second row
  res.end('again'); await new Promise((r) => setTimeout(r, 20));
  assert.equal(store._tables.site_renders.length, 1); assert.equal(res.ended, 2);
  const { id, at, ms, ...row } = store._tables.site_renders[0];
  assert.deepEqual(row, { view: 'iocs', format: 'json', status: 200, bytes: Buffer.byteLength('<p>héllo</p>'), country: 'US', referrer: 'linkedin', agent: 'human' });
  assert.ok(ms >= 0 && !Number.isNaN(Date.parse(at)));
  // the status the page chose is the one recorded
  res = fakeRes(); await handler(fakeReq({ view: 'card', slug: 'gone' }), res);
  assert.equal(res.statusCode, 404); assert.equal(store._tables.site_renders[1].status, 404);

  // a tracking link: redirected, the page not built, the arrival recorded against the page it led to
  rendered = 0; res = fakeRes();
  await handler(fakeReq({ view: 'cards', utm_source: 'linkedin', utm_medium: 'social' }), res);
  assert.equal(rendered, 0); assert.equal(res.statusCode, 302); assert.equal(res.headers.location, '/cards'); assert.equal(res.headers['cache-control'], 'no-store'); assert.equal(res.ended, 1);
  const hop = store._tables.site_renders[2];
  assert.ok(isRedirect(hop)); assert.equal(hop.view, 'cards'); assert.equal(hop.referrer, 'linkedin');
  // only a GET or HEAD is redirected
  res = fakeRes(); await handler(fakeReq({ utm_source: 'x' }, {}, 'POST'), res);
  assert.equal(rendered, 1); assert.equal(res.statusCode, 200);

  // a store that fails: the page is still sent, once
  const failing = withSiteLog(page, { store: () => ({ insertRender: async () => { throw new Error('connection reset'); } }), maxWaitMs: 50 });
  res = fakeRes(); await failing(fakeReq({}), res); assert.equal(res.ended, 1); assert.equal(res.body, '<p>héllo</p>');
  // a store that throws before it returns a promise, and one that cannot be built at all
  res = fakeRes(); await withSiteLog(page, { store: () => ({ insertRender() { throw new Error('boom'); } }), maxWaitMs: 50 })(fakeReq({}), res); assert.equal(res.ended, 1);
  res = fakeRes(); await withSiteLog(page, { store: () => { throw new Error('SUPABASE_URL not set'); }, maxWaitMs: 50 })(fakeReq({}), res); assert.equal(res.ended, 1); assert.equal(res.body, '<p>héllo</p>');
  // a store that never answers: the page waits maxWaitMs and no longer
  res = fakeRes();
  let guard;
  const stuck = withSiteLog(page, { store: () => ({ insertRender: () => new Promise(() => {}) }), maxWaitMs: 40 })(fakeReq({}), res).then(() => 'sent');
  const outcome = await Promise.race([stuck, new Promise((r) => { guard = setTimeout(() => r('still waiting'), 2000); })]);
  clearTimeout(guard);
  assert.equal(outcome, 'sent'); assert.equal(res.ended, 1); assert.equal(res.body, '<p>héllo</p>');
  // a page that throws still throws, as it did before the wrapper
  await assert.rejects(withSiteLog(async () => { throw new Error('render broke'); }, { store: () => store })(fakeReq({}), fakeRes()), /render broke/);

  // the table is missing: the page is sent, and this instance stops asking
  let asked = 0;
  const missing = withSiteLog(page, { store: () => ({ insertRender: async () => { asked += 1; throw new Error('Could not find the table \'public.site_renders\' in the schema cache'); } }), maxWaitMs: 50 });
  for (let i = 0; i < 3; i++) { res = fakeRes(); await missing(fakeReq({}), res); assert.equal(res.ended, 1); assert.equal(res.body, '<p>héllo</p>'); }
  assert.equal(asked, 1);
  _resetSiteLog();

  // switched off: nothing is written; the redirect still works
  const before = store._tables.site_renders.length;
  process.env.SITE_METRICS = '0';
  try {
    res = fakeRes(); await handler(fakeReq({}), res); assert.equal(res.body, '<p>héllo</p>');
    res = fakeRes(); await handler(fakeReq({ utm_source: 'x' }), res); assert.equal(res.statusCode, 302);
    assert.equal(store._tables.site_renders.length, before);
  } finally { delete process.env.SITE_METRICS; }
});

test('the daily summary counts yesterday, lists the days before, prunes old rows, and says when the table is missing', async () => {
  const store = memoryStore();
  const lines = []; _setDiscordSink((l) => lines.push(l));
  try {
    const now = Date.parse('2026-12-08T13:45:00Z');
    const add = (at, over = {}) => store.insertRender({ at, view: 'home', format: 'html', status: 200, ms: 100, bytes: 50_000, country: 'US', referrer: 'none', agent: 'human', ...over });
    for (let i = 0; i < 6; i++) await add(`2026-12-07T15:0${i}:00.000Z`, { referrer: i < 4 ? 'linkedin' : 'none' });
    for (let i = 0; i < 3; i++) await add(`2026-12-07T16:0${i}:00.000Z`, { view: 'iocs', format: 'json', ms: 900 + i * 1000, agent: 'bot', country: 'DE' });
    await add('2026-12-07T15:30:00.000Z', { view: 'cards', status: 302, ms: 3, bytes: 0, referrer: 'linkedin' });
    await add('2026-12-07T15:31:00.000Z', { view: 'cards', status: 302, ms: 3, bytes: 0, referrer: 'linkedin' });
    await add('2026-12-07T15:32:00.000Z', { view: 'card', status: 302, ms: 3, bytes: 0, referrer: 'none', agent: 'bot' });
    await add('2026-12-08T00:00:00.000Z'); // today: not yesterday's
    await add('2026-12-06T23:59:59.000Z'); await add('2026-12-06T10:00:00.000Z'); await add('2026-12-06T10:00:01.000Z', { status: 302 }); // the day before: two built
    await add('2026-12-02T10:00:00.000Z');
    await add('2026-08-01T10:00:00.000Z'); // older than the keep window

    const s = summarize(await store.listRenders({ since: '2026-12-07T00:00:00.000Z', until: '2026-12-08T00:00:00.000Z' }));
    assert.equal(s.built, 9); assert.equal(s.redirects, 3); assert.equal(s.human, 6); assert.equal(s.bot, 3);
    assert.deepEqual(s.views, [['home', 6], ['iocs.json', 3]]);
    assert.deepEqual(s.links, [['linkedin → cards', 2]], 'tagged links count people only');
    assert.deepEqual(s.referrers, [['linkedin', 6]]);
    assert.deepEqual(s.countries, [['US', 6], ['DE', 3]]);
    assert.deepEqual(s.busiest, { hour: '15', built: 6 }); assert.deepEqual(s.slowest, { view: 'iocs.json', p95_ms: 2900 }); assert.equal(s.bytes, 450_000);

    const out = await siteLoadDigest(store, { now });
    assert.deepEqual(out, { day: '2026-12-07', built: 9 });
    assert.equal(lines.length, 1);
    const msg = lines[0];
    assert.match(msg, /^Cutsign ◔ site load 2026-12-07 UTC: 9 pages built \(6 for people, 3 for programs\), 3 arrivals by a tagged link\. Views served from the edge cache are not counted\./);
    assert.ok(msg.includes('• tagged links (people): linkedin → cards 2'));
    assert.ok(msg.includes('• pages: home 6 · iocs.json 3'));
    assert.ok(msg.includes('• arriving from: linkedin 6'));
    assert.ok(msg.includes('• countries: US 6 · DE 3'));
    assert.ok(msg.includes('busiest hour 15:00Z: 6 built') && msg.includes('slowest iocs.json (2.9 s)') && msg.includes('450 KB built'));
    assert.ok(msg.includes('• the six days before: 0, 1, 0, 0, 0, 2'), msg);
    // rows past the keep window are gone, the rest stay
    assert.equal(KEEP_DAYS, 90);
    assert.ok(!store._tables.site_renders.some((r) => r.at.startsWith('2026-08-01')));
    assert.ok(store._tables.site_renders.some((r) => r.at.startsWith('2026-12-02')));

    // a quiet day is still one line
    lines.length = 0;
    await siteLoadDigest(memoryStore(), { now });
    assert.equal(lines.length, 1); assert.match(lines[0], /0 pages built/); assert.ok(!lines[0].includes('• pages:'));

    // the table is missing: one line naming the migration, and nothing thrown
    lines.length = 0;
    const gone = { listRenders: async () => { throw new Error('relation "site_renders" does not exist'); } };
    assert.deepEqual(await siteLoadDigest(gone, { now }), { skipped: 'table missing' });
    assert.equal(lines.length, 1); assert.ok(lines[0].includes('supabase/migrations/0009_site_renders.sql'));
    // any other failure: no line, nothing thrown
    lines.length = 0;
    const down = await siteLoadDigest({ listRenders: async () => { throw new Error('fetch failed'); } }, { now });
    assert.equal(down.skipped, 'fetch failed'); assert.equal(lines.length, 0);
    // switched off
    process.env.SITE_METRICS = '0';
    try { assert.deepEqual(await siteLoadDigest(store, { now }), { skipped: 'off' }); assert.equal(lines.length, 0); } finally { delete process.env.SITE_METRICS; }
  } finally { _setDiscordSink(null); }
});

test('the site is wired to it: every page goes through the wrapper, carries the analytics tag, and the daily check posts the summary', () => {
  const page = read('../api/page.js');
  assert.ok(page.includes('export default withSiteLog(render, { store: supabaseStore });'));
  assert.ok(!/export default async function/.test(page), 'the bare handler is not exported past the wrapper');
  assert.ok(page.includes('<style>${STYLE}</style>${ANALYTICS_TAG}</head>') && page.includes('src="/_vercel/insights/script.js"'));
  assert.ok(read('../public/cards/lifecycle.js').includes("s.src = '/_vercel/insights/script.js';"), 'the hand-written cards load it too');
  const check = read('../api/selfcheck.js');
  assert.ok(check.includes('await siteLoadDigest(supabaseStore())'));
  assert.ok(read('../api/health.js').includes("'site_renders'"));
  const db = read('../lib/db.js');
  for (const m of ['insertRender', 'listRenders', 'countRenders', 'pruneRenders']) assert.ok(db.includes(`async ${m}(`), m);
  assert.ok(db.includes(".select('at,view,format,status,ms,bytes,country,referrer,agent')"));
});
