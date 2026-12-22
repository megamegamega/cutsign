// Card subscriptions: sign-up, confirmation, one mail per new card, unsubscribe. Memory store,
// captured mail; an address appears in no page and in no mail but its own.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { memoryStore } from '../lib/store-memory.js';
import { readFileSync } from 'node:fs';
import { maskEmail, roughGeo } from '../lib/subscribe.js';
import { subscribe, confirm, unsubscribe, unsubscribeRequest, unsubscribeAskPage, notifyCardPublished, notifyDailyReport, announceHandCards, validEmail, resultPage, subscribeForm, MAX_REQUESTS_PER_HOUR, ANNOUNCE_STALL_MS, ANNOUNCE_WINDOW_DAYS } from '../lib/subscribe.js';
import { CARDS, ANNOUNCE_ROW, COVERAGE_ROW } from '../lib/cards.js';
import { DIGEST_ROW } from '../lib/cardchecks.js';
import { cardPdfUrl, fetchCardPdf, PDF_MAX_BYTES } from '../lib/pdf.js';
import { captureOutputs } from './helpers.js';

const SITE = 'https://cutsign.example.test';
const now = Date.parse('2026-10-30T12:00:00Z');
const tokenOf = (m) => (m.html.match(/[?&](?:confirm|unsub)=([a-f0-9]{48})/) || [])[1];
const PDF = Buffer.from('%PDF-1.7\n% a card\n%%EOF\n', 'latin1');
/** A fake network for /cards/<slug>.pdf: `answer(url)` → Response; every URL asked is recorded. */
const pdfNet = (answer = () => new Response(PDF, { status: 200, headers: { 'content-type': 'application/pdf' } })) => {
  const impl = async (url) => { impl.calls.push(String(url)); return answer(String(url)); };
  impl.calls = [];
  return impl;
};

test('subscribe: a valid address gets one confirmation mail and a pending row; bots, bad addresses and floods get none', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore();
  assert.equal(validEmail('Reader@Example.test '), true); assert.equal(validEmail('nope'), false); assert.equal(validEmail('a@b'), false);
  const r = await subscribe(store, { email: 'Reader@Example.test ', now, site: SITE });
  assert.equal(r.status, 'pending');
  assert.equal(emails.length, 1); assert.equal(emails[0].to, 'reader@example.test'); assert.match(emails[0].subject, /confirm/i);
  const tok = tokenOf(emails[0]);
  assert.ok(tok, 'the mail carries the confirm link'); assert.ok(emails[0].html.includes(`${SITE}/api/subscribe?confirm=${tok}`));
  const row = await store.getSubscriberByEmail('reader@example.test');
  assert.equal(row.status, 'pending'); assert.equal(row.token, tok);
  // honeypot filled: nothing stored, nothing sent, the same page as a real sign-up
  assert.equal((await subscribe(store, { email: 'bot@example.test', honeypot: 'http://x', now, site: SITE })).status, 'bot');
  assert.equal(await store.getSubscriberByEmail('bot@example.test'), null);
  assert.equal((await subscribe(store, { email: 'not an address', now, site: SITE })).status, 'invalid');
  assert.equal(emails.length, 1);
  assert.equal(resultPage('bot'), resultPage('pending'));
  assert.ok(!resultPage('pending').includes('example.test'), 'the page never echoes an address');
  // a flood of new addresses in an hour is capped
  for (let i = 0; i < MAX_REQUESTS_PER_HOUR; i++) await store.insertSubscriber({ email: `r${i}@example.test`, token: String(i).padStart(48, '0'), status: 'pending', requested_at: new Date(now).toISOString() });
  assert.equal((await subscribe(store, { email: 'late@example.test', now, site: SITE })).status, 'capped');
  assert.equal(await store.getSubscriberByEmail('late@example.test'), null);
});

test('confirm → one mail per new card with List-Unsubscribe → unsubscribe → silence; a re-subscribe rotates the token', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore();
  await subscribe(store, { email: 'reader@example.test', now, site: SITE });
  await subscribe(store, { email: 'other@example.test', now, site: SITE });
  const tok = tokenOf(emails[0]);
  assert.equal(await confirm(store, 'zz'), null, 'a malformed token is nothing');
  assert.equal(await confirm(store, tok, { now }), 'confirmed');
  assert.equal((await store.getSubscriberByEmail('reader@example.test')).status, 'confirmed');
  // the pending second address is not mailed about cards
  emails.length = 0;
  const net = pdfNet();
  const n = await notifyCardPublished(store, { title: 'Widget Server zero-day', url: `${SITE}/cards/widget-2026`, summary: 'Patch today.', lane: 'Patch now', priority: 'P1', kind: 'ai', site: SITE, fetchImpl: net });
  assert.equal(n, 1); assert.equal(emails.length, 1);
  const m = emails[0];
  assert.deepEqual(net.calls, [`${SITE}/cards/widget-2026.pdf`]);
  assert.equal(m.attachments.length, 1); assert.equal(m.attachments[0].filename, 'cutsign-widget-2026.pdf');
  assert.ok(m.attachments[0].content.equals(PDF)); assert.match(m.html, /attached as a PDF/); assert.match(m.text, /attached as a PDF/);
  assert.equal(m.to, 'reader@example.test'); assert.match(m.subject, /new verdict card: Widget Server zero-day/);
  assert.ok(m.html.includes(`${SITE}/cards/widget-2026`) && m.text.includes('Patch today.'));
  assert.match(m.headers['List-Unsubscribe'], new RegExp(`^<${SITE}/api/subscribe\\?unsub=${tok}>$`));
  assert.equal(m.headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click');
  assert.ok(m.html.includes(`unsub=${tok}`), 'the unsubscribe link is in the body too');
  assert.ok(!m.html.includes('other@example.test'), 'no other address in a mail');
  // already subscribed: a reminder, not a second confirmation
  emails.length = 0;
  assert.equal((await subscribe(store, { email: 'reader@example.test', now, site: SITE })).status, 'confirmed');
  assert.equal(emails.length, 1); assert.match(emails[0].subject, /already subscribed/);
  // unsubscribe by link; the confirm token is dead; no more card mail
  assert.equal(await unsubscribe(store, tok, { now }), true);
  assert.equal((await store.getSubscriberByEmail('reader@example.test')).status, 'unsubscribed');
  assert.equal(await confirm(store, tok, { now }), null);
  emails.length = 0;
  assert.equal(await notifyCardPublished(store, { title: 'Another', url: `${SITE}/cards/a`, site: SITE }), 0);
  assert.equal(emails.length, 0);
  // signing up again issues a new token and a new confirmation
  assert.equal((await subscribe(store, { email: 'reader@example.test', now: now + 1000, site: SITE })).status, 'pending');
  const tok2 = tokenOf(emails[0]);
  assert.ok(tok2 && tok2 !== tok);
  assert.equal(await unsubscribe(store, tok, { now }), false, 'the rotated-out token is nothing now');
  assert.equal(await confirm(store, tok2, { now }), 'confirmed', 'the new one confirms');
  assert.equal((await store.getSubscriberByEmail('reader@example.test')).status, 'confirmed');
});

test('unsubscribe link: opening it (a mail gateway or link scanner does, before any person) changes nothing; only a POST turns the mail off', async () => {
  captureOutputs();
  const store = memoryStore();
  const tok = 'd'.repeat(48);
  await store.insertSubscriber({ email: 'reader@example.test', token: tok, status: 'confirmed', requested_at: new Date(now).toISOString() });
  // GET and HEAD, as often as a scanner likes: still subscribed, and the page asks
  for (const method of ['GET', 'HEAD', 'get']) assert.equal(await unsubscribeRequest(store, tok, method, { now }), 'ask');
  assert.equal((await store.getSubscriberByEmail('reader@example.test')).status, 'confirmed');
  const ask = unsubscribeAskPage(tok);
  assert.match(ask, new RegExp(`<form method="post" action="/api/subscribe\\?unsub=${tok}"><button type="submit">Unsubscribe</button></form>`));
  assert.ok(!ask.includes('example.test'), 'the page never echoes an address');
  // the button, or a mail client's one-click POST to the same URL
  assert.equal(await unsubscribeRequest(store, tok, 'POST', { now }), 'unsubscribed');
  assert.equal((await store.getSubscriberByEmail('reader@example.test')).status, 'unsubscribed');
  assert.equal(await unsubscribeRequest(store, tok, 'GET', { now }), 'unsubscribed', 'the link then says so, with no button');
  // tokens that are nothing
  for (const bad of ['', 'nope', 'e'.repeat(48)]) for (const method of ['GET', 'POST']) assert.equal(await unsubscribeRequest(store, bad, method, { now }), 'unknown');
  assert.equal(unsubscribeAskPage('"><script>'), resultPage('unknown'), 'a malformed token is never put in a page');
  // the endpoint goes through this and nothing else
  const api = readFileSync(new URL('../api/subscribe.js', import.meta.url), 'utf8');
  assert.match(api, /unsubscribeRequest\(store, unsub, req\.method\)/);
  assert.ok(!/[^a-zA-Z]unsubscribe\(store/.test(api), 'the endpoint never unsubscribes without the method check');
});

test('daily report: every confirmed subscriber gets the operator\'s read with its own unsubscribe link, once; nobody else does', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore();
  await store.insertSubscriber({ email: 'a@example.test', token: 'a'.repeat(48), status: 'confirmed', requested_at: new Date(now).toISOString() });
  await store.insertSubscriber({ email: 'b@example.test', token: 'b'.repeat(48), status: 'confirmed', requested_at: new Date(now).toISOString() });
  await store.insertSubscriber({ email: 'gone@example.test', token: 'c'.repeat(48), status: 'unsubscribed', requested_at: new Date(now).toISOString() });
  await store.insertSubscriber({ email: 'owner@example.test', token: 'd'.repeat(48), status: 'confirmed', requested_at: new Date(now).toISOString() });
  const html = '<!doctype html><html><body><div class="w"><p>the read</p></div></body></html>';
  const n = await notifyDailyReport(store, { subject: 'Cutsign — 2026-10-30 — 3 stories', html, text: 'the read', skip: ['Owner@Example.test ', undefined], site: SITE });
  assert.equal(n, 2); assert.deepEqual(emails.map((m) => m.to).sort(), ['a@example.test', 'b@example.test']);
  for (const m of emails) {
    const tok = m.to[0].repeat(48);
    assert.equal(m.subject, 'Cutsign — 2026-10-30 — 3 stories');
    assert.match(m.headers['List-Unsubscribe'], new RegExp(`^<${SITE}/api/subscribe\\?unsub=${tok}>$`));
    assert.equal(m.headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click');
    assert.match(m.html, new RegExp(`<p>the read</p>.*unsub=${tok}.*</div></body></html>$`), 'the footer sits inside the page, after the read');
    assert.ok(m.text.startsWith('the read') && m.text.includes(`unsub=${tok}`));
    assert.ok(!m.html.includes('b@example.test') && !m.html.includes('owner@example.test'), 'no address but its own is anywhere in it');
  }
  // a body that does not end the usual way still gets the footer; a missing table is nobody, not an error
  emails.length = 0;
  await notifyDailyReport(store, { subject: 's', html: '<p>x</p>', text: 'x', skip: ['owner@example.test', 'b@example.test'], site: SITE });
  assert.equal(emails.length, 1); assert.match(emails[0].html, /^<p>x<\/p><p style=.*unsub=a{48}/);
  assert.equal(await notifyDailyReport({ listSubscribers: async () => { throw new Error('relation "card_subscribers" does not exist'); } }, { subject: 's', html: 'x' }), 0);
});

test('card update mail: says it is an update, which version and what changed', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore();
  await store.insertSubscriber({ email: 'a@example.test', token: 'a'.repeat(48), status: 'confirmed', requested_at: new Date(now).toISOString() });
  const n = await notifyCardPublished(store, { title: 'Widget', url: `${SITE}/cards/widget-2026`, summary: 'Patch now.', site: SITE, fetchImpl: pdfNet(), update: { version: 4, changes: ['1 new KEV listing', '<b>1 new fix version</b>'] } });
  assert.equal(n, 1);
  assert.equal(emails[0].subject, 'Cutsign ▣ verdict card updated: Widget');
  assert.ok(emails[0].html.includes('Updated (version 4): 1 new KEV listing; &lt;b&gt;1 new fix version&lt;/b&gt;.'), emails[0].html);
  assert.ok(emails[0].text.includes('Updated (version 4): 1 new KEV listing;'));
  assert.equal(emails[0].attachments?.length, 1);
});

test('announceHandCards: a manifest card mailed once when fresh, marked without mail when old, never twice', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore();
  await store.insertSubscriber({ email: 'reader@example.test', token: 'a'.repeat(48), status: 'confirmed', requested_at: new Date(now).toISOString() });
  for (const c of CARDS) for (const id of c.story_ids) store._tables.stories.push({ id, run_id: 'r', ordinal: 1, title: c.title, raw_iocs: { exposure: null } });
  // a card with no brief story (carded on request) keeps its mark in a row of its own: the tests below
  // archived cards are out of the announcement, like the daily checks
  const storied = CARDS.filter((c) => c.status === 'active' && c.story_ids.length); const storyless = CARDS.filter((c) => c.status === 'active' && !c.story_ids.length);
  const newest = [...storied].sort((a, b) => b.date.localeCompare(a.date))[0];
  const at = Date.parse(newest.date) + 86400_000; // the day after the newest card's as-of date
  const net = pdfNet();
  const n = await announceHandCards(store, { now: at, site: SITE, fetchImpl: net });
  // a card with no story dated ahead of this test's clock is not out yet: it is neither mailed nor marked
  const out = storyless.filter((c) => Date.parse(c.date) - at <= 86400_000);
  const fresh = [...storied, ...out].filter((c) => at - Date.parse(c.date) < 3 * 86400_000);
  assert.ok(out.length, 'the manifest has cards with no brief story');
  assert.equal(n, fresh.length, 'one mail per fresh card'); assert.equal(emails.length, fresh.length);
  assert.ok(emails.some((m) => m.subject.includes(newest.title) && m.html.includes(`${SITE}${newest.url}`)));
  // a hand card's page ends .html; its PDF does not
  assert.ok(net.calls.includes(`${SITE}/cards/${newest.slug}.pdf`), JSON.stringify(net.calls));
  assert.ok(emails.every((m) => m.attachments?.[0]?.filename.startsWith('cutsign-')));
  // every active card with no story is marked in a row of its own, mailed or not
  assert.deepEqual(store._tables.card_checks.map((r) => r.slug).sort(), out.map((c) => ANNOUNCE_ROW + c.slug).sort());
  for (const c of storyless) assert.equal(emails.filter((m) => m.subject.includes(c.title)).length, fresh.includes(c) ? 1 : 0, c.slug);
  for (const c of storied) {
    const rows = await store.getStories(c.story_ids);
    assert.ok(rows.some((r) => r.raw_iocs?.hype?.card_announced), `${c.slug} marked`);
  }
  assert.equal(await announceHandCards(store, { now: at + 3600_000, site: SITE, fetchImpl: net }), 0, 'never twice');
  assert.equal(emails.length, fresh.length);
  assert.ok(!JSON.stringify(subscribeForm()).includes('@example.test\"') || subscribeForm().includes('placeholder="you@example.test"'), 'the form carries only the placeholder');
});

test('card PDF: rendered once per card, not per subscriber; anything but a real PDF leaves the mail link-only', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore();
  for (const who of ['a', 'b']) await store.insertSubscriber({ email: `${who}@example.test`, token: who.repeat(48), status: 'confirmed', requested_at: new Date(now).toISOString() });
  const card = { title: 'Widget', url: `${SITE}/cards/widget-2026`, site: SITE };
  const net = pdfNet();
  assert.equal(await notifyCardPublished(store, { ...card, fetchImpl: net }), 2);
  assert.equal(net.calls.length, 1, 'one render for both mails');
  assert.ok(emails.every((m) => m.attachments?.length === 1));
  const bad = {
    'a 502': () => new Response('render failed', { status: 502, headers: { 'content-type': 'text/plain' } }),
    'an HTML page': () => new Response('<html>', { status: 200, headers: { 'content-type': 'text/html' } }),
    'a PDF type with other bytes': () => new Response('<html>', { status: 200, headers: { 'content-type': 'application/pdf' } }),
    'an oversize file': () => new Response(Buffer.concat([PDF, Buffer.alloc(PDF_MAX_BYTES)]), { status: 200, headers: { 'content-type': 'application/pdf' } }),
    'a network error': () => { throw new TypeError('fetch failed'); },
  };
  for (const [what, answer] of Object.entries(bad)) {
    emails.length = 0;
    assert.equal(await notifyCardPublished(store, { ...card, fetchImpl: pdfNet(answer) }), 2, what);
    assert.ok(emails.every((m) => !m.attachments && !/attached/.test(m.html)), `${what}: link only`);
  }
  // nobody confirmed: nothing is rendered
  const empty = memoryStore(); const quiet = pdfNet();
  assert.equal(await notifyCardPublished(empty, { ...card, fetchImpl: quiet }), 0);
  assert.equal(quiet.calls.length, 0);
  // only this site's card URLs map to a PDF
  assert.deepEqual(cardPdfUrl(`${SITE}/cards/php2shell-2026.html`), { url: `${SITE}/cards/php2shell-2026.pdf`, slug: 'php2shell-2026' });
  assert.equal(cardPdfUrl(`${SITE}/?view=draft&id=1`), null);
  assert.equal(cardPdfUrl(`${SITE}/cards/../api/x`), null);
  assert.equal(await fetchCardPdf('not a url', { fetchImpl: quiet }), null);
});

test('Discord hears of a sign-up and of a confirmation: the address masked, the country and region only, and nothing for bots, bad addresses or repeats', async () => {
  const { emails, discord } = captureOutputs();
  const store = memoryStore();
  // masking: the first character and the domain; nothing that could carry markup or a mention
  assert.equal(maskEmail('Reader.Name+tag@Example.test '), 'r…@example.test');
  assert.equal(maskEmail('`@everyone.example.test'), '?…@everyone.example.test');
  assert.equal(maskEmail('a@b`c<d>.example.test'), 'a…@b?c?d?.example.test');
  assert.equal(maskEmail('nope'), '(no address)'); assert.equal(maskEmail(''), '(no address)');
  // geo: two short codes from the platform's headers; no city, no address, and nothing that is not a code
  assert.equal(roughGeo({ 'x-vercel-ip-country': 'US', 'x-vercel-ip-country-region': 'MD', 'x-vercel-ip-city': 'Example%20City', 'x-forwarded-for': '203.0.113.9' }), 'US-MD');
  assert.equal(roughGeo({ 'x-vercel-ip-country': 'de' }), 'DE');
  assert.equal(roughGeo({ 'x-vercel-ip-country': 'US', 'x-vercel-ip-country-region': '@everyone' }), 'US');
  assert.equal(roughGeo({ 'x-vercel-ip-country': 'somewhere <b>', 'x-vercel-ip-country-region': 'MD' }), 'location unknown');
  assert.equal(roughGeo({}), 'location unknown'); assert.equal(roughGeo(undefined), 'location unknown');

  await subscribe(store, { email: 'Reader.Name@Example.test', now, site: SITE, geo: 'US-MD' });
  assert.deepEqual(discord, ['Cutsign ✉ sign-up requested: `r…@example.test` from US-MD. Confirmation mail sent; nothing is mailed until the link is opened.']);
  assert.ok(!discord.join('\n').includes('reader.name'), 'the address itself never reaches Discord');
  // not for a bot, a bad address, or a capped flood
  await subscribe(store, { email: 'bot@example.test', honeypot: 'x', now, site: SITE, geo: 'US-MD' });
  await subscribe(store, { email: 'not an address', now, site: SITE, geo: 'US-MD' });
  assert.equal(discord.length, 1);
  // asking again before confirming: a new link, said as such
  await subscribe(store, { email: 'reader.name@example.test', now: now + 60_000, site: SITE });
  assert.equal(discord[1], 'Cutsign ✉ sign-up requested: `r…@example.test` from location unknown (asked before; a new confirmation link). Confirmation mail sent; nothing is mailed until the link is opened.');
  // confirmed: once, with the count; opening the link again says nothing
  const tok = tokenOf(emails.at(-1));
  assert.equal(await confirm(store, tok, { now: now + 120_000, geo: 'US-VA' }), 'confirmed');
  assert.equal(discord[2], 'Cutsign ✉ subscription confirmed: `r…@example.test` (link opened from US-VA). 1 confirmed subscriber now.');
  assert.equal(await confirm(store, tok, { now: now + 180_000, geo: 'US-VA' }), 'confirmed');
  assert.equal(discord.length, 3);
  // already subscribed and asking again: the reminder mail, no Discord line
  await subscribe(store, { email: 'reader.name@example.test', now: now + 240_000, site: SITE, geo: 'US-MD' });
  assert.equal(discord.length, 3);
  // a second reader: the count grows
  await subscribe(store, { email: 'second@example.test', now: now + 300_000, site: SITE, geo: 'GB-ENG' });
  await confirm(store, tokenOf(emails.at(-1)), { now: now + 360_000, geo: 'GB-ENG' });
  assert.equal(discord.at(-1), 'Cutsign ✉ subscription confirmed: `s…@example.test` (link opened from GB-ENG). 2 confirmed subscribers now.');
  // a store whose count cannot be read still confirms and still says so
  await subscribe(store, { email: 'third@example.test', now: now + 400_000, site: SITE });
  const broken = { ...store, listSubscribers: async () => { throw new Error('down'); } };
  assert.equal(await confirm(broken, tokenOf(emails.at(-1)), { now: now + 460_000 }), 'confirmed');
  assert.equal(discord.at(-1), 'Cutsign ✉ subscription confirmed: `t…@example.test` (link opened from location unknown).');
});

test('wiring: the sign-up form is on the daily page a visitor lands on, the cards list and every card page', () => {
  const page = readFileSync(new URL('../api/page.js', import.meta.url), 'utf8');
  // the daily page: the CISO view (the site's root) and the Analyst view, under the day's counts and above the
  // long parts (the developments since the brief, the brief itself); not the Agent view
  assert.ok(page.includes("const signUp = view === 'agent' ? '' : subscribeForm();"));
  assert.ok(page.includes('const inner = `${noDay}${hero}${jump}${signUp}${strip}<div class="w">${body}</div>`;'));
  // the cards list, and an AI-published card's page
  assert.ok(page.includes('<div class="w">${subscribeForm()}${partsHtml}</div>'));
  assert.equal(page.split('subscribeForm()').length - 1, 3, 'daily page, cards list, AI card page');
  // one form a page: its field has one id
  const form = subscribeForm();
  assert.equal(form.split('id="sub-e"').length - 1, 1);
  assert.match(form, /^<form class="sub" method="post" action="\/api\/subscribe">/);
  assert.ok(form.includes('name="website"') && form.includes('class="hp"'), 'the honeypot field');
  // never printed, and laid out by the site's own style
  assert.match(page, /@media print\{[\s\S]*?,form\.sub\{display:none!important\}/);
  // the form's style is the form's alone: the line under a page's heading has the same class name
  // (p.sub in .hero) and is neither boxed by it nor dropped from a printed page
  assert.ok(page.includes('.hero .sub{margin:4px 0 0;color:var(--mut);font-size:13px}'));
  const css = page.slice(page.indexOf('const STYLE = `'), page.indexOf('@media (max-width:600px)'));
  assert.ok(css.length > 1000, 'the style block was found');
  for (const rule of css.match(/(^|[\n,}])[^{}\n]*\.sub[^{}]*\{/g) || []) assert.ok(/form\.sub|\.hero \.sub/.test(rule), rule.trim());
  // a hand-written card is a static file: its script adds the same form, posting to the same place
  const life = readFileSync(new URL('../public/cards/lifecycle.js', import.meta.url), 'utf8');
  assert.ok(life.includes("f.action = '/api/subscribe'") && life.includes('name="email"') && life.includes('name="website"'));
});

test('wiring: the subscribe endpoint passes the request\'s rough location to both the sign-up and the confirmation', () => {
  const src = readFileSync(new URL('../api/subscribe.js', import.meta.url), 'utf8');
  assert.match(src, /subscribe\(store, \{ email: f\.email, honeypot: f\.website, geo: roughGeo\(req\.headers\) \}\)/);
  assert.match(src, /confirm\(store, conf, \{ geo: roughGeo\(req\.headers\) \}\)/);
});

// ---- hand-written cards with no brief story: the mark is a row of its own (card_checks, ANNOUNCE_ROW + slug) ----

const DAYMS = 86400_000;
const T0 = Date.parse('2026-12-22T15:00:00Z');
const handCard = (slug, date, story_ids = []) => ({ slug, title: `Card ${slug}`, date, lane: 'Patch now', summary: `Summary of ${slug}.`, cves: [], story_ids, status: 'active', source: 'hand', url: `/cards/${slug}.html` });
const reader = async (store) => store.insertSubscriber({ email: 'reader@example.test', token: 'c'.repeat(48), status: 'confirmed', requested_at: new Date(T0).toISOString() });
const annRows = (store) => store._tables.card_checks.filter((r) => r.slug.startsWith(ANNOUNCE_ROW));
const markOf = (store, slug) => annRows(store).find((r) => r.slug === ANNOUNCE_ROW + slug)?.state;

test('announceHandCards: a card with no story is mailed once when fresh, with its mark stored before the mail', async () => {
  const { emails, discord } = captureOutputs();
  const store = memoryStore(); await reader(store);
  const cards = [handCard('fresh-one', '2026-12-21'), handCard('old-one', '2026-12-01')];
  const seen = [];
  const watched = { ...store, claimCardAnnounce: async (slug, mark) => { seen.push({ slug, mails: emails.filter((m) => m.subject.includes(slug)).length, mark: { ...mark } }); return store.claimCardAnnounce(slug, mark); } };
  const net = pdfNet();
  assert.equal(await announceHandCards(watched, { now: T0, site: SITE, fetchImpl: net, cards }), 1);
  assert.equal(emails.length, 1);
  assert.equal(emails[0].to, 'reader@example.test');
  assert.ok(emails[0].subject.includes('new verdict card: Card fresh-one') && emails[0].html.includes(`${SITE}/cards/fresh-one.html`) && emails[0].html.includes('Hand-written one-page verdict.'));
  assert.ok(net.calls.includes(`${SITE}/cards/fresh-one.pdf`)); assert.equal(emails[0].attachments?.length, 1);
  // each was claimed with none of its own mail sent yet; the fresh one's count was still open at that moment
  assert.deepEqual(seen.map((x) => [x.slug, x.mails, x.mark.notified, x.mark.fresh]), [['fresh-one', 0, null, true], ['old-one', 0, 0, false]]);
  assert.deepEqual(markOf(store, 'fresh-one'), { at: new Date(T0).toISOString(), fresh: true, notified: 1, tries: 1 });
  assert.deepEqual(markOf(store, 'old-one'), { at: new Date(T0).toISOString(), fresh: false, notified: 0, tries: 1 });
  // one Discord line, for the card that was mailed; the old card is marked in silence
  assert.equal(discord.length, 1); assert.ok(discord[0].includes('fresh-one') && discord[0].includes('1 mail sent') && !discord[0].includes('@'), discord[0]);
  // never twice: not an hour later, not a day later, not after a re-issue moves its date
  assert.equal(await announceHandCards(store, { now: T0 + 3600_000, site: SITE, fetchImpl: net, cards }), 0);
  assert.equal(await announceHandCards(store, { now: T0 + DAYMS, site: SITE, fetchImpl: net, cards: [handCard('fresh-one', '2026-12-23'), handCard('old-one', '2026-12-23')] }), 0);
  assert.equal(emails.length, 1); assert.equal(discord.length, 1); assert.equal(annRows(store).length, 2);
});

test('announceHandCards: the freshness window is the same as for a card with a story', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore(); await reader(store);
  const edge = Date.parse('2026-12-20') + ANNOUNCE_WINDOW_DAYS * DAYMS;
  assert.equal(await announceHandCards(store, { now: edge, site: SITE, fetchImpl: pdfNet(), cards: [handCard('at-edge', '2026-12-20')] }), 0, 'exactly the window old: marked, not mailed');
  assert.equal(await announceHandCards(store, { now: edge - 1, site: SITE, fetchImpl: pdfNet(), cards: [handCard('inside', '2026-12-20')] }), 1);
  assert.equal(emails.length, 1); assert.equal(markOf(store, 'at-edge').notified, 0); assert.equal(markOf(store, 'inside').notified, 1);
});

test('announceHandCards: a card dated ahead of the clock is left alone until its day comes', async () => {
  const { emails, discord } = captureOutputs();
  const store = memoryStore(); await reader(store);
  const cards = [handCard('next-week', '2026-12-29'), handCard('tomorrow', '2026-12-23')];
  // 15:00 on Dec 22: Dec 23 00:00 is under a day ahead (the date is a day, the clock a moment), Dec 29 is not
  assert.equal(await announceHandCards(store, { now: T0, site: SITE, fetchImpl: pdfNet(), cards }), 1);
  assert.ok(emails[0].subject.includes('Card tomorrow')); assert.deepEqual(annRows(store).map((r) => r.slug), [ANNOUNCE_ROW + 'tomorrow']);
  assert.equal(await announceHandCards(store, { now: Date.parse('2026-12-29T09:00:00Z'), site: SITE, fetchImpl: pdfNet(), cards }), 1, 'mailed when its day comes');
  assert.equal(emails.length, 2); assert.equal(discord.length, 2);
});

test('announceHandCards: a mark that cannot be stored means no mail and one Discord line; the next sweep sends it', async () => {
  const { emails, discord } = captureOutputs();
  const store = memoryStore(); await reader(store);
  const cards = [handCard('fresh-one', '2026-12-21'), handCard('fresh-two', '2026-12-22'), handCard('old-one', '2026-12-01')];
  const broken = { ...store, claimCardAnnounce: async () => { throw new Error('db: connection refused'); } };
  assert.equal(await announceHandCards(broken, { now: T0, site: SITE, fetchImpl: pdfNet(), cards }), 0);
  assert.equal(emails.length, 0); assert.equal(annRows(store).length, 0);
  assert.equal(discord.length, 1, 'one line for the sweep, not one per card');
  assert.ok(discord[0].includes('fresh-one, fresh-two') && discord[0].includes('no mail was sent') && !discord[0].includes('old-one'), discord[0]);
  assert.equal(await announceHandCards(store, { now: T0 + 3600_000, site: SITE, fetchImpl: pdfNet(), cards }), 2);
  assert.equal(emails.length, 2);
});

test('announceHandCards: a card another sweep has just claimed is not mailed here', async () => {
  const { emails, discord } = captureOutputs();
  const store = memoryStore(); await reader(store);
  // this sweep read the marks before the other one inserted its own: the insert is what decides
  const raced = { ...store, listCardAnnounced: async () => [], claimCardAnnounce: async () => false };
  assert.equal(await announceHandCards(raced, { now: T0, site: SITE, fetchImpl: pdfNet(), cards: [handCard('fresh-one', '2026-12-21')] }), 0);
  assert.equal(emails.length, 0); assert.equal(discord.length, 0);
  // and the real store refuses a second insert of the same row
  assert.equal(await store.claimCardAnnounce('fresh-one', { at: 'x' }), true);
  assert.equal(await store.claimCardAnnounce('fresh-one', { at: 'y' }), false);
  assert.equal(markOf(store, 'fresh-one').at, 'x');
});

test('announceHandCards: a mark left without a mail count gets one second try, never a third', async () => {
  const { emails, discord } = captureOutputs();
  const store = memoryStore(); await reader(store);
  const cards = [handCard('fresh-one', '2026-12-21')];
  // the function stopped between the insert and the mail
  await store.claimCardAnnounce('fresh-one', { at: new Date(T0).toISOString(), fresh: true, notified: null, tries: 1 });
  assert.equal(await announceHandCards(store, { now: T0 + ANNOUNCE_STALL_MS - 1, site: SITE, fetchImpl: pdfNet(), cards }), 0, 'too soon: the first sweep may still be mailing');
  assert.equal(emails.length, 0);
  // the second try is stored before its mail goes out
  const seen = [];
  const watched = { ...store, putCardAnnounce: async (slug, mark) => { seen.push({ mails: emails.length, tries: mark.tries, notified: mark.notified }); return store.putCardAnnounce(slug, mark); } };
  assert.equal(await announceHandCards(watched, { now: T0 + ANNOUNCE_STALL_MS, site: SITE, fetchImpl: pdfNet(), cards }), 1);
  assert.deepEqual(seen, [{ mails: 0, tries: 2, notified: null }, { mails: 1, tries: 2, notified: 1 }]);
  assert.equal(emails.length, 1); assert.ok(discord[0].includes('second try'), discord[0]);
  assert.equal(await announceHandCards(store, { now: T0 + 5 * ANNOUNCE_STALL_MS, site: SITE, fetchImpl: pdfNet(), cards }), 0);
  // a second try that also stopped short is left alone: at most two attempts, ever
  const s2 = memoryStore(); await reader(s2);
  await s2.claimCardAnnounce('fresh-one', { at: new Date(T0).toISOString(), fresh: true, notified: null, tries: 2 });
  assert.equal(await announceHandCards(s2, { now: T0 + DAYMS, site: SITE, fetchImpl: pdfNet(), cards }), 0);
  // a second try whose count cannot be stored first is not made
  const s3 = memoryStore(); await reader(s3);
  await s3.claimCardAnnounce('fresh-one', { at: new Date(T0).toISOString(), fresh: true, notified: null, tries: 1 });
  assert.equal(await announceHandCards({ ...s3, putCardAnnounce: async () => { throw new Error('db: connection refused'); } }, { now: T0 + DAYMS, site: SITE, fetchImpl: pdfNet(), cards }), 0);
  assert.equal(emails.length, 1);
  // a mark that sent nothing because nobody is subscribed is a finished one
  const s4 = memoryStore();
  assert.equal(await announceHandCards(s4, { now: T0, site: SITE, fetchImpl: pdfNet(), cards }), 0);
  assert.equal(markOf(s4, 'fresh-one').notified, 0);
  await reader(s4);
  assert.equal(await announceHandCards(s4, { now: T0 + DAYMS, site: SITE, fetchImpl: pdfNet(), cards }), 0);
  assert.equal(emails.length, 1);
});

test('announceHandCards: marks that cannot be read hold back only the cards with no story; a card given a story later is not mailed again', async () => {
  const { emails } = captureOutputs();
  const store = memoryStore(); await reader(store);
  store._tables.stories.push({ id: 'st-1', run_id: 'r', ordinal: 1, title: 'A story', raw_iocs: {} });
  const cards = [handCard('with-story', '2026-12-21', ['st-1']), handCard('no-story', '2026-12-21')];
  const blind = { ...store, listCardAnnounced: async () => { throw new Error('db: connection refused'); } };
  assert.equal(await announceHandCards(blind, { now: T0, site: SITE, fetchImpl: pdfNet(), cards }), 1);
  assert.ok(emails[0].subject.includes('Card with-story')); assert.equal(annRows(store).length, 0);
  assert.ok((await store.getStories(['st-1']))[0].raw_iocs.hype.card_announced, 'the story row carries its mark as before');
  assert.equal(await announceHandCards(store, { now: T0 + 3600_000, site: SITE, fetchImpl: pdfNet(), cards }), 1, 'the card with no story, once the marks can be read');
  assert.equal(emails.length, 2);
  // the same card later linked to a brief story: its own mark still counts
  store._tables.stories.push({ id: 'st-2', run_id: 'r', ordinal: 2, title: 'Another story', raw_iocs: {} });
  assert.equal(await announceHandCards(store, { now: T0 + 2 * 3600_000, site: SITE, fetchImpl: pdfNet(), cards: [cards[0], handCard('no-story', '2026-12-22', ['st-2'])] }), 0);
  assert.equal(emails.length, 2);
});

test('announcement marks: their own rows, out of the stale-card check list and the coverage reader, asked for by card', async () => {
  const store = memoryStore();
  await store.putCardCheck('widget-2026', { flags: [] });
  await store.putCardCheck(DIGEST_ROW, { day: '2026-12-22' });
  await store.putCardCoverage('widget-2026', { checked_at: 'c' });
  await store.claimCardAnnounce('widget-2026', { at: 'a', notified: 0 });
  await store.claimCardAnnounce('other-2026', { at: 'b', notified: 2 });
  assert.deepEqual((await store.listCardChecks()).map((r) => r.slug).sort(), [DIGEST_ROW, 'widget-2026'].sort());
  assert.deepEqual(await store.listCardCoverage(['widget-2026', 'other-2026']), [{ slug: 'widget-2026', coverage: { checked_at: 'c' } }]);
  assert.deepEqual(await store.listCardAnnounced(['widget-2026']), [{ slug: 'widget-2026', mark: { at: 'a', notified: 0 } }]);
  assert.deepEqual(await store.listCardAnnounced([]), []);
  // the prefixes cannot collide with each other, with a card slug or with the digest row
  assert.ok(/^[A-Z]+-$/.test(ANNOUNCE_ROW) && ANNOUNCE_ROW !== COVERAGE_ROW && !ANNOUNCE_ROW.startsWith(COVERAGE_ROW) && !COVERAGE_ROW.startsWith(ANNOUNCE_ROW) && !DIGEST_ROW.startsWith(ANNOUNCE_ROW));
  assert.ok(CARDS.every((c) => /^[a-z0-9-]+$/.test(c.slug)));
  // the database store: the same three calls, by card, and the insert that a second sweep cannot repeat
  const db = readFileSync(new URL('../lib/db.js', import.meta.url), 'utf8');
  assert.ok(db.includes(".not('slug', 'like', `${COVERAGE_ROW}%`).not('slug', 'like', `${ANNOUNCE_ROW}%`).limit(1000)"), 'the check list leaves both kinds of own row out');
  assert.ok(db.includes(".select('slug,state').in('slug', slugs.map((s) => ANNOUNCE_ROW + s))"), 'marks are asked by card, never as a whole table');
  assert.ok(db.includes(".insert({ slug: ANNOUNCE_ROW + slug, state: mark, updated_at: nowIso() })") && db.includes("if (error.code === '23505') return false;"), 'the claim is an insert, and a duplicate key means another sweep has the card');
  assert.ok(readFileSync(new URL('../supabase/migrations/0008_card_checks.sql', import.meta.url), 'utf8').includes('slug        text primary key'), 'the primary key is what refuses the second insert');
});
