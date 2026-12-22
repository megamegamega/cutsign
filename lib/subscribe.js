// Subscriptions: an address signs up on the site, confirms by link, and gets the daily read each
// morning (a copy of the operator's, lib/pipeline.js), one mail per new verdict card (AI-published by
// lib/hype.js, or hand-written and announced when it first appears in the manifest) and one when a
// published AI card is re-issued for a major fact (never more than one mail per card a UTC day),
// each with an unsubscribe link and List-Unsubscribe headers. The address is stored
// in the card_subscribers table (migration 0006; the shared Supabase project already has a "subscribers" table that belongs to another app) for this and nothing else: it is never rendered on a
// page, never written to a log line, never sent anywhere but the mail sender. The operator's Discord
// hears of a sign-up and of a confirmation with the address masked (its first character and its
// domain: maskEmail) and the country and region the request came from (roughGeo, from the platform's
// headers; no city, no IP address, nothing stored). No model is involved.

import { randomBytes } from 'node:crypto';
import { sendMail } from './email.js';
import { postDiscord } from './discord.js';
import { activeCards } from './cards.js';
import { fetchCardPdf } from './pdf.js';

const SITE = () => process.env.PUBLIC_BASE_URL || 'https://cutsign.vercel.app';
const DAY = 86_400_000;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export const MAX_REQUESTS_PER_HOUR = 30;     // sign-up requests, site-wide: a flood of addresses is a bot, not readers
export const ANNOUNCE_WINDOW_DAYS = 3;       // a hand-written card older than this when first seen is marked, not mailed
export const ANNOUNCE_STALL_MS = 30 * 60_000; // a story-less card's mark still without a mail count after this long gets its one second try
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i;
const TOKEN_RE = /^[a-f0-9]{48}$/;

export const normalizeEmail = (s) => String(s || '').trim().toLowerCase().slice(0, 254);
export const validEmail = (s) => EMAIL_RE.test(normalizeEmail(s));
export const validToken = (s) => TOKEN_RE.test(String(s || ''));
const newToken = () => randomBytes(24).toString('hex');

/** An address as the operator's Discord sees it: the first character and the domain, `a…@example.test`. Nothing else of it leaves the table. */
export function maskEmail(email) {
  const addr = normalizeEmail(email); const at = addr.lastIndexOf('@');
  if (at < 1) return '(no address)';
  const first = /^[a-z0-9]$/.test(addr[0]) ? addr[0] : '?';
  return `${first}…@${addr.slice(at + 1).replace(/[^a-z0-9.-]/g, '?').slice(0, 60)}`;
}
/**
 * Where a request came from, roughly: the country and region the platform resolved for it (Vercel's
 * x-vercel-ip-country and x-vercel-ip-country-region headers), as "US-MD" or "US". Never the city or the
 * IP address; a value that is not a short code is dropped, so nothing a client sends reaches Discord.
 */
export function roughGeo(headers = {}) {
  const h = (k) => String(headers?.[k] || '').trim().toUpperCase();
  const country = /^[A-Z]{2}$/.test(h('x-vercel-ip-country')) ? h('x-vercel-ip-country') : '';
  const region = /^[A-Z0-9]{1,3}$/.test(h('x-vercel-ip-country-region')) ? h('x-vercel-ip-country-region') : '';
  return country ? (region ? `${country}-${region}` : country) : 'location unknown';
}
const tell = async (line) => { try { await postDiscord(line); } catch { /* a sign-up never fails on a notice */ } };

/** The two links a token opens. */
export const links = (token, site = SITE()) => ({ confirm: `${site}/api/subscribe?confirm=${token}`, unsubscribe: `${site}/api/subscribe?unsub=${token}` });
const unsubHeaders = (l) => ({ 'List-Unsubscribe': `<${l.unsubscribe}>`, 'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click' });
const footer = (l) => ({
  html: `<p style="color:#777;font-size:12px">You subscribed to Cutsign mail: the daily report, each new verdict card and its major updates. <a href="${esc(l.unsubscribe)}">Unsubscribe</a> any time. Public OSINT only; nothing here is reviewed by a person before it is sent.</p>`,
  text: `\n\nYou subscribed to Cutsign mail: the daily report, each new verdict card and its major updates. Unsubscribe: ${l.unsubscribe}\nPublic OSINT only.`,
});

/**
 * A sign-up request from the site. Returns { status }: 'pending' (confirmation mail sent),
 * 'confirmed' (already subscribed; a reminder with the unsubscribe link is sent instead),
 * 'invalid', 'bot' (honeypot filled) or 'capped'. The page shown for bot/capped is the pending one.
 */
export async function subscribe(store, { email, honeypot = '', now = Date.now(), site = SITE(), geo = 'location unknown' } = {}) {
  if (honeypot) return { status: 'bot' };
  const addr = normalizeEmail(email);
  if (!validEmail(addr)) return { status: 'invalid' };
  const at = new Date(now).toISOString();
  const existing = await store.getSubscriberByEmail(addr);
  if (existing?.status === 'confirmed') {
    const l = links(existing.token, site);
    const f = footer(l);
    await sendMail({ to: addr, subject: 'Cutsign: you are already subscribed', headers: unsubHeaders(l),
      html: `<p>This address is already subscribed to Cutsign mail (the daily report and verdict cards), so nothing changed.</p>${f.html}`, text: `This address is already subscribed to Cutsign mail (the daily report and verdict cards), so nothing changed.${f.text}` });
    return { status: 'confirmed' };
  }
  if (!existing && (await store.countSubscribersSince(new Date(now - 3600_000).toISOString())) >= MAX_REQUESTS_PER_HOUR) return { status: 'capped' };
  const token = newToken();
  if (existing) await store.updateSubscriber(existing.id, { token, status: 'pending', requested_at: at });
  else await store.insertSubscriber({ email: addr, token, status: 'pending', requested_at: at });
  const l = links(token, site);
  await sendMail({ to: addr, subject: 'Cutsign: confirm your subscription',
    html: `<p>Someone, we hope you, asked for Cutsign by email: the daily report each morning, and a message each time a verdict card is published or materially updated.</p><p><a href="${esc(l.confirm)}">Confirm the subscription</a></p><p style="color:#777;font-size:12px">If that was not you, ignore this message: nothing is sent without this confirmation. Cards: <a href="${esc(site)}/?view=cards">${esc(site)}/?view=cards</a></p>`,
    text: `Someone, we hope you, asked for Cutsign by email: the daily report each morning, and a message each time a verdict card is published or materially updated.\n\nConfirm: ${l.confirm}\n\nIf that was not you, ignore this message: nothing is sent without this confirmation.` });
  await tell(`Cutsign ✉ sign-up requested: \`${maskEmail(addr)}\` from ${geo}${existing ? ' (asked before; a new confirmation link)' : ''}. Confirmation mail sent; nothing is mailed until the link is opened.`);
  return { status: 'pending' };
}

/** A confirmation link. Returns 'confirmed' (now or already) or null when the token is unknown or spent. */
export async function confirm(store, token, { now = Date.now(), geo = 'location unknown' } = {}) {
  if (!validToken(token)) return null;
  const row = await store.getSubscriberByToken(token);
  if (!row || row.status === 'unsubscribed') return null;
  if (row.status !== 'confirmed') {
    await store.updateSubscriber(row.id, { status: 'confirmed', confirmed_at: new Date(now).toISOString() });
    // the link is opened by whoever opens it first: a mail gateway's scanner as readily as the person
    let total = '';
    try { const n = (await store.listSubscribers({ status: 'confirmed' })).length; total = ` ${n} confirmed subscriber${n === 1 ? '' : 's'} now.`; } catch { /* the count is a courtesy */ }
    await tell(`Cutsign ✉ subscription confirmed: \`${maskEmail(row.email)}\` (link opened from ${geo}).${total}`);
  }
  return 'confirmed';
}

/** Turns a subscription off by its token (the one-click POST, or the button on the page the link opens). Returns true when the token is a row's. */
export async function unsubscribe(store, token, { now = Date.now() } = {}) {
  if (!validToken(token)) return false;
  const row = await store.getSubscriberByToken(token);
  if (!row) return false;
  if (row.status !== 'unsubscribed') await store.updateSubscriber(row.id, { status: 'unsubscribed', unsubscribed_at: new Date(now).toISOString() });
  return true;
}

/**
 * What a request to the unsubscribe link does. Only a POST turns the mail off: the one-click
 * List-Unsubscribe POST a mail client sends, or the button on the page the link opens. Opening the
 * link (GET) changes nothing and answers 'ask', because mail gateways and link scanners open every
 * link in a message before a person sees it, and that must not unsubscribe anyone.
 * Returns the page to show: 'ask', 'unsubscribed' or 'unknown'.
 */
export async function unsubscribeRequest(store, token, method = 'GET', { now = Date.now() } = {}) {
  if (!validToken(token)) return 'unknown';
  if (String(method).toUpperCase() === 'POST') return (await unsubscribe(store, token, { now })) ? 'unsubscribed' : 'unknown';
  const row = await store.getSubscriberByToken(token);
  if (!row) return 'unknown';
  return row.status === 'unsubscribed' ? 'unsubscribed' : 'ask';
}

/**
 * One mail per confirmed subscriber about a card that just went live, or (with `update`:
 * { version, changes }) about a published card re-issued for a major fact, with the card attached
 * as a PDF (rendered once, at /cards/<slug>.pdf; lib/pdf.js). A PDF that cannot be had leaves the
 * mail as it was, link only. Never throws; a failed send is counted, not retried (the card is on the
 * site either way). Returns the number sent.
 */
export async function notifyCardPublished(store, { title, url, summary = '', lane = '', priority = '', kind = 'ai', update = null, site = SITE(), fetchImpl = fetch } = {}) {
  let subs = [];
  try { subs = await store.listSubscribers({ status: 'confirmed' }); } catch { return 0; } // table missing: nobody to tell
  if (!subs.length) return 0;
  const chips = [lane, priority].filter(Boolean).join(' · ');
  const made = kind === 'ai' ? 'AI-generated and published automatically by the pipeline, not reviewed by a person; re-issued in place as the evidence changes.' : 'Hand-written one-page verdict.';
  const changes = (update?.changes || []).map((x) => String(x)).filter(Boolean).slice(0, 12);
  const what = !update ? '' : `Updated${update.version ? ` (version ${update.version})` : ''}${changes.length ? `: ${changes.join('; ')}` : ''}.`;
  const pdf = await fetchCardPdf(url, { fetchImpl });
  const pdfNote = pdf ? 'The card is attached as a PDF; the link always has its current version.' : '';
  let sent = 0;
  for (const s of subs) {
    const l = links(s.token, site);
    const f = footer(l);
    try {
      await sendMail({ to: s.email, subject: `Cutsign ▣ ${update ? 'verdict card updated' : 'new verdict card'}: ${title}`, headers: unsubHeaders(l), attachments: pdf ? [pdf] : null,
        html: `<p><b><a href="${esc(url)}">${esc(title)}</a></b>${chips ? ` <span style="color:#777">· ${esc(chips)}</span>` : ''}</p>${what ? `<p><b>${esc(what)}</b></p>` : ''}${summary ? `<p>${esc(summary)}</p>` : ''}<p style="color:#777;font-size:12px">${esc(made)}${pdfNote ? ` ${esc(pdfNote)}` : ''}</p>${f.html}`,
        text: `${title}${chips ? ` · ${chips}` : ''}\n${url}\n\n${what ? `${what}\n\n` : ''}${summary}\n\n${made}${pdfNote ? ` ${pdfNote}` : ''}${f.text}` });
      sent++;
    } catch { /* one address failing never blocks the rest */ }
  }
  return sent;
}

/**
 * The daily read, copied to every confirmed subscriber: the operator's message as rendered, plus the
 * unsubscribe footer and List-Unsubscribe headers. `skip`: addresses that already have it (the
 * operator's own). Never throws; a failed send is counted out, not retried. Returns the number sent.
 */
export async function notifyDailyReport(store, { subject, html, text = '', skip = [], site = SITE() } = {}) {
  let subs = [];
  try { subs = await store.listSubscribers({ status: 'confirmed' }); } catch { return 0; } // table missing: nobody to tell
  const have = new Set(skip.filter(Boolean).map(normalizeEmail));
  let sent = 0;
  for (const s of subs) {
    if (have.has(normalizeEmail(s.email))) continue;
    have.add(normalizeEmail(s.email));
    const l = links(s.token, site);
    const f = footer(l);
    const end = String(html).lastIndexOf('</div></body></html>');
    try {
      await sendMail({ to: s.email, subject, headers: unsubHeaders(l), html: end < 0 ? `${html}${f.html}` : `${html.slice(0, end)}${f.html}${html.slice(end)}`, text: `${text}${f.text}` });
      sent++;
    } catch { /* one address failing never blocks the rest */ }
  }
  return sent;
}

/**
 * Hand-written cards are published by a commit, so the pipeline notices them here: every active
 * manifest card not yet announced is mailed once (when its as-of date is recent; an older card
 * first seen is marked without mail), and the mark is written on the card's story row, the same
 * row that carries its coverage check. A card with no story ids (carded on request, no brief story)
 * has no such row: its mark is a row of its own (announceStoryless below). Runs with the coverage
 * sweep. Returns the number of mails.
 */
export async function announceHandCards(store, { now = Date.now(), site = SITE(), fetchImpl = fetch, cards = activeCards() } = {}) {
  let rows = [];
  try { rows = await store.getStories(cards.flatMap((c) => c.story_ids)); } catch { return 0; }
  // the own-row marks, by card slug; null when they could not be read (cards with a story go on as before)
  let own = null;
  try { own = new Map((await store.listCardAnnounced(cards.map((c) => c.slug))).map((r) => [r.slug, r.mark || {}])); } catch { own = null; }
  let sent = 0;
  const unrecorded = [];
  for (const card of cards) {
    if (!card.story_ids.length) {
      if (own) sent += await announceStoryless(store, card, own.get(card.slug) || null, { now, site, fetchImpl, unrecorded });
      continue;
    }
    if (own?.has(card.slug)) continue; // announced before it was linked to a story: never a second time
    const mine = rows.filter((r) => card.story_ids.includes(r.id));
    if (!mine.length || mine.some((r) => r.raw_iocs?.hype?.card_announced)) continue;
    const holder = mine.find((r) => r.raw_iocs?.hype?.card_coverage) || mine.find((r) => r.id === card.story_ids.at(-1)) || mine[0];
    const fresh = now - Date.parse(card.date) < ANNOUNCE_WINDOW_DAYS * DAY;
    const n = fresh ? await notifyCardPublished(store, { title: card.title, url: `${site}${card.url}`, summary: card.summary, lane: card.lane, kind: 'hand', site, fetchImpl }) : 0;
    try { await store.updateStory(holder.id, { raw_iocs: { ...(holder.raw_iocs || {}), hype: { ...(holder.raw_iocs?.hype || {}), card_announced: { at: new Date(now).toISOString(), notified: n, fresh } } } }); } catch { /* re-tried next sweep */ }
    sent += n;
  }
  if (unrecorded.length) { try { await postDiscord(`Cutsign ⚠ new hand-written card${unrecorded.length === 1 ? '' : 's'} not announced to subscribers: the mark could not be stored for ${unrecorded.join(', ')}, so no mail was sent (a mail without its mark would go out again at every sweep). Tried again at the next sweep`); } catch { /* the sweep goes on */ } }
  return sent;
}

/**
 * One hand-written card that has no brief story. Its mark is a row of its own (store.claimCardAnnounce),
 * inserted BEFORE any mail: only the sweep whose insert succeeds goes on, so two sweeps at once send one
 * announcement, and a mark that cannot be stored means no mail (said on Discord) and never a mail at
 * every sweep. A fresh card is then mailed and the count written back; an older card first seen is
 * marked without mail, and one dated more than a day ahead of the clock is left for its day. A mark left without a count (the function stopped between the insert and the
 * mail) is tried once more after ANNOUNCE_STALL_MS, the second try stored first: never a third.
 * Returns the number of mails.
 */
async function announceStoryless(store, card, mark, { now, site, fetchImpl, unrecorded }) {
  if (Date.parse(card.date) - now > DAY) return 0; // dated ahead of the clock (a mistyped date, or a test's clock): not out yet, seen when its day comes
  const fresh = now - Date.parse(card.date) < ANNOUNCE_WINDOW_DAYS * DAY;
  const at = new Date(now).toISOString();
  let next;
  if (!mark) {
    next = { at, fresh, notified: fresh ? null : 0, tries: 1 };
    let mine = false;
    try { mine = await store.claimCardAnnounce(card.slug, next); } catch { if (fresh) unrecorded.push(card.slug); return 0; }
    if (!mine || !fresh) return 0;
  } else {
    const stalled = mark.fresh && mark.notified == null && (mark.tries || 1) < 2 && now - Date.parse(mark.at) >= ANNOUNCE_STALL_MS;
    if (!stalled) return 0;
    next = { ...mark, tries: 2, retried_at: at };
    try { await store.putCardAnnounce(card.slug, next); } catch { return 0; }
  }
  const n = await notifyCardPublished(store, { title: card.title, url: `${site}${card.url}`, summary: card.summary, lane: card.lane, kind: 'hand', site, fetchImpl });
  try { await store.putCardAnnounce(card.slug, { ...next, notified: n }); } catch { /* the mark stands: the card is not mailed again */ }
  try { await postDiscord(`Cutsign ▣ hand-written card ${card.slug} announced to subscribers: ${n} mail${n === 1 ? '' : 's'} sent${next.tries === 2 ? ' (second try: the first one stopped before its mails were counted)' : ''}`); } catch { /* the sweep goes on */ }
  return n;
}

/** The sign-up form, for the daily page (CISO and Analyst views), the cards index and every card page (a hand-written card adds its own copy: public/cards/lifecycle.js). The second field is a honeypot. */
export function subscribeForm() {
  return `<form class="sub" method="post" action="/api/subscribe"><label for="sub-e"><b>Email me the daily report and each new verdict card</b></label>`
    + `<div><input id="sub-e" type="email" name="email" required maxlength="254" placeholder="you@example.test" autocomplete="email">`
    + `<input type="text" name="website" tabindex="-1" autocomplete="off" aria-hidden="true" class="hp"><button type="submit">Subscribe</button></div>`
    + `<span class="s">The daily report each morning, one mail per new card and one when a card changes materially, after you confirm by link; an unsubscribe link in every mail. The address is used for nothing else.</span></form>`;
}

const shell = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Cutsign — ${esc(title)}</title>`
  + `<style>body{margin:0;background:#0f1115;color:#e6e8ee;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}main{max-width:560px;margin:14vh auto 0;padding:0 20px}h1{font-size:22px;margin:0 0 10px}p{color:#a9afbd}a{color:#8ab4ff}.brand{font-weight:800;letter-spacing:.08em;font-size:12px;color:#a9afbd}button{font:inherit;font-weight:600;background:#8ab4ff;color:#0f1115;border:0;border-radius:6px;padding:9px 16px;cursor:pointer}</style></head>`
  + `<body><main><div class="brand">CUTSIGN</div><h1>${esc(title)}</h1>${body}<p><a href="/?view=cards">Verdict cards</a> · <a href="/">Cutsign</a></p></main></body></html>`;

/** The page the unsubscribe link opens: one button, which POSTs. Nothing changes until it is pressed. Never echoes the address. */
export function unsubscribeAskPage(token) {
  if (!validToken(token)) return resultPage('unknown');
  return shell('Stop the mail?', `<p>Press the button to stop Cutsign mail (the daily report and verdict cards) to this address. Nothing changes until you do.</p><form method="post" action="/api/subscribe?unsub=${token}"><button type="submit">Unsubscribe</button></form>`);
}

/** The page /api/subscribe answers with, by outcome. Never echoes the address. */
export function resultPage(kind) {
  const text = {
    pending: ['Check your inbox', 'A confirmation link is on its way. Nothing is sent until you open it.'],
    bot: ['Check your inbox', 'A confirmation link is on its way. Nothing is sent until you open it.'],
    capped: ['Check your inbox', 'A confirmation link is on its way. Nothing is sent until you open it.'],
    confirmed: ['Subscribed', 'You will get the daily report each morning, and one email each time a verdict card is published or materially updated. Every mail carries an unsubscribe link.'],
    invalid: ['That does not look like an email address', 'Go back and check the spelling.'],
    unsubscribed: ['Unsubscribed', 'No more Cutsign mail to this address. Sign up again from the cards page any time.'],
    unknown: ['This link is not valid any more', 'It was already used, or a newer request replaced it. Sign up again from the cards page if you want the mail.'],
    unavailable: ['Subscriptions are not available yet', 'The site is not set up for them at the moment. Try again later.'],
  }[kind] || ['Something went wrong', 'Try again from the cards page.'];
  return shell(text[0], `<p>${esc(text[1])}</p>`);
}
