// In-memory store with the same interface as supabaseStore() — for tests and offline dry runs.

import { randomUUID } from 'node:crypto';
import { passesIcsPrefilter } from './ics.js';
import { passesPqcPrefilter } from './pqc.js';
import { COVERAGE_ROW, ANNOUNCE_ROW } from './cards.js';

export function memoryStore() {
  const t = { briefs: [], runs: [], stories: [], sources: [], behaviors: [], evidence: [], iocs: [], story_iocs: [], watches: [], watch_events: [], card_drafts: [], subscribers: [], llm_jobs: [], card_checks: [], site_renders: [] };
  const clone = (x) => (x == null ? x : structuredClone(x));
  const nowIso = () => new Date().toISOString();

  return {
    _tables: t,

    async briefExists(messageId) { return t.briefs.some((b) => b.message_id === messageId); },
    async acceptedBriefForDate(date) { return clone(t.briefs.find((b) => b.brief_date === date && b.status === 'accepted')) || null; },
    async insertBrief(row) {
      if (t.briefs.some((b) => b.message_id === row.message_id)) return null;
      const r = { id: randomUUID(), status: 'accepted', urls: [], created_at: nowIso(), ...row };
      t.briefs.push(r); return clone(r);
    },
    async getBrief(id) { return clone(t.briefs.find((b) => b.id === id)); },
    // as lib/db.js reads it: the row without the mail (raw_mime, clean_text, urls)
    async getBriefHead(id) { const b = t.briefs.find((x) => x.id === id); if (!b) return undefined; const { raw_mime, clean_text, urls, ...head } = clone(b); return head; },
    async listBriefDates(ids) { return t.briefs.filter((b) => ids.includes(b.id)).map((b) => ({ id: b.id, brief_date: b.brief_date ?? null, received_at: b.received_at ?? null })); },
    async updateBrief(id, patch) { Object.assign(t.briefs.find((b) => b.id === id), patch); },

    async insertRun(row) {
      const r = { id: randomUUID(), stage: 'received', attempts: 0, dry: false, lease_until: null, started_at: nowIso(),
        counts: {}, tokens_in: 0, tokens_out: 0, cost_usd: 0, ...row };
      t.runs.push(r); return clone(r);
    },
    async getRun(id) { return clone(t.runs.find((r) => r.id === id)); },
    async updateRun(id, patch) { Object.assign(t.runs.find((r) => r.id === id), patch, { updated_at: nowIso() }); },
    async listOpenRuns() {
      return clone(t.runs.filter((r) => (r.stage !== 'sent' && r.stage !== 'failed') || (r.stage === 'failed' && r.attempts < 3)));
    },
    async claimRun(id, seconds) {
      const r = t.runs.find((x) => x.id === id);
      if (r.lease_until && new Date(r.lease_until) > new Date()) return null;
      r.lease_until = new Date(Date.now() + seconds * 1000).toISOString();
      return clone(r);
    },
    async releaseRun(id) { t.runs.find((r) => r.id === id).lease_until = null; },
    async monthCostUsd() { return [...t.runs, ...t.watch_events, ...t.card_drafts].reduce((s, r) => s + Number(r.cost_usd || 0), 0); },

    async insertCardDraft(row) { const r = { id: randomUUID(), created_at: nowIso(), status: 'draft', promoted_slug: null, ...clone(row) }; t.card_drafts.push(r); return clone(r); },
    async getCardDraft(id) { return clone(t.card_drafts.find((d) => d.id === id)) || null; },
    async listCardDrafts({ storyIds = null, status = null, limit = 20, columns = '*', archived = null, slug = null } = {}) {
      const rows = clone(t.card_drafts.filter((d) => (!status || d.status === status) && (!storyIds || d.thread_ids.some((i) => storyIds.includes(i)))
        && (!slug || d.promoted_slug === slug) && (archived === null || !!d.draft?.archived_on === archived))
        .sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, limit));
      // `columns` as lib/db.js sends it: plain names, and `draft->key`, which arrives as a top-level `key`.
      // Honored here so a short read is tested with exactly the fields the database returns for it.
      if (columns === '*') return rows;
      const specs = columns.split(',').map((c) => c.trim());
      return rows.map((r) => Object.fromEntries(specs.map((c) => { const m = c.match(/^(\w+)->>?(\w+)$/); return m ? [m[2], r[m[1]]?.[m[2]] ?? null] : [c, r[c] ?? null]; })));
    },
    async updateCardDraft(id, patch) { Object.assign(t.card_drafts.find((d) => d.id === id), clone(patch)); },

    async insertRender(row) { t.site_renders.push({ id: t.site_renders.length + 1, ...clone(row) }); },
    async listRenders({ since, until, limit = 20000 } = {}) { return clone(t.site_renders.filter((r) => r.at >= since && r.at < until).sort((a, b) => a.at.localeCompare(b.at)).slice(0, limit).map(({ id, ...r }) => r)); },
    async countRenders({ since, until } = {}) { return t.site_renders.filter((r) => r.at >= since && r.at < until && r.status !== 302).length; },
    async pruneRenders(before) { t.site_renders = t.site_renders.filter((r) => r.at >= before); },
    async insertJob(row) { const r = { id: randomUUID(), created_at: nowIso(), status: 'pending', payload: {}, cost_usd: 0, ...clone(row) }; t.llm_jobs.push(r); return clone(r); },
    async listJobs({ status = 'pending', kind = null, limit = 100 } = {}) {
      return clone(t.llm_jobs.filter((j) => (!status || j.status === status) && (!kind || j.kind === kind)).sort((a, b) => a.created_at.localeCompare(b.created_at)).slice(0, limit));
    },
    async updateJob(id, patch) { Object.assign(t.llm_jobs.find((j) => j.id === id), clone(patch)); },
    async lastFinishedJob(schemaName) {
      const j = t.llm_jobs.filter((x) => x.finished_at && String(x.custom_id).startsWith(`${schemaName}-`)).sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
      return j ? { outcome: j.outcome ?? null, finished_at: j.finished_at, model: j.model ?? null, grammarless: j.payload?.grammarless ?? null, batch_error: j.payload?.batch_error ?? null } : null;
    },

    async listCardChecks() { return clone(t.card_checks.filter((r) => !r.slug.startsWith(COVERAGE_ROW) && !r.slug.startsWith(ANNOUNCE_ROW))); },
    async listCardAnnounced(slugs = []) {
      return clone(t.card_checks.filter((r) => r.slug.startsWith(ANNOUNCE_ROW) && slugs.includes(r.slug.slice(ANNOUNCE_ROW.length))).map((r) => ({ slug: r.slug.slice(ANNOUNCE_ROW.length), mark: r.state })));
    },
    async claimCardAnnounce(slug, mark) {
      if (t.card_checks.some((r) => r.slug === ANNOUNCE_ROW + slug)) return false;
      t.card_checks.push({ slug: ANNOUNCE_ROW + slug, state: clone(mark), updated_at: nowIso() }); return true;
    },
    async putCardAnnounce(slug, mark) { return this.putCardCheck(ANNOUNCE_ROW + slug, mark); },
    async listCardCoverage(slugs = []) {
      return clone(t.card_checks.filter((r) => r.slug.startsWith(COVERAGE_ROW) && slugs.includes(r.slug.slice(COVERAGE_ROW.length))).map((r) => ({ slug: r.slug.slice(COVERAGE_ROW.length), coverage: r.state })));
    },
    async putCardCoverage(slug, coverage) { return this.putCardCheck(COVERAGE_ROW + slug, coverage); },
    async putCardCheck(slug, state) {
      const row = t.card_checks.find((r) => r.slug === slug);
      if (row) Object.assign(row, { state: clone(state), updated_at: nowIso() }); else t.card_checks.push({ slug, state: clone(state), updated_at: nowIso() });
    },

    async getSubscriberByEmail(email) { return clone(t.subscribers.find((s) => s.email === email)) || null; },
    async getSubscriberByToken(token) { return clone(t.subscribers.find((s) => s.token === token)) || null; },
    async insertSubscriber(row) {
      if (t.subscribers.some((s) => s.email === row.email || s.token === row.token)) throw new Error('duplicate key value violates unique constraint');
      const r = { id: randomUUID(), created_at: nowIso(), requested_at: nowIso(), status: 'pending', confirmed_at: null, unsubscribed_at: null, ...clone(row) };
      t.subscribers.push(r); return clone(r);
    },
    async updateSubscriber(id, patch) { Object.assign(t.subscribers.find((s) => s.id === id), clone(patch)); },
    async listSubscribers({ status = 'confirmed', limit = 1000 } = {}) { return clone(t.subscribers.filter((s) => s.status === status).slice(0, limit)); },
    async countSubscribersSince(iso) { return t.subscribers.filter((s) => s.requested_at >= iso).length; },

    async listRecentSentRuns() { return clone(t.runs.filter((r) => r.stage === 'sent' && !r.dry)); },
    async sentRunForDate(date) {
      const dated = t.briefs.filter((b) => b.brief_date === date);
      const ids = (dated.length ? dated : t.briefs.filter((b) => !b.brief_date && String(b.received_at || '').slice(0, 10) === date)).map((b) => b.id);
      return clone(t.runs.filter((r) => r.stage === 'sent' && !r.dry && ids.includes(r.brief_id))
        .sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)))[0]) || null;
    },
    async listActorStories() {
      const runOf = (s) => t.runs.find((r) => r.id === s.run_id);
      const sent = t.stories.filter((s) => s.status === 'extracted' && runOf(s)?.stage === 'sent' && !runOf(s).dry).map((s) => {
        const b = t.briefs.find((x) => x.id === runOf(s).brief_id) || {};
        return { ...s, brief_date: b.brief_date || String(b.received_at || s.created_at).slice(0, 10), run_started: runOf(s).started_at };
      });
      const newest = new Map();
      for (const r of sent) if (!newest.has(r.brief_date) || r.run_started > newest.get(r.brief_date).run_started) newest.set(r.brief_date, r);
      return clone(sent.filter((r) => newest.get(r.brief_date).run_id === r.run_id)
        .map(({ id, run_id, title, summary, threat_actor, malware_family, updates_story_id, created_at, brief_date }) => ({ id, run_id, title, summary, threat_actor, malware_family, updates_story_id: updates_story_id || null, created_at, brief_date })));
    },
    async listIcsStories(limit = 300) { return this.listTaggedStories(passesIcsPrefilter, limit); },
    async listPqcStories(limit = 300) { return this.listTaggedStories(passesPqcPrefilter, limit); },
    async listTaggedStories(passes, limit = 300) {
      const runOf = (s) => t.runs.find((r) => r.id === s.run_id);
      const sent = t.stories.filter((s) => s.status === 'extracted' && passes(s) && runOf(s)?.stage === 'sent' && !runOf(s).dry).map((s) => {
        const b = t.briefs.find((x) => x.id === runOf(s).brief_id) || {};
        return { ...s, brief_date: b.brief_date || String(b.received_at || s.created_at).slice(0, 10), run_started: runOf(s).started_at };
      });
      const newest = new Map();
      for (const r of sent) if (!newest.has(r.brief_date) || r.run_started > newest.get(r.brief_date)) newest.set(r.brief_date, r.run_started);
      return clone(sent.filter((r) => newest.get(r.brief_date) === r.run_started)
        .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, limit)
        .map(({ id, run_id, title, summary, priority, selected, severity, cves, attack_techniques, sector_relevance, threat_actor, malware_family, created_at, updates_story_id, brief_date }) => ({
          id, run_id, title, summary, priority, selected, severity, cves, attack_techniques, sector_relevance, threat_actor, malware_family, created_at, updates_story_id: updates_story_id || null,
          ioc_count: t.story_iocs.filter((x) => x.story_id === id).length, brief_date })));
    },
    async listActiveWatches() { return clone(t.watches.filter((w) => w.status === 'active')); },
    async insertWatch(row) { const r = { id: randomUUID(), created_at: nowIso(), status: 'active', state: {}, ...row }; t.watches.push(r); return clone(r); },
    async updateWatch(id, patch) { Object.assign(t.watches.find((w) => w.id === id), clone(patch)); },
    async watchFacts(storyIds) { return clone(t.watches.filter((w) => storyIds.includes(w.story_id)).map(({ story_id, status, expires_at, last_change_at }) => ({ story_id, status, expires_at, last_change_at }))); },
    async insertWatchEvents(rows) { for (const r of rows) t.watch_events.push({ id: randomUUID(), created_at: nowIso(), notified_at: null, digested_at: null, ...clone(r) }); },
    async listWatchEvents({ pendingAlert = false, undigested = false, since = null } = {}) {
      return clone(t.watch_events
        .filter((e) => (!pendingAlert || (e.level === 'HIGH' && !e.notified_at)) && (!undigested || !e.digested_at) && (!since || e.created_at >= since))
        .map((e) => { const w = t.watches.find((x) => x.id === e.watch_id); return { ...e, watch_title: w?.title || '(watch)', watch_story_id: w?.story_id || null }; }));
    },
    async markWatchEvents(ids, patch) { for (const e of t.watch_events) if (ids.includes(e.id)) Object.assign(e, patch); },
    async listWatchDevelopments(watchId, sinceIso) {
      return clone(t.watch_events.filter((e) => e.watch_id === watchId && e.created_at > sinceIso && (e.level === 'HIGH' || e.assessment?.material)));
    },
    async watchDeepCountSince(iso) { return t.watch_events.filter((e) => e.created_at >= iso && e.assessment?.deep).length; },
    async getStory(id) { return clone(t.stories.find((s) => s.id === id)) || null; },
    async getStories(ids) { return clone(t.stories.filter((s) => ids.includes(s.id))); },

    async upsertStories(rows) {
      for (const row of rows) {
        if (t.stories.some((s) => s.run_id === row.run_id && s.ordinal === row.ordinal)) continue;
        t.stories.push({ id: randomUUID(), created_at: nowIso(), status: 'pending', selected: false, cves: [], attack_techniques: [],
          sector_relevance: [], source_urls: [], suspicious_sources: [], ...row });
      }
    },
    async listStories(runId) { return clone(t.stories.filter((s) => s.run_id === runId).sort((a, b) => a.ordinal - b.ordinal)); },
    async listStoriesByCves(cves, limit = 10) {
      const want = new Set(cves.map((c) => c.toUpperCase()));
      return clone(t.stories.filter((s) => s.status === 'extracted' && (s.cves || []).some((c) => want.has(c.toUpperCase()))).sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, limit));
    },
    async updateStory(id, patch) { Object.assign(t.stories.find((s) => s.id === id), patch); },
    async replaceStoryChildren(storyId, { behaviors, evidence }) {
      t.behaviors = t.behaviors.filter((b) => b.story_id !== storyId);
      t.evidence = t.evidence.filter((e) => e.story_id !== storyId);
      for (const b of behaviors) t.behaviors.push({ id: randomUUID(), ...b, story_id: storyId });
      for (const e of evidence) {
        if (e.raw.length > 2048) throw new Error('evidence.raw exceeds 2048 (CHECK)');
        t.evidence.push({ id: randomUUID(), ...e, story_id: storyId });
      }
    },
    async listBehaviors(ids) { return clone(t.behaviors.filter((b) => ids.includes(b.story_id))); },
    async listEvidence(ids) { return clone(t.evidence.filter((e) => ids.includes(e.story_id))); },
    async listRecentDeepStories(runId, days) {
      const cutoff = new Date(Date.now() - days * 86400000).toISOString();
      const briefDate = (s) => t.briefs.find((b) => b.id === t.runs.find((r) => r.id === s.run_id)?.brief_id)?.brief_date || null;
      return clone(t.stories.filter((s) => s.run_id !== runId && s.status === 'extracted' && s.selected && s.created_at >= cutoff)
        .map((s) => ({ ...s, brief_date: briefDate(s) })));
    },
    async listPriorStories(runId, days) {
      const cutoff = new Date(Date.now() - days * 86400000).toISOString();
      const briefDate = (s) => t.briefs.find((b) => b.id === t.runs.find((r) => r.id === s.run_id)?.brief_id)?.brief_date || null;
      return clone(t.stories.filter((s) => s.run_id !== runId && s.status === 'extracted' && s.created_at >= cutoff)
        .map((s) => ({ ...s, brief_date: briefDate(s) })));
    },
    async listPriorStoriesByIds(runId, days, ids) {
      const cutoff = new Date(Date.now() - days * 86400000).toISOString();
      const briefDate = (s) => t.briefs.find((b) => b.id === t.runs.find((r) => r.id === s.run_id)?.brief_id)?.brief_date || null;
      return clone(t.stories.filter((s) => ids.includes(s.id) && s.run_id !== runId && s.status === 'extracted' && s.created_at >= cutoff)
        .map((s) => ({ ...s, brief_date: briefDate(s) })));
    },
    // as lib/db.js reads it: the three fields the comparison uses, of the kinds asked for
    async listPriorBehaviors(runId, days, kinds = null) {
      const cutoff = new Date(Date.now() - days * 86400000).toISOString();
      const ids = new Set(t.stories.filter((s) => s.run_id !== runId && s.status === 'extracted' && s.created_at >= cutoff).map((s) => s.id));
      return clone(t.behaviors.filter((b) => ids.has(b.story_id) && (!kinds || kinds.includes(b.pattern_kind)))
        .map(({ pattern_kind, parent, children }) => ({ pattern_kind, parent, children })));
    },

    async getSource(url) { return clone(t.sources.find((s) => s.url === url)) || null; },
    async upsertSource(row) {
      const i = t.sources.findIndex((s) => s.url === row.url);
      if (i >= 0) t.sources[i] = { ...t.sources[i], ...row }; else t.sources.push({ id: randomUUID(), ...row });
    },
    async advisoryIdsKnown(ids, exceptRunId = null) {
      const found = t.stories.filter((s) => s.run_id !== exceptRunId).map((s) => String(s.brief_text || '').split(':')[0].toUpperCase());
      return ids.filter((id) => found.includes(id));
    },
    async sourceUrlsKnown(urls) { return t.sources.filter((s) => urls.includes(s.url)).map((s) => s.url); },
    async getSources(urls) { return clone(t.sources.filter((s) => urls.includes(s.url))); },

    async getIoc(type, valueNorm) { return clone(t.iocs.find((i) => i.type === type && i.value_norm === valueNorm)) || null; },
    async insertIoc(row) {
      const r = { id: randomUUID(), seen_count: 1, tlp: 'CLEAR', first_seen_at: nowIso(), ...row };
      t.iocs.push(r); return clone(r);
    },
    async updateIoc(id, patch) { Object.assign(t.iocs.find((i) => i.id === id), patch); },
    async linkStoryIoc(storyId, iocId, role) {
      if (!t.story_iocs.some((l) => l.story_id === storyId && l.ioc_id === iocId && l.role === role)) {
        t.story_iocs.push({ story_id: storyId, ioc_id: iocId, role });
      }
    },
    async listStoryIocs(ids) {
      return t.story_iocs.filter((l) => ids.includes(l.story_id))
        .map((l) => ({ story_id: l.story_id, role: l.role, ioc: clone(t.iocs.find((i) => i.id === l.ioc_id)) }));
    },
  };
}
