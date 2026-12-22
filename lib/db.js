// Data layer. SERVER-ONLY: uses SUPABASE_SERVICE_KEY (bypasses RLS; the anon key can read nothing).
//
// Every pipeline stage talks to a `store` with the small interface below, never to Supabase
// directly — so tests run the whole pipeline against the in-memory store (lib/store-memory.js)
// with no network and no keys.

import { createClient } from '@supabase/supabase-js';
import { icsFilters } from './ics.js';
import { pqcFilters } from './pqc.js';
import { COVERAGE_ROW, ANNOUNCE_ROW } from './cards.js';

let _client;
function sb() {
  if (_client) return _client;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY; // service role — server only
  if (!url || !key) throw new Error('SUPABASE_URL / SUPABASE_SERVICE_KEY not set');
  _client = createClient(url, key, { auth: { persistSession: false } });
  return _client;
}

const must = ({ data, error }) => { if (error) throw new Error('db: ' + error.message); return data; };
// `.in()` lists go in the URL; keep each request well under PostgREST's limits.
async function inChunks(ids, fn, size = 100) {
  const out = [];
  for (let i = 0; i < ids.length; i += size) out.push(...must(await fn(ids.slice(i, i + size))));
  return out;
}
const nowIso = () => new Date().toISOString();
// The API returns at most PAGE rows a request and says nothing when it stops there: a read that can
// pass it comes back as an arbitrary thousand. Such a read asks page after page, in a stable order
// (`build` must order by something unique), until a page comes back short. `max` caps the total.
export const PAGE = 1000;
export async function allPages(build, { max = Infinity } = {}) {
  const out = [];
  for (let from = 0; from < max; from += PAGE) {
    const want = Math.min(PAGE, max - from);
    const rows = must(await build().range(from, from + want - 1));
    out.push(...rows);
    if (rows.length < want) break;
  }
  return out;
}
// A brief without its mail: raw_mime and clean_text are the whole email, twice, and urls every link in it.
const BRIEF_HEAD = 'id,message_id,gmail_id,received_at,from_addr,subject,brief_date,status,status_reason,created_at';
// An earlier story as the diff and the update chains read it (no brief text, no extraction detail).
const PRIOR_COLUMNS = 'id,run_id,title,summary,cves,threat_actor,malware_family,created_at,updates_story_id,priority,selected,source_urls,runs(briefs(brief_date))';
const withBriefDate = (rows) => rows.map(({ runs, ...s }) => ({ ...s, brief_date: runs?.briefs?.brief_date || null }));
const daysAgoIso = (days) => new Date(Date.now() - days * 86400000).toISOString();

/** run_id -> brief date (brief_date, else received date) — for linking rows back to a day's page. */
async function briefDateByRun(runIds) {
  const ids = [...new Set(runIds.filter(Boolean))];
  const runs = ids.length ? must(await sb().from('runs').select('id,brief_id').in('id', ids)) : [];
  const briefIds = [...new Set(runs.map((r) => r.brief_id))];
  const briefs = briefIds.length ? must(await sb().from('briefs').select('id,brief_date,received_at').in('id', briefIds)) : [];
  return new Map(runs.map((r) => {
    const b = briefs.find((x) => x.id === r.brief_id) || {};
    return [r.id, b.brief_date || String(b.received_at || '').slice(0, 10)];
  }));
}

export function supabaseStore() {
  return {
    // ---- briefs ----
    async briefExists(messageId) {
      const d = must(await sb().from('briefs').select('id').eq('message_id', messageId).maybeSingle());
      return !!d;
    },
    async acceptedBriefForDate(date) {
      return must(await sb().from('briefs').select('id,message_id').eq('brief_date', date).eq('status', 'accepted').limit(1).maybeSingle());
    },
    async insertBrief(row) {
      // ignoreDuplicates: a concurrent poll that raced us on the same Message-ID is a no-op
      const d = must(await sb().from('briefs').upsert(row, { onConflict: 'message_id', ignoreDuplicates: true }).select('*'));
      return d?.[0] || null;
    },
    async getBrief(id) { return must(await sb().from('briefs').select('*').eq('id', id).single()); },
    /** The brief's row without the mail itself (subject, dates, status): what a page or the digest prints of it. */
    async getBriefHead(id) { return must(await sb().from('briefs').select(BRIEF_HEAD).eq('id', id).single()); },
    /** [{ id, brief_date, received_at }] for these briefs, in one read: the day picker needs each brief's date and nothing else. */
    async listBriefDates(ids) {
      const uniq = [...new Set(ids.filter(Boolean))];
      return uniq.length ? inChunks(uniq, (part) => sb().from('briefs').select('id,brief_date,received_at').in('id', part)) : [];
    },
    async updateBrief(id, patch) { must(await sb().from('briefs').update(patch).eq('id', id)); },

    // ---- runs ----
    async insertRun(row) { return must(await sb().from('runs').insert(row).select('*').single()); },
    async getRun(id) { return must(await sb().from('runs').select('*').eq('id', id).single()); },
    async updateRun(id, patch) { must(await sb().from('runs').update({ ...patch, updated_at: nowIso() }).eq('id', id)); },
    /** Runs with work left: not sent, and not permanently failed. Oldest first. */
    async listOpenRuns() {
      return must(await sb().from('runs').select('*')
        .or('stage.not.in.(sent,failed),and(stage.eq.failed,attempts.lt.3)')
        .gte('started_at', new Date(Date.now() - 3 * 86400000).toISOString())
        .order('started_at', { ascending: true }));
    },
    /** Take a lease on a run; returns the run if we got it, null if another invocation holds it. */
    async claimRun(id, seconds) {
      const until = new Date(Date.now() + seconds * 1000).toISOString();
      const d = must(await sb().from('runs').update({ lease_until: until })
        .eq('id', id).or(`lease_until.is.null,lease_until.lt.${nowIso()}`).select('*'));
      return d?.[0] || null;
    },
    async releaseRun(id) { must(await sb().from('runs').update({ lease_until: null }).eq('id', id)); },
    async monthCostUsd() {
      const start = new Date(); start.setUTCDate(1); start.setUTCHours(0, 0, 0, 0);
      const d = must(await sb().from('runs').select('cost_usd').gte('started_at', start.toISOString()));
      // watch events (Haiku/Opus on changes) count toward the same cap; table may not exist before 0002
      const { data: ev } = await sb().from('watch_events').select('cost_usd').gte('created_at', start.toISOString());
      // card drafts (Opus, lib/hype.js) too; table may not exist before 0004
      const { data: cd } = await sb().from('card_drafts').select('cost_usd').gte('created_at', start.toISOString());
      return [...(d || []), ...(ev || []), ...(cd || [])].reduce((s, r) => s + Number(r.cost_usd || 0), 0);
    },

    async listRecentSentRuns(days) {
      return must(await sb().from('runs').select('*').eq('stage', 'sent').eq('dry', false)
        .gte('started_at', new Date(Date.now() - days * 86400000).toISOString()).order('started_at'));
    },
    /** The newest sent run of the brief dated `date` (its brief_date, else the day it was received), or null. */
    async sentRunForDate(date) {
      let briefs = must(await sb().from('briefs').select('id').eq('brief_date', date));
      if (!briefs.length) {
        const next = new Date(Date.parse(`${date}T00:00:00Z`) + 86400000).toISOString();
        briefs = must(await sb().from('briefs').select('id').is('brief_date', null).gte('received_at', `${date}T00:00:00Z`).lt('received_at', next));
      }
      if (!briefs.length) return null;
      const runs = must(await sb().from('runs').select('*').eq('stage', 'sent').eq('dry', false)
        .in('brief_id', briefs.map((b) => b.id)).order('started_at', { ascending: false }).limit(1));
      return runs[0] || null;
    },
    // ---- web views (api/page.js) ----
    /** Cumulative IoC corpus for the web IoCs tab: every stored indicator, newest first,
     *  each carrying the extracted stories it is linked to (title, priority, brief date). */
    async listIocCorpus(limit = 2000) {
      // in pages: one request stops at a thousand rows, and the corpus passed that
      const iocs = await allPages(() => sb().from('iocs')
        .select('type,value_norm,seen_count,first_seen_at,context,story_iocs(stories(id,title,priority,selected,status,updates_story_id,run_id))')
        .order('first_seen_at', { ascending: false }).order('id'), { max: limit });
      const dateByRun = await briefDateByRun(iocs.flatMap((i) => (i.story_iocs || []).map((l) => l.stories?.run_id)));
      return iocs.map(({ story_iocs, ...i }) => ({
        ...i,
        stories: (story_iocs || []).map((l) => l.stories).filter((s) => s && s.status === 'extracted')
          .map((s) => ({ id: s.id, title: s.title, priority: s.priority, selected: s.selected, updates_story_id: s.updates_story_id, date: dateByRun.get(s.run_id) || null })),
      }));
    },
    /** Watch events that carried new IoCs (all time, newest first) — these live only in the
     *  event's assessment JSON, not the iocs table, so the corpus view unions them in. */
    async listWatchIocEvents(limit = 400) {
      const rows = must(await sb().from('watch_events').select('created_at,assessment,watches(title,story_id)')
        .order('created_at', { ascending: false }).limit(limit));
      return rows.filter((e) => e.assessment?.new_iocs?.length)
        .map((e) => ({ at: e.created_at, watch: e.watches?.title || '(watch)', story_id: e.watches?.story_id || null, new_iocs: e.assessment.new_iocs }));
    },
    /** Extracted stories for the Actors tab (lib/actors.js): the fields attribution reads, with brief
     *  dates, from sent non-dry runs only, and one run per brief date (the newest), as the day picker shows. */
    async listActorStories(days = 400) {
      const since = new Date(Date.now() - days * 86400000).toISOString();
      const rows = [];
      for (let from = 0; from < 20000; from += 1000) {
        const page = must(await sb().from('stories')
          .select('id,run_id,title,summary,threat_actor,malware_family,updates_story_id,created_at,runs(dry,stage,started_at,briefs(brief_date,received_at))')
          .eq('status', 'extracted').gte('created_at', since).order('created_at', { ascending: false }).range(from, from + 999));
        rows.push(...page);
        if (page.length < 1000) break;
      }
      const sent = rows.filter((r) => r.runs && r.runs.stage === 'sent' && !r.runs.dry)
        .map(({ runs, ...r }) => ({ ...r, run_started: runs.started_at, brief_date: runs.briefs?.brief_date || String(runs.briefs?.received_at || r.created_at).slice(0, 10) }));
      const newest = new Map();
      for (const r of sent) if (!newest.has(r.brief_date) || r.run_started > newest.get(r.brief_date).run_started) newest.set(r.brief_date, { run_id: r.run_id, run_started: r.run_started });
      return sent.filter((r) => newest.get(r.brief_date).run_id === r.run_id).map(({ run_started, ...r }) => r);
    },
    /** Stories the ICS / OT tab may show (lib/ics.js decides): those tagged `ics` at extraction, or whose
     *  title or summary contains one of the prefilter terms. Same shape and run rules as the Actors read
     *  (sent, non-dry, newest run per brief date). The terms go out in a few short filters, not one long URL. */
    async listIcsStories(limit = 300) { return this.listTaggedStories(icsFilters(), limit); },
    // the PQC tab (lib/pqc.js): the same read with that tag's filters
    async listPqcStories(limit = 300) { return this.listTaggedStories(pqcFilters(), limit); },
    // stories from sent runs that pass any of the `or` filters, each brief date's newest run only
    async listTaggedStories(filters, limit = 300) {
      const cols = 'id,run_id,title,summary,priority,selected,severity,cves,attack_techniques,sector_relevance,threat_actor,malware_family,created_at,updates_story_id,story_iocs(ioc_id),runs(dry,stage,started_at,briefs(brief_date,received_at))';
      const pages = await Promise.all(filters.map(async (f) => must(await sb().from('stories').select(cols)
        .eq('status', 'extracted').or(f).order('created_at', { ascending: false }).limit(limit))));
      const byId = new Map();
      for (const r of pages.flat()) byId.set(r.id, r);
      const sent = [...byId.values()].filter((r) => r.runs && r.runs.stage === 'sent' && !r.runs.dry)
        .map(({ runs, story_iocs, ...r }) => ({ ...r, ioc_count: (story_iocs || []).length, run_started: runs.started_at, brief_date: runs.briefs?.brief_date || String(runs.briefs?.received_at || r.created_at).slice(0, 10) }));
      const newest = new Map();
      for (const r of sent) if (!newest.has(r.brief_date) || r.run_started > newest.get(r.brief_date)) newest.set(r.brief_date, r.run_started);
      // a brief date's newest run is judged among the rows read; a re-run's twin of the same story is dropped
      return sent.filter((r) => newest.get(r.brief_date) === r.run_started).map(({ run_started, ...r }) => r)
        .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    },
    // ---- web search (api/page.js) ----
    async searchStories(q, limit = 30) {
      const pat = '%' + q.replace(/[%_,()]/g, ' ').trim() + '%';
      const ors = [`title.ilike.${pat}`, `summary.ilike.${pat}`, `threat_actor.ilike.${pat}`, `malware_family.ilike.${pat}`];
      if (/^cve-\d{4}-\d{4,}$/i.test(q.trim())) ors.push(`cves.cs.{${q.trim().toUpperCase()}}`);
      const rows = must(await sb().from('stories')
        .select('id,run_id,title,summary,section,severity,priority,selected,cves,threat_actor,malware_family,created_at,updates_story_id,proposed_queries:raw_iocs->proposed_queries,story_iocs(ioc_id)')
        .eq('status', 'extracted').or(ors.join(','))
        .order('created_at', { ascending: false }).limit(limit));
      const dateByRun = await briefDateByRun(rows.map((r) => r.run_id));
      return rows.map(({ story_iocs, ...r }) => ({ ...r, ioc_count: (story_iocs || []).length, brief_date: dateByRun.get(r.run_id) || '' }));
    },
    async searchIocs(q, limit = 30) {
      const pat = '%' + q.replace(/[%_,()]/g, ' ').trim() + '%';
      const rows = must(await sb().from('iocs')
        .select('type,value_norm,seen_count,first_seen_at,context,confidence,story_iocs(stories(id,title,priority,selected,status,run_id))')
        .ilike('value_norm', pat).order('first_seen_at', { ascending: false }).limit(limit));
      const dateByRun = await briefDateByRun(rows.flatMap((i) => (i.story_iocs || []).map((l) => l.stories?.run_id)));
      return rows.map(({ story_iocs, ...i }) => ({
        ...i,
        stories: (story_iocs || []).map((l) => l.stories).filter((s) => s && s.status === 'extracted')
          .map((s) => ({ id: s.id, title: s.title, priority: s.priority, selected: s.selected, date: dateByRun.get(s.run_id) || null })),
      }));
    },
    // ---- watches ----
    async listActiveWatches() { return must(await sb().from('watches').select('*').eq('status', 'active')); },
    /** Lifecycle facts for a set of stories: every watch (any status) with its last material change. */
    async watchFacts(storyIds) {
      if (!storyIds.length) return [];
      return inChunks(storyIds, (ids) => sb().from('watches').select('story_id,status,expires_at,last_change_at').in('story_id', ids));
    },
    async insertWatch(row) { return must(await sb().from('watches').insert(row).select('*').single()); },
    async updateWatch(id, patch) { must(await sb().from('watches').update(patch).eq('id', id)); },
    async insertWatchEvents(rows) { if (rows.length) must(await sb().from('watch_events').insert(rows)); },
    /** { pendingAlert: HIGH not yet notified } | { undigested: not yet in a morning email } — with watch title */
    async listWatchEvents({ pendingAlert = false, undigested = false, since = null } = {}) {
      // The API returns at most 1000 rows a request. Asked oldest first, a long history would come back
      // as its oldest thousand and the page would stop showing anything new: ask for the newest
      // thousand and hand them over oldest first, as before.
      let q = sb().from('watch_events').select('*,watches(title,story_id)').order('created_at', { ascending: false }).limit(1000);
      if (pendingAlert) q = q.eq('level', 'HIGH').is('notified_at', null);
      if (undigested) q = q.is('digested_at', null);
      if (since) q = q.gte('created_at', since);
      const rows = must(await q).reverse();
      return rows.map(({ watches, ...e }) => ({ ...e, watch_title: watches?.title || '(watch)', watch_story_id: watches?.story_id || null }));
    },
    async markWatchEvents(ids, patch) { if (ids.length) must(await sb().from('watch_events').update(patch).in('id', ids)); },
    /** Material developments on one watch since an instant: HIGH events plus any carrying a material assessment. */
    async listWatchDevelopments(watchId, sinceIso) {
      const rows = must(await sb().from('watch_events').select('id,created_at,kind,level,summary,url,assessment').eq('watch_id', watchId).gt('created_at', sinceIso).order('created_at'));
      return rows.filter((e) => e.level === 'HIGH' || e.assessment?.material);
    },
    async watchDeepCountSince(iso) {
      const { count, error } = await sb().from('watch_events').select('id', { count: 'exact', head: true })
        .gte('created_at', iso).not('assessment->deep', 'is', null);
      if (error) throw new Error('db: ' + error.message);
      return count || 0;
    },
    async getStory(id) { return must(await sb().from('stories').select('*').eq('id', id).maybeSingle()); },
    async getStories(ids) { return ids.length ? must(await sb().from('stories').select('*').in('id', ids)) : []; },

    // ---- stories ----
    async upsertStories(rows) {
      if (!rows.length) return;
      must(await sb().from('stories').upsert(rows, { onConflict: 'run_id,ordinal', ignoreDuplicates: true }));
    },
    async listStories(runId) {
      return must(await sb().from('stories').select('*').eq('run_id', runId).order('ordinal'));
    },
    async updateStory(id, patch) { must(await sb().from('stories').update(patch).eq('id', id)); },
    /** Replace a story's behaviors + evidence atomically enough for a single writer (delete then insert). */
    async replaceStoryChildren(storyId, { behaviors, evidence }) {
      must(await sb().from('behaviors').delete().eq('story_id', storyId));
      must(await sb().from('evidence').delete().eq('story_id', storyId));
      if (behaviors.length) must(await sb().from('behaviors').insert(behaviors.map((b) => ({ ...b, story_id: storyId }))));
      if (evidence.length) must(await sb().from('evidence').insert(evidence.map((e) => ({ ...e, story_id: storyId }))));
    },
    async listBehaviors(storyIds) {
      return inChunks(storyIds, (ids) => sb().from('behaviors').select('*').in('story_id', ids));
    },
    async listEvidence(storyIds) {
      return inChunks(storyIds, (ids) => sb().from('evidence').select('*').in('story_id', ids));
    },
    /** Deep-read stories from OTHER runs in the last `days` days, full rows + their brief date (for reuse). */
    async listRecentDeepStories(runId, days) {
      const rows = must(await sb().from('stories').select('*,runs(briefs(brief_date))')
        .neq('run_id', runId).eq('status', 'extracted').eq('selected', true)
        .gte('created_at', new Date(Date.now() - days * 86400000).toISOString()));
      return rows.map(({ runs, ...s }) => ({ ...s, brief_date: runs?.briefs?.brief_date || null }));
    },
    /** Extracted stories naming any of these CVEs, newest first (a reader-supplied update finds its story). */
    async listStoriesByCves(cves, limit = 10) {
      if (!cves.length) return [];
      return must(await sb().from('stories').select('*').overlaps('cves', cves.map((c) => c.toUpperCase())).eq('status', 'extracted').order('created_at', { ascending: false }).limit(limit));
    },
    /** Extracted stories from OTHER runs created in the last `days` days (for update matching / novelty).
     *  Every one of them, oldest first: read in pages, since ninety days of stories pass one request's thousand rows. */
    async listPriorStories(runId, days) {
      const since = daysAgoIso(days);
      return withBriefDate(await allPages(() => sb().from('stories').select(PRIOR_COLUMNS)
        .neq('run_id', runId).eq('status', 'extracted').gte('created_at', since).order('created_at').order('id')));
    },
    /** The same rows, but only the ones with these ids: a page follows a story's update chain a link at a
     *  time (lib/render.js priorThreads) instead of reading ninety days of stories to find a handful. */
    async listPriorStoriesByIds(runId, days, ids) {
      const uniq = [...new Set(ids.filter(Boolean))];
      if (!uniq.length) return [];
      const since = daysAgoIso(days);
      return withBriefDate(await inChunks(uniq, (part) => sb().from('stories').select(PRIOR_COLUMNS)
        .in('id', part).neq('run_id', runId).eq('status', 'extracted').gte('created_at', since)));
    },
    /**
     * What a behavior's novelty is judged against: the behaviors of the extracted stories of OTHER runs
     * from the last `days` days, as the three fields the comparison reads (lib/diff.js sameBehavior).
     * One joined read in pages; `kinds` keeps only those pattern kinds (a behavior is compared within its own).
     */
    async listPriorBehaviors(runId, days, kinds = null) {
      if (kinds && !kinds.length) return [];
      const since = daysAgoIso(days);
      const rows = await allPages(() => {
        let q = sb().from('behaviors').select('pattern_kind,parent,children,stories!inner(status)')
          .neq('stories.run_id', runId).eq('stories.status', 'extracted').gte('stories.created_at', since).order('id');
        if (kinds) q = q.in('pattern_kind', kinds);
        return q;
      });
      return rows.map(({ pattern_kind, parent, children }) => ({ pattern_kind, parent, children }));
    },

    // ---- card drafts (lib/hype.js; table from migration 0004) ----
    async insertCardDraft(row) { return must(await sb().from('card_drafts').insert(row).select('*').single()); },
    async getCardDraft(id) { return must(await sb().from('card_drafts').select('*').eq('id', id).maybeSingle()); },
    /** Newest first. storyIds: drafts whose thread touches any of them. */
    /** Newest first. `columns` narrows the read (a slug list does not need every card's text). */
    /** `archived`: false leaves out the cards archived in place (draft.archived_on, lib/cards.js), true keeps only those. `slug`: the one published card. */
    async listCardDrafts({ storyIds = null, status = null, limit = 20, columns = '*', archived = null, slug = null } = {}) {
      let q = sb().from('card_drafts').select(columns).order('created_at', { ascending: false }).limit(limit);
      if (status) q = q.eq('status', status);
      if (slug) q = q.eq('promoted_slug', slug);
      if (archived === false) q = q.is('draft->>archived_on', null);
      if (archived === true) q = q.not('draft->>archived_on', 'is', null);
      if (storyIds) q = q.overlaps('thread_ids', storyIds);
      return must(await q);
    },
    async updateCardDraft(id, patch) { must(await sb().from('card_drafts').update(patch).eq('id', id)); },

    // ---- site load (lib/sitelog.js; table site_renders, migration 0009) ----
    async insertRender(row) { must(await sb().from('site_renders').insert(row)); },
    async listRenders({ since, until, limit = 20000 } = {}) {
      return must(await sb().from('site_renders').select('at,view,format,status,ms,bytes,country,referrer,agent').gte('at', since).lt('at', until).order('at').limit(limit));
    },
    async countRenders({ since, until } = {}) {
      const { count, error } = await sb().from('site_renders').select('id', { count: 'exact', head: true }).gte('at', since).lt('at', until).neq('status', 302);
      if (error) throw new Error(error.message);
      return count || 0;
    },
    async pruneRenders(before) { must(await sb().from('site_renders').delete().lt('at', before)); },

    // ---- batched model calls (lib/jobs.js; table llm_jobs, migration 0007) ----
    async insertJob(row) { return must(await sb().from('llm_jobs').insert(row).select('*').single()); },
    /** Oldest first. */
    async listJobs({ status = 'pending', kind = null, limit = 100 } = {}) {
      let q = sb().from('llm_jobs').select('*').order('created_at').limit(limit);
      if (status) q = q.eq('status', status);
      if (kind) q = q.eq('kind', kind);
      return must(await q);
    },
    async updateJob(id, patch) { must(await sb().from('llm_jobs').update(patch).eq('id', id)); },
    /** The newest finished job of one schema (custom_id is "<schema name>-<uuid>"): { outcome, finished_at, model, grammarless, batch_error } or null. Five short fields of one row. */
    async lastFinishedJob(schemaName) {
      const like = `${String(schemaName).replace(/[\\%_]/g, '\\$&')}-%`; // "_" is a wildcard in LIKE: card_draft must not match card_draft_ics
      const rows = must(await sb().from('llm_jobs').select('outcome,finished_at,model,grammarless:payload->grammarless,batch_error:payload->batch_error').like('custom_id', like).not('finished_at', 'is', null).order('created_at', { ascending: false }).limit(1));
      return rows[0] || null;
    },

    // ---- stale-card checks (lib/cardchecks.js; table card_checks, migration 0008) ----
    /** Every check row: { slug, state, updated_at }. Throws while the table is missing; the sweep reads that as "apply 0008". The coverage rows below are left out: they are large and have their own reader. */
    async listCardChecks() { return must(await sb().from('card_checks').select('slug,state,updated_at').not('slug', 'like', `${COVERAGE_ROW}%`).not('slug', 'like', `${ANNOUNCE_ROW}%`).limit(1000)); },
    async putCardCheck(slug, state) { must(await sb().from('card_checks').upsert({ slug, state, updated_at: nowIso() }, { onConflict: 'slug' })); },
    /**
     * The automated coverage check of hand-written cards that have no brief story to carry it
     * (lib/hype.js coverageSweep): rows of the same table named `COV-<card slug>` (COVERAGE_ROW), the stored check as
     * their state. Asked for by card slug, so a read costs the rows of those cards and no others.
     * → [{ slug: <card slug>, coverage }]
     */
    async listCardCoverage(slugs = []) {
      if (!slugs.length) return [];
      const rows = must(await sb().from('card_checks').select('slug,state').in('slug', slugs.map((s) => COVERAGE_ROW + s)));
      return rows.map((r) => ({ slug: r.slug.slice(COVERAGE_ROW.length), coverage: r.state }));
    },
    async putCardCoverage(slug, coverage) { must(await sb().from('card_checks').upsert({ slug: COVERAGE_ROW + slug, state: coverage, updated_at: nowIso() }, { onConflict: 'slug' })); },
    /**
     * The announcement marks of hand-written cards (lib/subscribe.js announceHandCards): rows of the same table named
     * `ANN-<card slug>` (ANNOUNCE_ROW). Asked for by card slug; a mark is a few short fields. → [{ slug: <card slug>, mark }]
     */
    async listCardAnnounced(slugs = []) {
      if (!slugs.length) return [];
      const rows = must(await sb().from('card_checks').select('slug,state').in('slug', slugs.map((s) => ANNOUNCE_ROW + s)));
      return rows.map((r) => ({ slug: r.slug.slice(ANNOUNCE_ROW.length), mark: r.state }));
    },
    /** Insert a card's announcement mark. → true when this call inserted it, false when the row was already there (the primary key refuses a second one: 23505). Anything else throws. */
    async claimCardAnnounce(slug, mark) {
      const { error } = await sb().from('card_checks').insert({ slug: ANNOUNCE_ROW + slug, state: mark, updated_at: nowIso() });
      if (!error) return true;
      if (error.code === '23505') return false;
      throw new Error('db: ' + error.message);
    },
    async putCardAnnounce(slug, mark) { must(await sb().from('card_checks').upsert({ slug: ANNOUNCE_ROW + slug, state: mark, updated_at: nowIso() }, { onConflict: 'slug' })); },

    // ---- subscribers (lib/subscribe.js; table card_subscribers, migration 0006; Daybreak owns "subscribers" in the same project) ----
    async getSubscriberByEmail(email) { return must(await sb().from('card_subscribers').select('*').eq('email', email).maybeSingle()); },
    async getSubscriberByToken(token) { return must(await sb().from('card_subscribers').select('*').eq('token', token).maybeSingle()); },
    async insertSubscriber(row) { return must(await sb().from('card_subscribers').insert(row).select('*').single()); },
    async updateSubscriber(id, patch) { must(await sb().from('card_subscribers').update(patch).eq('id', id)); },
    async listSubscribers({ status = 'confirmed', limit = 1000 } = {}) { return must(await sb().from('card_subscribers').select('id,email,token,status').eq('status', status).limit(limit)); },
    /** Sign-up requests since `iso` (the per-hour cap in lib/subscribe.js). */
    async countSubscribersSince(iso) {
      const { count, error } = await sb().from('card_subscribers').select('id', { count: 'exact', head: true }).gte('requested_at', iso);
      if (error) throw new Error(error.message);
      return count || 0;
    },

    // ---- sources ----
    async getSource(url) { return must(await sb().from('sources').select('*').eq('url', url).maybeSingle()); },
    async upsertSource(row) { must(await sb().from('sources').upsert(row, { onConflict: 'url' })); },
    /** Of these advisory ids (ICSA-26-328-03), the ones a story of another run already carries: an
     *  advisory story's brief_text opens with its id (lib/pipeline.js stepParse). */
    async advisoryIdsKnown(ids, exceptRunId = null) {
      const clean = ids.filter((id) => /^ICS[A-Z]*-\d{2}-\d{3}-\d{2}$/.test(id));
      if (!clean.length) return [];
      let q = sb().from('stories').select('brief_text').or(clean.map((id) => `brief_text.ilike.${id}%`).join(','));
      if (exceptRunId) q = q.neq('run_id', exceptRunId);
      const rows = must(await q.limit(500));
      return [...new Set(rows.map((r) => String(r.brief_text || '').split(':')[0].toUpperCase()).filter((id) => clean.includes(id)))];
    },
    /** Of these URLs, the ones the sources table already holds: the URL column only, never the page text. */
    async sourceUrlsKnown(urls) {
      if (!urls.length) return [];
      return (await inChunks(urls, (chunk) => sb().from('sources').select('url').in('url', chunk))).map((r) => r.url);
    },
    async getSources(urls) {
      if (!urls.length) return [];
      return must(await sb().from('sources').select('*').in('url', urls));
    },

    // ---- iocs ----
    async getIoc(type, valueNorm) {
      return must(await sb().from('iocs').select('*').eq('type', type).eq('value_norm', valueNorm).maybeSingle());
    },
    async insertIoc(row) { return must(await sb().from('iocs').insert(row).select('*').single()); },
    async updateIoc(id, patch) { must(await sb().from('iocs').update(patch).eq('id', id)); },
    async linkStoryIoc(storyId, iocId, role) {
      must(await sb().from('story_iocs').upsert({ story_id: storyId, ioc_id: iocId, role }, { onConflict: 'story_id,ioc_id,role', ignoreDuplicates: true }));
    },
    /** Story↔IoC links with the IoC row joined, for rendering. */
    async listStoryIocs(storyIds) {
      return (await inChunks(storyIds, (ids) => sb().from('story_iocs').select('story_id,role,iocs(*)').in('story_id', ids)))
        .map((r) => ({ story_id: r.story_id, role: r.role, ioc: r.iocs }));
    },
  };
}
