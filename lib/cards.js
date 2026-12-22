// Hand-curated verdict cards: one-page patch/incident verdicts served statically from
// public/cards/. Each entry maps a card to the extracted stories it covers, so story
// cards across the site (CISO view, IoC corpus, search) link to it — and the card
// links back to the live pipeline views. Public OSINT only, like everything here.
//
// Lifecycle: status 'active' (default) → 'archived' (page stays at its URL with a banner, leaves
// the Cards tab's main list and the hunt scope) → 'superseded' (archived + forward link to the
// successor card). Archiving is a human call; selfcheck only nominates candidates.
import { subjectCves } from './diff.js';

export const STATUSES = ['active', 'archived', 'superseded'];
const RAW = [
  {
    slug: 'beyondtrust-rs-2026',
    title: 'BeyondTrust Remote Support zero-day',
    date: '2026-10-23',
    lane: 'Hunt / IR + patch',
    summary: 'CVE-2026-102764 (BT26-05, CVSS 9.3) auth bypass exploited as a zero-day since late August by China-nexus ARMORY CASTLE (UNC5221): SAWFLY webshell, root via SUID, vault dump, reboot-surviving persistence. KEV Oct 16, federal deadline Oct 19. Assume-compromise for internet-facing appliances: hunt back to August, rotate the vault on any hit.',
    cves: ['CVE-2026-102764'],
    story_ids: ['10ee4006-d94c-4281-b4fe-338b8d012b81', '46453ee2-c47e-4337-9eb6-3601b097329d', '0534fe69-c7fd-47d2-a976-f962febb32e2'],
  },
  {
    slug: 'litellm-2026',
    status: 'archived',
    archived_on: '2026-11-22',
    title: 'LiteLLM 1.107.0 supply chain compromise',
    date: '2026-10-23',
    lane: 'Hunt + rotate',
    summary: 'Hijacked release workflow published a backdoored 1.107.0 to PyPI/Docker/GHCR on Oct 21 (~2h window): privcollect credential stealer runs at every Python start plus an hourly remote-code loader; stolen AWS creds confirmed abused (Bedrock/LLMjacking). If installed: isolate, rebuild, rotate everything. Socket flagged in ~50 min; OSV MAL-2026-2144 — SCA is the detection here.',
    cves: [],
    story_ids: ['95781545-2701-4c98-9db2-70eea2c6612a'],
  },
  {
    slug: 'm365-token-spray-2026',
    status: 'archived',
    archived_on: '2026-11-22',
    title: 'M365 token spray & replay campaign',
    date: '2026-10-23',
    lane: 'Hunt + harden',
    summary: 'Ten weeks of AiTM/device-code phishing capturing post-MFA sessions, replayed from 1337 Services /24: 497 successful sign-ins at 79 orgs, rogue Entra devices, MFA wipe-and-replace, hidden inbox rules for BEC/payroll fraud. Nothing to patch — properly scoped Conditional Access blocked it cold in four orgs; hunt the four behavior families and close CA gaps.',
    cves: [],
    story_ids: ['afb32de0-9381-4521-85d7-67321ef4c2bf'],
  },
  {
    slug: 'connectwise-m365-2026',
    title: 'ConnectWise Cloud Backup supply chain compromise',
    date: '2026-10-27',
    lane: 'Hunt / IR lane',
    summary: 'Stolen vendor app credentials minted Graph tokens across ~2,250 M365 tenants from Oct 15; Storm-0940 (China-aligned) via ARTEX agentic AI per Microsoft. No CVE — identity abuse: hunt the seven appIds (ex-customers too, per Sophos), review Entra audit since Oct 13. Microsoft + Huntress hunting content published.',
    cves: [],
    story_ids: ['e0286e2a-ef30-405c-b9ab-ed8fb6683b0a', '049583b9-bec9-4b9a-bf42-6154f5fe2bff'],
  },
  {
    slug: 'php2shell-2026',
    title: 'PHP2Shell emergency release',
    date: '2026-11-29',
    lane: 'Patch now + hunt',
    summary: 'Two unauthenticated RCEs in PHP core (CVE-2026-109618/109619, CVSS 9.2), leaked pre-disclosure, patched Oct 21 (8.5.12/8.4.27/8.3.36/8.2.35; EOL ≤8.1 gets no fix). Exploited in the wild (watchTowr); mass probing (Cloudflare: millions), Potassium botnet delivery attempts. CISA KEV Oct 26, federal due Oct 29; OT/ICS vendors confirm affected products Oct 27. Concrete hunt behaviors published. Re-issued Nov 29: Palo Alto confirms exploitation of internet-exposed PAN-OS management interfaces (chained with kernel root flaw Fragnesia, CVE-2026-46300, KEV Oct 28) and Check Point confirms exploitation of Mobile Access gateways Oct 30 to Nov 4 (chained with CVE-2026-123039, destructive wiper); PHP\'s Nov 19 releases (8.6.0/8.5.13/8.4.28/8.3.37/8.2.36) also fix follow-up CVE-2026-115560.',
    cves: ['CVE-2026-109618', 'CVE-2026-109619'],
    story_ids: ['de24631e-e064-4ef2-a1a6-3fc5d22b027a', '85470616-e08f-4ec7-8108-9aa0d9495eb0', 'cd8144ae-4cd7-4330-a746-37fddc1309b8', 'd3d16df5-ae79-4ab0-99e9-7a26ba55d23d', '38300b3a-2247-4c73-837d-6d9c5238667a'],
  },
  {
    slug: 'gitlab-onigmo-2026',
    status: 'archived',
    archived_on: '2026-11-22',
    title: 'GitLab 19.5.1 critical release',
    date: '2026-10-23',
    lane: 'Patch lane',
    summary: 'CVSS 10.0 unauthenticated RCE (CVE-2026-110264) in the bundled Onigmo regex engine, reaching every self-managed release since 7.0. Patch trap: Oct 12 patches do not cover it. Public PoC circulating; no exploitation reported; GitLab shipped two Sigma detections; scanners had nothing published as of Oct 23.',
    cves: ['CVE-2026-110264'],
    story_ids: ['82bfed65-97f1-422b-8cef-3f7a8deada7e'],
  },
  {
    slug: 'emudhra-distrust-2026',
    status: 'archived',
    archived_on: '2026-11-22',
    title: 'eMudhra CA distrust',
    date: '2026-10-23',
    lane: 'Prepare lane',
    summary: 'Eight eMudhra intermediate CA certs with trivially recoverable keys (one key was the number 4); browsers blocked Oct 17–20, Chrome removes the emSign G3 root Oct 27 — expect PKIX breakage. No malicious use observed: certificate inventory and replacement, not hunting. Talos Snort SIDs 67363–67374.',
    cves: ['CVE-2026-111943'],
    story_ids: ['4436ad95-58c0-41be-bb51-1fc0e9c704d3', 'f3e86a49-604a-4191-832e-eb742e61a5f6'],
  },
  {
    slug: 'nodejs-oct-2026',
    status: 'archived',
    archived_on: '2026-11-22',
    title: 'Node.js October security releases',
    date: '2026-10-23',
    lane: 'Patch lane',
    summary: '10 CVEs fixed 2026-10-21 (4 high). Brotli decoder OOB write (CVE-2026-111497) demonstrated as code execution — no ITW exploitation, not in KEV, no vendor workarounds. Detection coverage: Qualys QID 389117 only; Tenable/Rapid7/EDR/WAF/container scanners had published nothing as of Oct 23.',
    cves: ['CVE-2026-111497'],
    story_ids: ['4284b37b-90df-4250-a4f7-15aad7237db3', '61b5d25c-e0eb-4f68-bcec-756b143eaf57'],
  },
  {
    slug: 'agentic-intrusion-hunts-2026',
    title: 'Agentic intrusion hunt pack',
    date: '2026-12-07',
    lane: 'Hunt + deceive',
    summary: 'ARTEX, PentAGI, Cairn, CyberStrikeAI and Hexstrike are interchangeable open-source wrappers around one LLM-driven loop, now run by PRC-nexus UNC7228, VAPOR PANDA, Storm-0940, DPRK operators and CERT-In\'s "Crafty Falcon" (GTIG Nov 2; CrowdStrike Oct 22/30), with six actors named by Microsoft on Nov 25 and CISA and FBI guidance since. Name-based IoCs age out with the next fork, so this pack hunts the six loop properties no fork removes — burst/pause tempo, permission probing, retry-with-variation, kill-chain compression, the commodity tool chain, supplied credentials — plus a canary tripwire. Re-issued Dec 7 with the reporting since Nov 9 (Unit 42\'s cadence figures, GTIG\'s exploit_agent, Microsoft\'s six hunts, Perplexity\'s account of an agent working SSRF) and an edge section on SSRF from an agent loop: what WAF rules, rate limits, bot controls and tarpits can and cannot do, with providers named side by side. Sixteen Splunk/ES|QL hunts, a step-by-step deception runbook with a fake-win decoy, lab baselines scoped to reset the thresholds from recordings.',
    cves: [],
    story_ids: ['ad4e6c6e-c775-4d3b-ae7a-b69a6d1631b3', 'bf24c16c-3a2c-478b-94e7-7302f45da799', '0d98752b-7d78-4842-a8ab-090fadc0ae32', 'd41a6396-bd2d-4d35-b0d2-808fe3953ee9', '791f7884-eac5-4174-a497-17ac451ebc3e', 'cb203966-ae3a-4e0b-ae5c-b43a6342f34d', 'b4cdd89b-fd8d-42d0-9dad-f5e47aeab61e', 'bf4b735d-e8dc-4497-bb5e-28f627e4f952',
      '7f64ee94-69e4-41fb-920a-bfe39ee01799', '255d4fa6-79e2-4024-87f0-f1d3d91f6a0e', '92c50bfc-ed92-44d2-9af8-e8152123efb2', 'c31a1829-4590-4462-9621-a5ca11875ce4', 'aacfa707-13ef-4160-83e5-b8d3aa4eb5fc', '52fa22b3-0ecf-41f0-943d-51c84cef16ab', '41cfde16-12c4-4153-8334-d17a05dd1757', 'fd75c192-ec2d-461c-8b0f-4ab29a1e3543', '0f688f90-933d-4837-9560-00934a24ce0c', 'd962e476-7fe6-4cd4-9f2f-f8c0ed4ba3fc', '46392cec-4829-43c1-8034-bdb5b644f2cb'],
  },
  {
    slug: 'jest-canvas-mock-2026',
    title: 'jest-canvas-mock npm compromise (Mini Shai-Hulud, AntV wave)',
    date: '2026-11-12',
    lane: 'Hunt + rotate',
    summary: 'Retrospective on the May 19, 2026 hijack of the npm account atool: jest-canvas-mock 2.5.3, 2.6.3 and 2.7.3 ran a credential stealer at install on laptops and CI runners, with persistence (kitty-monitor daemon, Claude Code and VS Code hooks, a secrets-dumping workflow) that outlives a lockfile rollback. Registry is clean today (2.5.8); the job is a look-back since May 19, then remove persistence before rotating. 2.5.3 is still listed and is missing from the Snyk, GitLab and Wiz entries; OSV MAL-2026-4136 and GHSA-55pq-j8p6-fr2h list all three.',
    cves: [],
    story_ids: [],
  },
  {
    slug: 'java4shell-2026',
    title: 'Java4Shell: OpenJDK Base64 decoder RCE',
    date: '2026-11-29',
    lane: 'Patch now + mitigate',
    summary: 'CVE-2026-114938: out-of-bounds heap write in the JVM\'s AVX-512 Base64 decoder, fixed Nov 17 (Oracle 8.1, Red Hat preliminary 9.8, finders 9.2). Needs OpenJDK 17.0.6 or later on x86-64 with AVX-512 VBMI. Calif reports code execution without a login against Keycloak, Jira, Confluence, Artifactory, Jenkins and PingFederate; the trigger is public, the exploit chains are withheld. watchTowr and Previdian report scanning and exploit attempts against sensors; no compromise confirmed and not in KEV as of the Nov 27 catalog. Re-issued Nov 29: fixed builds are out from Oracle, Corretto, Azul, Temurin, Red Hat (RHEL 8/9/10), Debian and Ubuntu, the Keycloak 26.8 images are rebuilt and Red Hat fixed its OpenShift Jenkins images Nov 24; Red Hat\'s Keycloak, EAP, AMQ Broker and Kafka images and the Keycloak Operator still have no fixed build, so set -XX:-UseBASE64Intrinsics there. Qualys, Tenable, Rapid7, Cloudflare, Talos and CrowdSec coverage published.',
    cves: ['CVE-2026-114938'],
    story_ids: ['11b5d3a9-5e9a-4c39-8725-dede472929b4'],
  },  {
    slug: 'nginx2root-2026',
    title: 'NGINX2Root: NGINX HTTP/2 memory corruption',
    date: '2026-11-22',
    lane: 'Patch now + mitigate',
    summary: 'CVE-2026-123007 (flow-control underflow, any HTTP/2 listener since 1.9.5) and CVE-2026-123633 (use-after-free, HTTP/2 plus proxying since 1.19.7), fixed Nov 18 in NGINX 1.30.7 / 1.31.9 and NGINX Plus 37.0.8.1 / 37.3.0.1; F5 scores both 8.1 (CVSS 4.0: 9.2). Wiz, Xint and Rapid7 report code execution as the worker with ASLR bypassed in lab tests; Rapid7 published proof-of-concept scripts for one build. Part of Xint\'s five-flaw NGINX2Root set, with an unpatched Linux SCTP flaw that takes a worker to host root. No exploitation report found as of Nov 22 and not in KEV as of the Nov 20 catalog. Re-issued Nov 22: Debian, Ubuntu and Red Hat packages are fixed as backports; the archived community ingress-nginx will not get the fix and products built on NGINX need their own rebuilds: turn HTTP/2 off there. Qualys web-application QIDs are published; no EDR or WAF coverage found as of Nov 18; access logs do not record the trigger.',
    cves: ['CVE-2026-123007', 'CVE-2026-123633', 'CVE-2026-123634', 'CVE-2026-121810', 'CVE-2026-113425'],
    story_ids: [],
  },
  {
    slug: 'nemesiis-2026',
    title: 'NemesIIS: code execution without a login in ASP.NET on IIS',
    date: '2026-12-09',
    lane: 'Patch now + hunt',
    summary: 'CVE-2026-142748 (CVSS 9.8): code injection in the page-compilation pipeline of ASP.NET on .NET Framework; one request with no login runs code as the web application\'s account. Fixed Dec 8 in the .NET Framework updates (restart required); ASP.NET Core and .NET 5+ are not affected. The method is public, Huntress, Blackpoint, VulnCheck, watchTowr and Previdian report exploitation, and CISA listed it in KEV on Dec 9 (due Dec 12). Machine keys and stored secrets stay valid after the patch. Covers interim mitigations, published log and process indicators, role follow-up (mail, update, remote-access and certificate-enrollment servers), hosts with no endpoint agent, what process data misses when the code runs inside the IIS worker, the computer-account certificate route (ESC1), and thirteen hunts in Splunk and ES|QL.',
    cves: ['CVE-2026-142748'],
    story_ids: ['04bdbda8-8cec-43bd-ad3b-573b49b5aa30'],
  },
  {
    slug: 'samba-dec-2026',
    title: 'Samba December fixes: no-login memory leak on every server, domain takeover on AD domain controllers',
    date: '2026-12-22',
    lane: 'Patch now + mitigate',
    summary: 'Samba 4.25.4 / 4.24.11 / 4.23.15 (Dec 17) fix 15 flaws and 4.25.3 / 4.24.10 / 4.23.14 (Dec 10) four more. CVE-2026-125632 (9.8): the svcctl RPC service returns server memory to an anonymous SMB session on every server role, default configuration, all versions since 3.4.0; reporters showed Samba it can expose password hashes and a domain controller\'s machine password. CVE-2026-135113 (9.8): heap overflow before login in the AD domain controller LDAP server, no workaround. Four logic flaws let a computer account or any domain user take over a Samba domain; CVE-2026-120972 (9.8) lets an attacker who relays or replays a login act as that user on any file server. Exploit code for the leak has been public since Dec 21. No exploitation reported by a primary source as of Dec 22 (one unsourced news claim), not in KEV (catalog of Dec 18). Ubuntu LTS and Debian 13 are fixed; Red Hat, SUSE, Debian 12 and the NAS vendors checked are not. Covers interim settings (restrict anonymous = 2, AES-128-GMAC off), the directory audits Samba asks for, Tenable package checks (no remote check, no IDS signature found), and eight hunts in Splunk and ES|QL.',
    cves: ['CVE-2026-125632', 'CVE-2026-135113', 'CVE-2026-142149', 'CVE-2026-125636', 'CVE-2026-135112', 'CVE-2026-142144', 'CVE-2026-120972', 'CVE-2026-110538', 'CVE-2026-126983', 'CVE-2026-151236', 'CVE-2026-135115', 'CVE-2026-142147', 'CVE-2026-154254', 'CVE-2026-154253', 'CVE-2026-154252', 'CVE-2026-142146', 'CVE-2026-142145', 'CVE-2026-120375', 'CVE-2026-120378'],
    story_ids: [],
  },
  {
    slug: 'ssrf-hunt-pack-2026',
    title: 'SSRF hunting and detection pack',
    date: '2026-12-09',
    lane: 'Hunt + harden',
    summary: 'Technique reference, no CVE. A WAF or access log records the request that asks a server to fetch a URL; only that server\'s own DNS lookups and outbound connections show whether it did. Nine template hunts in Splunk and Elastic ES|QL: inventory the endpoints that accept URLs, flag metadata, internal, non-HTTP and disguised-IP destinations and wildcard-DNS hostnames (nip.io, sslip.io) that resolve to an internal address, find out-of-band testing domains inbound and in DNS, list endpoints tested with a callback domain and afterwards pointed inward, pair a requested destination with what the server then resolved or reached, watch the web tier for new metadata callers and internal scanning, compare response size and time, and (AWS) find instance credentials used elsewhere. With a passive checklist for finding candidate endpoints, WAF, cloud and code-scanner coverage, remediation, hardening and fix verification. Ten of the 21 SSRF entries in the CISA exploited list were added in 2026.',
    cves: [],
    story_ids: [],
  },
  {
    slug: 'iis-access-bypass-2026',
    title: 'IIS access-rule bypass, fixed out of band (CVE-2026-105519)',
    date: '2026-12-10',
    lane: 'Patch now + hunt',
    summary: 'CVE-2026-105519 (CVSS 8.1, CWE-41): a path-equivalence flaw in IIS lets a request with no login get past access restrictions an application sets in configuration. Microsoft fixed it on Dec 10 in out-of-band Windows updates (restart required), states public disclosure and active exploitation, and CISA listed it in KEV the same day (due Dec 13). Microsoft\'s stated condition: ASP.NET Forms authentication plus configuration-based access restrictions on a protected endpoint; the outcome ranges from information exposure to code execution depending on the application. No method, indicator or scanner check was public on Dec 10. The update is separate from the Dec 8 .NET Framework update for NemesIIS: a server needs both. Covers the fixed builds, which update fixes which of the week\'s three IIS flaws, a read-only listing of applications that meet the condition, and five inferred hunts in Splunk and ES|QL.',
    cves: ['CVE-2026-105519'],
    story_ids: [],
  },
];

export const CARDS = RAW.map((c) => ({ status: 'active', archived_on: null, superseded_by: null, source: 'hand', url: `/cards/${c.slug}.html`, ...c }));
export const activeCards = () => CARDS.filter((c) => c.status === 'active');
// A hand-written card with no brief story and at least one declared CVE. Its automated coverage check
// (vendor lanes, exposure queries, Shodan counts) has no story row to ride on, so it is kept in a
// card_checks row named COVERAGE_ROW + slug (lib/db.js listCardCoverage / putCardCoverage). The prefix is
// upper case so it can never be a card's slug (lower case), and it has no character the database API
// reserves in a filter (a colon, a dot, a comma) or reads as a wildcard in a LIKE pattern (an underscore).
export const COVERAGE_ROW = 'COV-';
// The same kind of row, named ANNOUNCE_ROW + slug, records that a hand-written card with no brief story was
// announced to subscribers (lib/subscribe.js announceHandCards): a card with a story keeps that mark on its
// story row, and one without has nowhere else to keep it. The row is inserted before any mail goes out, and
// the primary key lets only one sweep insert it, so a card is announced once.
export const ANNOUNCE_ROW = 'ANN-';
export const storylessCard = (c) => c.source === 'hand' && !(c.story_ids || []).length && (c.cves || []).length > 0;

/**
 * (store) → (card) → its stored coverage check, or null. An AI card carries its own. A hand-written
 * card's rides on its manifest story rows (lib/hype.js writes raw_iocs.hype.card_coverage; the newest
 * wins), and one with no brief story keeps it in a row of its own (storylessCard above). Never throws:
 * a read that fails shows the card without its check.
 */
export async function coverageLookup(store) {
  let handRows = [];
  try { handRows = await store.getStories(CARDS.flatMap((c) => c.story_ids)); } catch { handRows = []; }
  const own = new Map();
  try { for (const r of await store.listCardCoverage(CARDS.filter(storylessCard).map((c) => c.slug))) own.set(r.slug, r.coverage); } catch { /* shown without it */ }
  return (c) => c.source === 'ai' ? c.coverage || null
    : own.get(c.slug) || handRows.filter((r) => c.story_ids.includes(r.id) && r.raw_iocs?.hype?.card_coverage).map((r) => r.raw_iocs.hype.card_coverage).sort((a, b) => String(b.checked_at).localeCompare(String(a.checked_at)))[0] || null;
}

/**
 * An index over a set of cards: by story id (following update chains) and by CVE. The manifest's
 * hand-written cards are one such set; the pipeline's auto-published AI cards (card_drafts rows
 * with status 'promoted') are added at request time with cardIndex().
 */
export function makeIndex(cards) {
  const byStory = new Map(cards.flatMap((c) => (c.story_ids || []).map((id) => [id, c])));
  /** The card naming any of these CVEs: an active one first, else the most recent. */
  const byCve = (cves) => {
    if (!cves?.length) return null;
    const hits = cards.filter((c) => (c.cves || []).some((v) => cves.includes(v)));
    if (!hits.length) return null;
    return hits.find((c) => c.status === 'active') || hits.sort((a, b) => b.date.localeCompare(a.date))[0];
  };
  /**
   * The card for a story, following its update chain. Every brief stores a fresh story row, and a
   * continuing story points at the row it updates (stories.updates_story_id); the manifest names
   * the row(s) from the day the card was written. So a card is found on the story itself, on the
   * row it updates, or further back. `lookup(id)` returns an earlier row ({ id, updates_story_id })
   * or null when the caller cannot load it; the last known id is still checked by value.
   */
  const forStory = (story, lookup = () => null) => {
    const seen = new Set();
    let s = story;
    while (s && s.id && !seen.has(s.id)) {
      seen.add(s.id);
      if (byStory.has(s.id)) return byStory.get(s.id);
      const next = s.updates_story_id;
      if (!next) break;
      if (byStory.has(next)) return byStory.get(next);
      s = lookup(next);
    }
    // The chain can miss: the matcher links a story to a sibling thread (a related CVE's story)
    // and the card is never reached. A CVE the card names is the same campaign whatever the chain
    // says, so fall back to the CVEs the story is about (lib/diff.js subjectCves: not one it only
    // lists or mentions, or a roundup would show the card of every flaw in it) — active cards first, then any.
    return byCve([...subjectCves(story)]);
  };
  return { cards, cardByStory: byStory, cardForStory: forStory, cardByCve: byCve };
}

const MANIFEST = makeIndex(CARDS);
export const cardByStory = MANIFEST.cardByStory;
export const cardForStory = MANIFEST.cardForStory;
export const cardByCve = MANIFEST.cardByCve;

/**
 * The AI re-issue draft to fold into a hand-written card's page: a 'draft' row whose reasons name the
 * card and which was written after the card's as-of date. A draft from the card's own day or earlier
 * predates the hand re-issue (dated the day it was checked), so the card supersedes it and the page
 * shows the card alone; the row itself is left as it is in the store.
 */
export function reissueDraftFor(card, drafts) {
  const reason = `re-issue of card ${card.slug}`;
  return (drafts || []).find((r) => (r.reasons || []).includes(reason) && String(r.created_at || '').slice(0, 10) > card.date) || null;
}

/**
 * A card_drafts row the pipeline published (status 'promoted', promoted_slug set) as a card
 * object shaped like a manifest entry. Served at /cards/<slug> (no .html: the static files are
 * the hand-written ones) by api/page.js from the row itself.
 */
export function aiCard(row) {
  const d = row.draft || {};
  return {
    slug: row.promoted_slug, title: row.title || d.title || '', date: String(row.created_at || '').slice(0, 10),
    lane: d.lane || '', summary: d.verdict || '', cves: d.cves || [], story_ids: row.thread_ids || [],
    status: d.archived_on ? 'archived' : 'active', archived_on: d.archived_on || null, superseded_by: null,
    source: 'ai', url: `/cards/${row.promoted_slug}`, draft_id: row.id, version: row.version || 1, coverage: d.coverage || null,
  };
}

/**
 * How many active AI cards the site carries: the page handler and the coverage sweep load the newest
 * this many, in full. An AI card that has gone quiet is archived in place by the coverage sweep
 * (lib/hype.js archiveQuiet: ARCHIVE_QUIET_DAYS without a development or an open watch), so the
 * count that matters is the cards of about a month; api/selfcheck.js says so on Discord well before
 * it gets here. An archived card keeps its URL, shows under "archived" on the Cards tab, and leaves
 * the Exposure and Response feeds and the daily checks. A revision is a new row, so it is active again.
 */
export const PUBLISHED_MAX = 200;
/** How many archived AI cards the Cards tab and the story links still know (a short read: no card text). */
export const ARCHIVED_MAX = 500;
/** An AI card with no development and no open watch for this many days is archived. */
export const ARCHIVE_QUIET_DAYS = 30;

/** The short read: what links a story to its card and lists a card by name, without the card's text. */
export const SHORT_COLUMNS = 'id,created_at,title,thread_ids,promoted_slug,version,status,draft->archived_on,draft->lane,draft->cves,draft->verdict';
const ARCHIVED_COLUMNS = SHORT_COLUMNS;
/**
 * The parts of a card a view can ask for on top of the short read, each one key of the stored draft:
 * the coverage check (over half of a card's row), the response actions with the Contain list they
 * restate, and the looked-up facts the action classes read.
 */
export const CARD_PARTS = ['coverage', 'actions', 'contain', 'enrich'];
const columnsFor = (parts) => [SHORT_COLUMNS, ...parts.map((p) => `draft->${p}`)].join(',');
/** A short row (the columns above arrive as top-level keys) shaped like a full one, with the parts asked for back under `draft`. */
const slimRow = (r, parts = []) => {
  if (r.draft) return r;
  const row = { ...r };
  const draft = { archived_on: r.archived_on || null, lane: r.lane || '', cves: r.cves || [], verdict: r.verdict || '' };
  for (const p of parts) { if (row[p] != null) draft[p] = row[p]; delete row[p]; }
  return { ...row, draft };
};

/**
 * The published AI cards: `active` rows in full (newest PUBLISHED_MAX), `archived` rows in short
 * (pass `archived: false` to skip that read). The split is asked of the database; if that filter
 * cannot be used, the newest rows are read as before and split here, and the log says so.
 * `full: false` reads the active rows in short as well: enough to link a story to its card (slug,
 * title, date, lane, verdict, CVEs, thread), with no card text, coverage or response actions. A page
 * that only links to cards asks for this; the full rows of every card were the largest read a page made.
 * `parts` (names from CARD_PARTS) reads the active rows in short plus those parts of each card: the
 * Exposure tab needs every card's coverage and none of its text, the Response tab the reverse.
 */
export async function publishedRows(store, { archived = true, full = true, parts = null } = {}) {
  const extra = parts ? CARD_PARTS.filter((p) => parts.includes(p)) : null;
  try {
    const [active, old] = await Promise.all([
      extra ? store.listCardDrafts({ status: 'promoted', archived: false, limit: PUBLISHED_MAX, columns: columnsFor(extra) })
        : full ? store.listCardDrafts({ status: 'promoted', archived: false, limit: PUBLISHED_MAX })
          : store.listCardDrafts({ status: 'promoted', archived: false, limit: PUBLISHED_MAX, columns: SHORT_COLUMNS }),
      archived ? store.listCardDrafts({ status: 'promoted', archived: true, limit: ARCHIVED_MAX, columns: ARCHIVED_COLUMNS }) : [],
    ]);
    return { active: extra ? active.map((r) => slimRow(r, extra)) : full ? active : active.map((r) => slimRow(r)), archived: old.map((r) => slimRow(r)) };
  } catch (e) {
    console.warn(`[cards] archive filter not usable (${String(e?.message || e).slice(0, 120)}): reading the newest ${PUBLISHED_MAX} unfiltered`);
    const rows = await store.listCardDrafts({ status: 'promoted', limit: PUBLISHED_MAX });
    return { active: rows.filter((r) => !r.draft?.archived_on), archived: archived ? rows.filter((r) => r.draft?.archived_on) : [] };
  }
}

/**
 * The hand-written card that covers a story of this AI card's thread, or null. A hand card written after the
 * pipeline published its own replaces it: the card loop stops revising the AI card from then on (a carded
 * thread is skipped), so the pages show the hand card and the AI card's address redirects to it.
 */
export function replacedBy(row) {
  const ids = new Set(row?.thread_ids || []);
  return CARDS.find((c) => (c.story_ids || []).some((id) => ids.has(id))) || null;
}

/** Hand-written cards plus the pipeline's published ones, indexed together. */
export function cardIndex(aiRows = []) {
  const taken = new Set(CARDS.map((c) => c.slug));
  const ai = aiRows.filter((r) => r.status === 'promoted' && r.promoted_slug && !taken.has(r.promoted_slug) && !replacedBy(r)).map(aiCard);
  return makeIndex([...CARDS, ...ai]);
}

/**
 * A URL slug for a published AI card: lowercase words of the title plus the year, unique against
 * the manifest and the slugs already in use. Stable for the life of the card (revisions keep it).
 */
export function slugFor(title, year, taken = new Set()) {
  const base = String(title || 'card').toLowerCase().replace(/cve-\d{4}-\d+/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').split('-').filter(Boolean).slice(0, 5).join('-') || 'card';
  const all = new Set([...CARDS.map((c) => c.slug), ...taken]);
  let slug = `${base}-${year}`; let n = 2;
  while (all.has(slug)) slug = `${base}-${year}-${n++}`;
  return slug;
}

const DAY = 86_400_000;
/**
 * Active cards whose campaign has gone quiet: the card is older than `quietDays`, no watch on
 * its stories is still active, and the last material development is older than `quietDays`.
 * @param watchRows [{ story_id, status, last_change_at }] for the cards' stories
 */
export function archiveCandidates(cards, watchRows, now = Date.now(), quietDays = 30) {
  const cutoff = now - quietDays * DAY;
  return cards.filter((c) => c.status === 'active').flatMap((c) => {
    if (new Date(c.date).getTime() > cutoff) return [];
    const ws = watchRows.filter((w) => c.story_ids.includes(w.story_id));
    if (ws.some((w) => w.status === 'active')) return [];
    const last = ws.map((w) => w.last_change_at).filter(Boolean).sort().at(-1) || null;
    if (last && new Date(last).getTime() > cutoff) return [];
    return [{ slug: c.slug, reason: `card dated ${c.date}, ${ws.length ? 'all watches expired' : 'no watches'}, last development ${last ? last.slice(0, 10) : 'none'}` }];
  });
}
