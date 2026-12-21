// Response actions for the hand-written cards, written by hand (lib/actions.js has the model for AI
// cards and the rules that turn either into classes and gates).
//
// Each entry restates a card's "Do now" list: `steps` is the list as the card prints it
// (test/actions.test.js fails when the two drift apart), `items` says what kind of action each step
// is, and `indicators` are the blockable indicators the card's sources published, with the role
// their context supports. Where the context does not say what an address is, the role is `unknown`
// and the block is a recommendation, not an automatic one. Values are public OSINT, raw.

const act = (step, kind, o = {}) => ({ step, kind, when: 'always', asset: 'any', reversible: true, pattern: null, ...o });
const ind = (type, role, ...values) => values.map((value) => ({ type, value, role }));

function card(steps, items, indicators = []) {
  const find = (v) => { const i = indicators.find((x) => x.value === v); if (!i) throw new Error(`hand action names an indicator the card does not list: ${v}`); return i; };
  return {
    v: 1, steps,
    items: items.map((a) => {
      if (!steps[a.step - 1]) throw new Error(`hand action names step ${a.step} of ${steps.length}`);
      return { ...a, text: steps[a.step - 1], targets: (a.targets || []).map(find) };
    }),
    indicators,
  };
}

const TRIPWIRE = 'Order matters: isolate, remove the daemon and hooks, and only then revoke. The token monitor may react to revocation.';

export const HAND_ACTIONS = {
  'beyondtrust-rs-2026': card([
    'Patch BT26-05 (upgrade to ≥24.3.1 first where needed); restrict appliance exposure',
    'Hunt back to late August: unknown .php POSTs and WebSocket paths at the reverse proxy; user_changed events raising Jump Item/team roles; file-transfer sessions by accounts whose roles changed',
    'Host: SUID binaries (/usr/bin/dbus-authd), post_boot.d additions, sudoers-template edits, haproxy.conf ACL changes',
    'Treat syslog-forwarding gaps bounded by a single session as tampering evidence',
    'Confirmed hit → rotate the vault\'s entire contents and every injected credential',
  ], [
    act(1, 'patch', { asset: 'appliance', reversible: false, pattern: 'BT26-05' }),
    act(1, 'restrict_exposure', { asset: 'appliance' }),
    act(2, 'hunt', { asset: 'appliance' }),
    act(3, 'hunt', { asset: 'appliance', pattern: '/usr/bin/dbus-authd' }),
    act(4, 'hunt', { asset: 'appliance' }),
    act(5, 'rotate_secret', { when: 'on_hit', asset: 'identity', reversible: false }),
  ], [
    ...ind('sha256', 'malware_file', '1f19b9a27d79c11bda00a1e8faf74a7fdd683d38ccef1b60df2fd0307e3aa462', 'dc14e215269a93fdbc4c1a80b984c23faf7af0911c6dbb85309796a6f2ae95fb'),
  ]),

  'litellm-2026': card([
    'Inventory: anywhere litellm resolved on Oct 21 — lockfiles, CI caches, image layers, pip list fleet-wide',
    'Sweep hosts for cook.pth / cook.py / sitecustomize.py in site-packages and /tmp/remote_code_loader.lock',
    'Hit = isolate, rebuild from clean base, rotate every credential the host could reach',
    'Check egress logs for litellm[.]dev and the GitHub dead drop (letters9813)',
    'CloudTrail: the STS → Bedrock pattern from the listed IPs since Oct 21',
  ], [
    act(1, 'hunt'),
    act(2, 'hunt', { pattern: '/tmp/remote_code_loader.lock' }),
    act(3, 'isolate_host', { when: 'on_hit' }),
    act(3, 'rebuild', { when: 'on_hit', reversible: false }),
    act(3, 'rotate_secret', { when: 'on_hit', asset: 'identity', reversible: false }),
    act(4, 'hunt', { asset: 'network', targets: ['litellm.dev', 'http://raw.githubusercontent.com/letters9813/pythonclient-test/main/domain.txt'] }),
    act(5, 'hunt', { asset: 'cloud', targets: ['165.227.201.8', '168.100.8.57'] }),
  ], [
    ...ind('ipv4', 'attack_source', '165.227.201.8', '168.100.8.57'),
    ...ind('domain', 'exfil', 'litellm.dev'),
    ...ind('url', 'exfil', 'http://litellm.dev/healthcheck'),
    ...ind('url', 'shared_service', 'http://github.com/letters9813', 'http://raw.githubusercontent.com/letters9813/pythonclient-test/main/domain.txt'),
  ]),

  'm365-token-spray-2026': card([
    'Verify CA truly covers all users / apps / client types — enumerate exclusions, don\'t assume',
    'Run the four hunts across Jul 14 → now: replayed sign-ins, DESKTOP-[hex8] device registrations, MFA wipe→re-register inside minutes, short/punctuation-named inbox rules',
    'Restrict device-code flow where not business-required',
    'Triage by credential validity, not spray volume: an AADSTS53003 block still means the password/session was good — reset it',
  ], [
    act(1, 'hunt', { asset: 'saas' }),
    act(2, 'hunt', { asset: 'saas' }),
    act(3, 'change_config', { asset: 'saas', pattern: 'device-code flow' }),
    act(4, 'revoke_session', { when: 'on_hit', asset: 'identity', pattern: 'AADSTS53003' }),
  ], [
    ...ind('ipv4', 'attack_source', '167.148.41.96', '192.159.99.172', '45.83.31.44', '124.198.132.33', '193.26.115.210', '193.26.115.72', '193.26.115.21', '193.26.115.16', '193.26.115.199', '193.26.115.221'),
    ...ind('ipv4', 'actor_infra', '185.238.2.195'),
    ...ind('ipv6', 'actor_infra', '2400:8d60:2::1:841d:5dd'),
  ]),

  'connectwise-m365-2026': card([
    'Query service-principal sign-ins for all seven appIds back to Oct 1 (review window Oct 13 → now at minimum)',
    'Entra audit: credential additions, new owners, app-role assignments, consent grants, privileged role changes since Oct 13 — on all apps, not just ConnectWise ones',
    'Pull user agents on any SP sign-ins found; Python/curl UAs from non-Azure IPs are the campaign shape',
    'Verify tenant presence by Graph lookup per appId; confirm Conditional Access evaluates multi-tenant SPs',
    'Review federated credentials on locally registered applications (guide §4) — issuer/subject trusts are persistence that survives secret rotation',
    'Former customers: run the same checks — stale consents were swept too',
    'Never a customer: filter the Service principal sign-ins tab for the all-zeros ID and the seven appIds; if present, apply Microsoft\'s documented block (create the service principal for that appId, then disable it) — defense in depth now that ConnectWise has disabled the identities, and it brings the app under Conditional Access',
  ], [
    act(1, 'hunt', { asset: 'saas' }),
    act(2, 'hunt', { asset: 'saas' }),
    act(3, 'hunt', { asset: 'saas' }),
    act(4, 'hunt', { asset: 'saas' }),
    act(5, 'hunt', { asset: 'saas' }),
    act(6, 'hunt', { asset: 'saas' }),
    act(7, 'hunt', { asset: 'saas' }),
    act(7, 'disable_account', { when: 'on_hit', asset: 'saas', note: 'Microsoft\'s documented block: create the service principal for the appId, then disable it.' }),
  ], [
    // the card's password-spray range; the reporting calls them VPN addresses, so others may share them
    ...ind('ipv4', 'shared_service', '187.15.89.186', '187.15.90.217', '187.15.88.186'),
    ...ind('ipv4', 'attack_source', '144.172.94.243', '144.172.64.60', '144.172.64.128'),
    ...ind('ipv4', 'unknown', '144.172.64.99'), // "likely unrelated to app sign-ins"
  ]),

  'php2shell-2026': card([
    'Patch internet-facing PHP first; then internal; verify EOL hosts got distro backports or are flagged for migration',
    'Run the hunt list against web-server logs and EDR for the window since Oct 20 (details leaked pre-patch)',
    'Inventory where session upload-progress is enabled and where mod_php still runs',
    'Container images bundling PHP need rebuilds, same as any runtime flaw',
    'OT/ICS: check Siemens, Schneider Electric, ABB, Johnson Controls, Belden, HMS and Wibu-Systems advisories for PHP-based products; PHP is often embedded and not visible to a version scan',
  ], [
    act(1, 'patch', { asset: 'server', reversible: false }),
    act(2, 'hunt', { asset: 'server' }),
    act(3, 'hunt', { asset: 'server', pattern: 'session upload-progress' }),
    act(4, 'patch', { asset: 'server', reversible: false }),
    act(5, 'hunt', { asset: 'appliance' }),
  ], [
    ...ind('ipv4', 'attack_source', '45.198.224.169', '217.60.242.76', '85.11.167.243'),
    ...ind('ipv4', 'payload_host', '206.188.197.105', '92.118.112.100'),
    ...ind('ipv4', 'c2', '134.199.154.64'),
    ...ind('domain', 'c2', 'thunder.godofthunder.st'),
    // published in a vendor's list without a statement of what each address did
    ...ind('ipv4', 'unknown', '103.147.220.17', '193.47.62.24', '107.189.14.87', '45.134.225.16', '152.233.51.69', '185.161.210.29', '185.196.220.132', '181.215.186.252', '87.121.84.174'),
    ...ind('ipv6', 'unknown', '2409:40d2:204e:4be:2a1f:f9c9:a055:e00b'),
  ]),

  'gitlab-onigmo-2026': card([
    'Inventory self-managed GitLab — including "someone\'s team runner box" instances outside central management',
    'Upgrade to the fixed version for the line; do not count Oct 12 patches as done',
    'Run GitLab\'s two Sigma rules over application logs back to Oct 20',
    'Internet-facing instances that cannot patch today: restrict unauthenticated access at the edge until they can',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'hunt', { asset: 'server' }),
    act(4, 'restrict_exposure', { when: 'if_exposed', asset: 'server' }),
  ]),

  'emudhra-distrust-2026': card([
    'Inventory certificates chaining to emSign/eMudhra roots — servers first, then API clients, CI/CD runners, proxies and appliances',
    'Replace affected chains with another trusted CA before the Chrome removal — eMudhra replaces affected certs free via partners, but with their TLS business ending, migrate to a different CA rather than re-issuing under a sunsetting root',
    'Update independent trust stores: Go toolchains, ca-certificates bundles, NSS, vendor appliances',
    'Test critical clients against the disclosure site\'s test hosts',
    'Pre-brief the help desk: Chrome cert errors starting Oct 27 have a known cause — and never "fix" them by disabling certificate verification',
  ], [
    act(1, 'hunt'),
    act(2, 'rotate_secret', { when: 'if_exposed', reversible: false }),
    act(3, 'patch', { reversible: false }),
    act(4, 'hunt'),
    act(5, 'other'),
  ]),

  'nodejs-oct-2026': card([
    'Inventory every Node runtime: hosts, container images, SEA binaries — each image bundles its own copy and needs a rebuild, not just a host patch',
    'Upgrade to 26.12.1 / 24.22.1 / 22.23.4; rebuild and redeploy images',
    'Quick per-host check: npx is-my-node-vulnerable (official Node.js project tool)',
    'Flag anything on EOL 20.x or earlier for migration — it stays vulnerable forever',
    'Where patching lags: pin outbound Accept-Encoding away from br and audit routes accepting Brotli bodies',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'hunt', { asset: 'server', pattern: 'npx is-my-node-vulnerable' }),
    act(4, 'other', { asset: 'server' }),
    act(5, 'change_config', { when: 'if_exposed', asset: 'server', pattern: 'Accept-Encoding' }),
    act(5, 'hunt', { when: 'if_exposed', asset: 'server' }),
  ]),

  'agentic-intrusion-hunts-2026': card([
    'Schedule A1, A2 and A4 against cloud control-plane and identity logs — these three catch the loop regardless of framework',
    'Seed canary credentials this week (runbook below) and wire A7 as an incident-severity alert',
    'Stand up one fake win beside them — a decoy admin API that accepts any credential and returns success; the agent records the win and moves on, and you get the source, the credential it tried and the timing',
    'Run A5 and A6 over the last 30 days as a one-time hunt; keep the ARTEX name-based layer running beside them',
    'Inventory long-lived credentials the frameworks feed on: static IAM keys, Kudu publishing credentials, SAS tokens, SP secrets — rotate to short-lived where possible',
    'Put the edge\'s managed SSRF rules in blocking mode after a log-only pass and add a custom rule on every parameter that takes a URL; key rate limits to account, token and session, and answer agent-like clients slowly with one generic error (edge section below)',
    'Schedule A8, and fix the fetchers behind the edge: a connection-time destination check, a metadata service that requires a session token, an egress allow-list for the web tier',
  ], [
    act(1, 'hunt', { asset: 'cloud' }),
    act(2, 'other', { asset: 'identity' }),
    act(3, 'other', { asset: 'cloud' }),
    act(4, 'hunt', { asset: 'cloud' }),
    act(5, 'hunt', { asset: 'identity' }),
    act(5, 'rotate_secret', { asset: 'identity', reversible: false }),
    act(6, 'change_config', { asset: 'network' }), // several edge settings at once, not one narrow request filter: a person's change
    act(7, 'hunt', { asset: 'server' }),
    act(7, 'change_config', { asset: 'server' }),
    act(7, 'limit_egress', { asset: 'network' }),
  ], [
    ...ind('ipv4', 'c2', '85.11.167.52', '199.19.95.68', '199.19.95.67', '199.19.95.66'),
    ...ind('ipv4', 'actor_infra', '31.77.229.35', '178.16.54.129', '85.11.168.45', '91.92.240.238', '104.168.112.237', '204.44.66.81', '198.44.123.66', '192.236.172.197', '103.122.245.194'),
    ...ind('ipv4', 'attack_source', '199.19.77.84'),
    ...ind('ipv4', 'shared_service', '199.19.77.18'), // a Tor exit: "may carry unrelated traffic"
    // one value two tables of the same report disagree on, and two the source calls "potentially associated"
    ...ind('ipv4', 'unknown', '178.15.54.129', '157.22.126.128', '65.87.223.26'),
    ...ind('domain', 'shared_service', 'webhook.site'),
  ]),

  'jest-canvas-mock-2026': card([
    'Scope: search every lockfile and its git history since May 18 for the three versions, @antv/setup and commit 1916faa3…; then CI logs and registry-proxy caches. Purge cached tarballs',
    'Sweep developer laptops and self-hosted runners for the persistence files — they survive a rollback, and log retention may not reach back to May',
    'On a hit, order matters: isolate, remove the daemon and hooks first, then revoke. Snyk warns the token monitor may react to revocation, and the payload carries the string "IfYouInvalidateThisTokenItWillNukeTheComputerOfTheOwner"',
    'Rotate everything the machine could read: npm and GitHub tokens, cloud keys, SSH keys, kubeconfig, Vault, database strings, Slack',
    'Audit GitHub and npm: Dune-named public repos, the injected branch and workflow, unexpected publishes from your accounts after May 19',
    'Block t.m-kosche[.]com at DNS and proxy; pin 2.5.8; use npm ci in CI',
  ], [
    act(1, 'hunt', { pattern: '@antv/setup' }),
    act(1, 'remove_artifact', { asset: 'server', reversible: false, pattern: 'Purge cached tarballs' }),
    act(2, 'hunt', { asset: 'workstation' }),
    act(3, 'isolate_host', { when: 'on_hit', asset: 'workstation', note: TRIPWIRE }),
    act(3, 'remove_artifact', { when: 'on_hit', asset: 'workstation', reversible: false, note: TRIPWIRE }),
    act(3, 'rotate_secret', { when: 'on_hit', asset: 'identity', reversible: false, note: TRIPWIRE }),
    act(4, 'rotate_secret', { when: 'on_hit', asset: 'identity', reversible: false, note: TRIPWIRE }),
    act(5, 'hunt', { asset: 'saas' }),
    act(6, 'block_indicator', { asset: 'network', targets: ['t.m-kosche.com'] }),
    act(6, 'change_config', { asset: 'server', pattern: 'npm ci' }),
  ], [
    ...ind('domain', 'exfil', 't.m-kosche.com'),
    ...ind('ipv4', 'exfil', '185.95.159.32'),
    // the alternative exfil route one source reports is a messenger's file service
    ...ind('domain', 'shared_service', 'filev2.getsession.org'),
  ]),

  // no campaign infrastructure is published for this one: nothing to block by indicator
  'java4shell-2026': card([
    'Scope with three checks: runtime 17.0.6 or later, x86-64 with AVX-512 VBMI, untrusted Base64 on the path. Count bundled runtimes in vendor products, container images and appliances; a software inventory often misses them',
    'Patch to the vendor\'s fixed build and restart every JVM, internet-facing identity, CI and artifact services first; rebuild and redeploy container images',
    'Where no fixed build exists yet (vendor-bundled runtimes, images not yet rebuilt), start the JVM with -XX:-UseBASE64Intrinsics and confirm it on the running process with jcmd',
    'Restrict public access to Keycloak, Jira, Confluence, Jenkins and Artifactory login and management surfaces until they are patched or mitigated',
    'Turn on the edge rule for malformed Base64 in log mode, review the matches, then block; it covers inbound HTTP only',
    'Hunt back to Nov 17, and to Sept 9 where logs allow: malformed Base64 at the edge, decoder exception bursts, JVM crash logs, shells spawned by Java services',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'change_config', { asset: 'server', pattern: '-XX:-UseBASE64Intrinsics' }),
    act(4, 'restrict_exposure', { asset: 'server' }),
    act(5, 'waf_rule', { asset: 'network', pattern: 'malformed Base64' }),
    act(6, 'hunt', { asset: 'server' }),
  ]),
  // no campaign infrastructure is published for this one either: nothing to block by indicator
  'nginx2root-2026': card([
    'Inventory every NGINX, including ingress controllers, gateways, proxy managers, appliances and container images built on it; note which listeners have HTTP/2 on and which proxy to a backend',
    'Upgrade to NGINX Open Source 1.30.7 or 1.31.9, NGINX Plus 37.0.8.1 or 37.3.0.1, or the fixed Debian, Ubuntu or Red Hat package, internet-facing first; rebuild images, then restart rather than reload',
    'Where no fixed package exists yet (the archived community ingress controller, products and images built on NGINX), turn HTTP/2 off on every listener, restart, and confirm with an ALPN check',
    'Block the SCTP kernel module on hosts and container nodes that do not use it; the worker-to-root step has no kernel patch yet',
    'Put a tripwire on the worker: alert on any program started by the NGINX worker account, and on worker crash bursts',
    'Plan the move off the archived community ingress-nginx controller; it will not receive this fix',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'change_config', { asset: 'server', pattern: 'turn HTTP/2 off' }),
    act(4, 'change_config', { asset: 'server', pattern: 'SCTP kernel module' }),
    act(5, 'hunt', { asset: 'server' }),
    act(6, 'other', { asset: 'server' }),
  ]),
  // two hosts are published with a stated role; neither is named by a step, so they are listed, not blocked by rule
  'nemesiis-2026': card([
    'List every IIS server and every product that runs on one, internet-facing first, both ports; add the appliances and embedded devices found from the network',
    'Install the December 8 .NET Framework update, restart, then confirm the build. An update reported as installed with a restart pending is not a fix (Huntress)',
    'Where that cannot happen today: remove exposure, add edge rules, turn legacy path handling off',
    'Run the hunts below over web logs and process data back to December 8, on patched servers too',
    'Stop the web service on servers where IIS is on and hosts nothing',
    'Install the December Windows cumulative update as well: IIS2Bleed (CVE-2026-145705) is a separate flaw in a different component and can leak the same machine keys',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'restrict_exposure', { asset: 'server', when: 'if_exposed', pattern: 'remove exposure' }),
    act(3, 'waf_rule', { asset: 'network', when: 'if_exposed', pattern: 'add edge rules' }),
    act(3, 'change_config', { asset: 'server', when: 'if_exposed', pattern: 'turn legacy path handling off' }),
    act(4, 'hunt', { asset: 'server' }),
    act(5, 'change_config', { asset: 'server', pattern: 'Stop the web service' }),
    act(6, 'patch', { asset: 'server', reversible: false }),
  ], [
    ...ind('domain', 'c2', '888317.xyz'),
    ...ind('domain', 'payload_host', 'kaquanhao.oss-cn-hongkong.aliyuncs.com'),
  ]),
  // no campaign infrastructure is published for the December Samba flaws: nothing to block by indicator
  'samba-dec-2026': card([
    'Inventory every Samba: domain controllers, file and print servers, domain members running winbind, NAS and storage products, container images. Note which accept SMB from outside their own network segment',
    'Update to 4.25.4, 4.24.11 or 4.23.15, or the fixed Ubuntu or Debian 13 package, domain controllers first, then anything reachable from untrusted networks; restart the services',
    'Where no fixed package exists yet (Red Hat family, SUSE, Debian 12, NAS products): set restrict anonymous = 2, limit TCP 139 and 445 to trusted clients, and ask the vendor for a date',
    'Domain controllers that cannot be updated today have no workaround for the LDAP flaws: keep the LDAP and Kerberos ports off untrusted networks until they are',
    'Remove AES-128-GMAC from both signing lists, and check the December 10 update is in: it is a separate release',
    'Switch on the directory and group audit logs on domain controllers, then run the directory audits above once',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'change_config', { asset: 'server', pattern: 'restrict anonymous = 2' }),
    act(3, 'restrict_exposure', { asset: 'server', pattern: 'limit TCP 139 and 445 to trusted clients' }),
    act(4, 'restrict_exposure', { asset: 'server', pattern: 'keep the LDAP and Kerberos ports off untrusted networks' }),
    act(5, 'change_config', { asset: 'server', pattern: 'Remove AES-128-GMAC' }),
    act(6, 'change_config', { asset: 'server', pattern: 'Switch on the directory and group audit logs' }),
    act(6, 'hunt', { asset: 'server', pattern: 'run the directory audits' }),
  ]),
  // a technique card: the testing domains it lists are shared services, so nothing here is a block list
  'ssrf-hunt-pack-2026': card([
    'Run Q1 over 30 days to list the endpoints that accept URLs, and give the list to the application owners with the code-search checklist',
    'Run Q2, Q3, Q3b and Q4 over the same window, then Q5 for the destinations that show up on both sides',
    'Schedule Q6 and Q9 as alerts: a server newly calling a metadata endpoint, or instance credentials used from elsewhere, needs no tuning to matter',
    'Require IMDSv2 on every instance and set default-deny egress from the web tier',
    'Fix in code: allow-list destinations, validate the resolved address on every hop, restrict schemes, stop following redirects',
    'Turn on DNS query logging and egress logging for application servers wherever Q4 to Q7 came back empty because the data is not collected',
  ], [
    act(1, 'hunt', { asset: 'server' }),
    act(2, 'hunt', { asset: 'server' }),
    act(3, 'hunt', { asset: 'cloud' }),
    act(4, 'change_config', { asset: 'cloud', pattern: 'Require IMDSv2' }),
    act(4, 'limit_egress', { asset: 'network', pattern: 'default-deny egress' }),
    act(5, 'other', { asset: 'server' }),
    act(6, 'change_config', { asset: 'network' }),
  ]),
  // nothing blockable is published for this flaw: no indicators
  'iis-access-bypass-2026': card([
    'Install the December 10 out-of-band Windows update on every IIS server, internet-facing first, restart, then confirm the OS build against the table',
    'Confirm the December 8 .NET Framework update is on the same servers: the out-of-band update does not carry the NemesIIS fix',
    'List the applications that use Forms authentication with access rules in configuration, and what each protected page can do',
    'Where the update cannot go on today: remove exposure or put the application behind a VPN or an allowlist; add the Azure Front Door rule where the application is already behind it',
    'Run the hunts below over web logs and process data, as far back as retention allows, on patched servers too',
    'Ask the vendor of each IIS-hosted product with its own login page whether it is affected',
  ], [
    act(1, 'patch', { asset: 'server', reversible: false }),
    act(2, 'patch', { asset: 'server', reversible: false }),
    act(3, 'hunt', { asset: 'server' }),
    act(4, 'restrict_exposure', { asset: 'server', when: 'if_exposed', pattern: 'remove exposure' }),
    act(4, 'waf_rule', { asset: 'network', when: 'if_exposed', pattern: 'add the Azure Front Door rule' }),
    act(5, 'hunt', { asset: 'server' }),
    act(6, 'other', { asset: 'server' }),
  ]),
};
