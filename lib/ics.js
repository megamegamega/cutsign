// The ICS / OT tag: is a story about industrial control systems or operational technology?
//
// It is a tag, not a lane. A lane says what to do (Patch now, Hunt / IR, Prepare); this says what
// kind of environment the story touches, and an ICS story still carries a lane and a priority.
//
// A story is tagged when any one of these holds, and the reasons are kept so the page can say why:
//   - extraction tagged it (`ics` in sector_relevance; see prompts/extract.system.md)
//   - it carries a technique from the ATT&CK for ICS matrix
//   - its title or summary names control-system technology in words that mean little else
//     (SCADA, an OT network, a refrigeration controller, a water utility), or two weaker hints together
//     (a vendor that also makes IT products, "PLC", which is also a company suffix)
// The wording rule exists so stories extracted before the tag did are found too. It reads only the
// title and summary Cutsign wrote itself, and it changes nothing about priority or selection.

import { isIcsTechnique, normTechnique } from './attack.js';

export const ICS_TAG = 'ics';
const TAG_LIKE = /^(?:ics|ot|scada|ics\/ot|ot\/ics)$|industrial control|operational tech/i;

/** sector_relevance with the one canonical tag added when the tags or techniques call for it. */
export function withIcsTag(sectors = [], techniques = []) {
  const list = (sectors || []).filter((t) => typeof t === 'string');
  const has = list.some((t) => TAG_LIKE.test(t.trim())) || (techniques || []).some(isIcsTechnique);
  return has && !list.includes(ICS_TAG) ? [...list, ICS_TAG] : list;
}

// [label shown as the reason, pattern]. Acronyms are case-sensitive: "ot" and "ics" are everywhere.
const STRONG = [
  ['SCADA', /\bSCADA\b/],
  ['OT', /\bOT\b/],
  // not the calendar file type, not a publisher's name ("Kaspersky ICS CERT"); Ivanti Connect Secure is handled below
  ['ICS', /\bICS\b(?![ -]CERT)(?! (?:file|attachment|invite|calendar))/],
  ['HMI', /\bHMIs?\b/],
  ['RTU', /\bRTUs?\b/],
  ['PLCs', /\bPLCs\b|\bPLC (?:runtime|program|logic|firmware|controller)s?\b/],
  ['industrial control', /\bindustrial control|\bcontrol systems? (?:operator|network|environment)s?\b/i],
  ['operational technology', /\boperational technology\b/i],
  ['programmable logic controller', /\bprogrammable logic\b/i],
  ['engineering workstation', /\bengineering workstations?\b/i],
  ['safety system', /\bsafety instrumented|\bsafety controllers?\b/i],
  ['industrial protocol', /\b(?:Modbus|DNP3|PROFINET|PROFIBUS|EtherNet\/IP|OPC UA|BACnet|S7comm|IEC 61850|IEC 60870|IEC 62443)\b/i],
  ['CODESYS', /\bCODESYS\b/i],
  ['ICS advisory', /\bICSA-\d|\bICS advisor/],
  ['industrial equipment', /\bindustrial (?:equipment|automation|robots?|controllers?|refrigeration|gateways?|serial|routers?|switch(?:es)?|devices?|networks?|vendors?|products?|processes|process|systems?|plants?|sites?|operations?)\b/i],
  ['refrigeration controller', /\brefrigeration (?:controllers?|systems?|supplier|monitoring)\b|\bfridge firmware\b/i],
  ['building automation', /\bbuilding (?:management|automation) systems?\b/i],
  ['brake controller', /\bbrake controllers?\b/i],
  ['water utility', /\bwater[- ](?:utilit(?:y|ies)|treatment|system operators?|plants?)\b|\bwastewater\b/i],
  ['power grid', /\bpower grid|\belectric(?:ity)? (?:grid|utilit(?:y|ies)|networks?)\b|\bsubstations?\b/i],
  ['oil and gas', /\boil and gas\b|\brefiner(?:y|ies)\b|\bpipeline (?:company|operator)s?\b/i],
  ['mine operations', /\buranium mine|\bmining operations\b/i],
];
const WEAK = [
  ['PLC', /\bPLC\b/],
  ['industrial vendor', /\b(?:Siemens|Rockwell|Schneider Electric|ABB|Phoenix Contact|Hitachi Energy|Honeywell|Emerson|Yokogawa|Mitsubishi Electric|Omron|Beckhoff|WAGO|Moxa|Advantech|Unitronics|Copeland|Danfoss|Dixell|Delta Electronics)\b/],
  ['SIMATIC', /\bSIMATIC\b|\bIoT2050\b/],
  ['controller', /\bcontrollers?\b(?<!domain controllers?)/i],
  ['industrial', /\bindustrial\b/i],
  ['energy sector', /\b(?:energy|utilit(?:y|ies)|manufacturing) (?:sector|organi[sz]ations?|compan(?:y|ies)|firms?)\b/i],
  ['plant floor', /\bplant floor|\bfactory floor|\bproduction lines?\b/i],
];

/** Why a story is ICS / OT: [] when it is not. `story` needs title and summary; tags and techniques count when present. */
export function icsSignals(story = {}) {
  const out = [];
  if ((story.sector_relevance || []).some((t) => typeof t === 'string' && TAG_LIKE.test(t.trim()))) out.push('tagged at extraction');
  const tech = (story.attack_techniques || []).filter(isIcsTechnique).map(normTechnique);
  if (tech.length) out.push(`ATT&CK for ICS ${[...new Set(tech)].join(', ')}`);
  const text = `${story.title || ''}\n${story.summary || ''}`;
  // "ICS" is also how Ivanti Connect Secure is abbreviated
  const strong = STRONG.filter(([label, re]) => re.test(text) && !(label === 'ICS' && /\bIvanti\b/i.test(text))).map(([label]) => label);
  const weak = WEAK.filter(([, re]) => re.test(text)).map(([label]) => label);
  if (strong.length) out.push(...strong);
  if (strong.length ? weak.length : weak.length >= 2) out.push(...weak.filter((w) => !strong.includes(w)));
  return out;
}
export const isIcsStory = (story) => icsSignals(story).length > 0;

// What the database is asked for before the rule above decides: selective, case-insensitive
// substrings of title and summary (the same filter grammar the site search uses), plus the tag.
// Broader than the rule on purpose; a row it lets through that the rule rejects costs only bytes.
// The bare acronyms are asked for between spaces, beside a slash, or opening the text (ICS_OPENERS).
// One standing alone against a comma or bracket is not asked for: those characters are reserved in
// the filter grammar, and such a story nearly always passes on another term or on its tag.
export const ICS_PREFILTER = ['scada', ' ot ', ' ot/', '/ot ', ' ics ', ' ics-', '/ics', 'icsa-', 'hmi', 'plc', ' rtu', 'industrial', 'operational technology',
  'control system', 'programmable', 'engineering workstation', 'safety instrumented', 'modbus', 'dnp3', 'profinet', 'opc ua', 'bacnet', 'codesys',
  'refrigeration', 'fridge', 'building management', 'building automation', 'brake controller', 'wastewater', 'water utilit', 'water-utilit', 'water treatment', 'water-treatment', 'water plant',
  'power grid', 'electricity', 'electric utilit', 'substation', 'oil and gas', 'refiner', 'pipeline compan', 'pipeline operator', 'uranium',
  'siemens', 'rockwell', 'schneider', 'copeland', 'danfoss', 'phoenix contact', 'hitachi energy', 'honeywell', 'unitronics', 'moxa', 'simatic'];

const ICS_OPENERS = ['ics ', 'ot '];

/** The prefilter as PostgREST `or` filters, each short enough to sit comfortably in a URL. */
export function icsFilters(maxLen = 1500) {
  const out = [];
  let cur = [`sector_relevance.cs.{${ICS_TAG}}`, ...ICS_OPENERS.flatMap((t) => [`title.ilike.${t}%`, `summary.ilike.${t}%`])];
  for (const t of ICS_PREFILTER) {
    const pair = [`title.ilike.%${t}%`, `summary.ilike.%${t}%`];
    if ([...cur, ...pair].join(',').length > maxLen) { out.push(cur.join(',')); cur = []; }
    cur.push(...pair);
  }
  if (cur.length) out.push(cur.join(','));
  return out;
}
/** The same prefilter for a row in hand (the in-memory store, and tests that the two agree). */
export function passesIcsPrefilter(story = {}) {
  if ((story.sector_relevance || []).includes(ICS_TAG)) return true;
  const title = String(story.title || '').toLowerCase(); const summary = String(story.summary || '').toLowerCase();
  return ICS_PREFILTER.some((t) => title.includes(t) || summary.includes(t)) || ICS_OPENERS.some((t) => title.startsWith(t) || summary.startsWith(t));
}
