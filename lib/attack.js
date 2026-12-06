// ATT&CK technique-ID validation against the committed mirror (lib/attack-ids.json, refreshed by
// `npm run update-attack`): the Enterprise matrix and the ICS matrix. The two share no IDs.
// Revoked and deprecated techniques are not in the mirror.

import { readFileSync } from 'node:fs';

const data = JSON.parse(readFileSync(new URL('./attack-ids.json', import.meta.url), 'utf8'));
const ENTERPRISE = data.techniques;
const ICS = data.ics?.techniques || {};
export const ATTACK_VERSION = data.version;
export const ATTACK_ICS_VERSION = data.ics?.version || null;

export const normTechnique = (id) => String(id || '').trim().toUpperCase();
/** In the ATT&CK for ICS matrix (control-system side), as opposed to Enterprise. */
export const isIcsTechnique = (id) => typeof id === 'string' && Object.hasOwn(ICS, normTechnique(id));
export const isValidTechnique = (id) => typeof id === 'string' && (Object.hasOwn(ENTERPRISE, normTechnique(id)) || isIcsTechnique(id));
export const techniqueName = (id) => ENTERPRISE[normTechnique(id)] || ICS[normTechnique(id)] || null;
