// AXON open proof format v0 — reference verifier. One file, no dependencies, WebCrypto only: runs in Node ≥ 22, browsers and Workers.
// Anyone can confirm a proof without asking AXON (spec v2.1 §2.4). Specification: proof-format/v0/SPEC.md.
//   import { verifyProof } from './axon-verify.mjs';
//   const r = await verifyProof(proofJson, { keys: { '<key_id>': '<SPKI DER, base64>' }, ledger: [{ seq, hash }, …], policies: { '<id>': policyBody } });
//   r.ok === true only when every check that ran passed; r.checks says which ran (OK / FAIL / NOT_CHECKED).
export const FORMAT = 'axon-proof/v0';
export const FORBIDDEN = ['fraude', 'fraud', 'duplo financiamento', 'double financing', 'double-financing', 'risco', 'risk', 'ilegal', 'illegal', 'limpo', 'clean'];
const HEX64 = /^[0-9a-f]{64}$/; const DATE = /^\d{4}-\d{2}-\d{2}/;

/** canonical JSON: object keys sorted, no whitespace, finite numbers, JSON.stringify escaping (SPEC §3) */
export function canonical(v) {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') { if (!Number.isFinite(v)) throw new TypeError('non-finite number'); return JSON.stringify(v); }
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  throw new TypeError(`not JSON: ${typeof v}`);
}
const enc = (s) => new TextEncoder().encode(s);
export async function sha256Hex(s) { return [...new Uint8Array(await crypto.subtle.digest('SHA-256', enc(s)))].map((b) => b.toString(16).padStart(2, '0')).join(''); }
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function edVerify(spkiB64, text, sigB64) {
  try { const k = await crypto.subtle.importKey('spki', b64(spkiB64), { name: 'Ed25519' }, false, ['verify']); return await crypto.subtle.verify({ name: 'Ed25519' }, k, b64(sigB64), enc(text)); }
  catch { return false; }
}
/** the signed body: the document without proof_sha256 and signature */
export const bodyOf = (doc) => { const { proof_sha256: _h, signature: _s, ...body } = doc; return body; };
export const factBody = (f) => { const { attestation: _a, ...rest } = f; return rest; };

function shape(d) {
  const p = []; const str = (x, n) => { if (typeof x !== 'string' || !x) p.push(`${n}: string required`); };
  if (!d || typeof d !== 'object' || Array.isArray(d)) return ['document is not an object'];
  if (d.format !== FORMAT) p.push(`format must be ${FORMAT}`);
  str(d.id, 'id'); if (typeof d.issued_at !== 'string' || !DATE.test(d.issued_at)) p.push('issued_at: date required');
  if (!d.issuer || typeof d.issuer !== 'object') p.push('issuer required'); else { str(d.issuer.name, 'issuer.name'); str(d.issuer.key_id, 'issuer.key_id'); }
  if (!d.obligation || typeof d.obligation !== 'object') p.push('obligation required'); else str(d.obligation.kind, 'obligation.kind');
  if (!Array.isArray(d.facts) || !d.facts.length) p.push('facts: non-empty list required');
  else d.facts.forEach((f, i) => { str(f?.id, `facts[${i}].id`); str(f?.source_url, `facts[${i}].source_url`); if (!HEX64.test(f?.snapshot_sha256 ?? '')) p.push(`facts[${i}].snapshot_sha256: 64 hex`);
    if (!['PUBLIC_REGISTER', 'THIRD_PARTY'].includes(f?.source_kind)) p.push(`facts[${i}].source_kind`); if (f?.source_kind === 'PUBLIC_REGISTER' && !f?.ledger) p.push(`facts[${i}].ledger: required for PUBLIC_REGISTER`);
    if (f?.ledger && (!Number.isSafeInteger(f.ledger.seq) || !HEX64.test(f.ledger.hash ?? ''))) p.push(`facts[${i}].ledger`); });
  if (!Array.isArray(d.claims) || !d.claims.length) p.push('claims: non-empty list required');
  else d.claims.forEach((c, i) => { str(c?.id, `claims[${i}].id`); str(c?.text, `claims[${i}].text`); if (!Array.isArray(c?.cites) || !c.cites.length) p.push(`claims[${i}].cites: non-empty list`); });
  if (!d.policy || typeof d.policy !== 'object') p.push('policy required'); else { str(d.policy.id, 'policy.id'); if (!HEX64.test(d.policy.sha256 ?? '')) p.push('policy.sha256: 64 hex'); }
  if (!d.verdict || typeof d.verdict !== 'object') p.push('verdict required'); else { str(d.verdict.value, 'verdict.value'); str(d.verdict.rule_version, 'verdict.rule_version'); }
  if (d.ledger_head !== undefined && !HEX64.test(d.ledger_head)) p.push('ledger_head: 64 hex');
  if (!HEX64.test(d.proof_sha256 ?? '')) p.push('proof_sha256: 64 hex');
  if (!d.signature || d.signature.alg !== 'Ed25519' || typeof d.signature.key_id !== 'string' || typeof d.signature.sig !== 'string') p.push('signature {alg: Ed25519, key_id, sig} required');
  else if (d.issuer && d.signature.key_id !== d.issuer.key_id) p.push('signature.key_id is not issuer.key_id');
  return p;
}

export async function verifyProof(doc, opt = {}) {
  const checks = {}; const problems = [];
  const fail = (k, why) => { checks[k] = 'FAIL'; problems.push(`${k}: ${why}`); };
  let d = doc; if (typeof doc === 'string') { try { d = JSON.parse(doc); } catch { return { ok: false, checks: { schema: 'FAIL' }, problems: ['not JSON'] }; } }
  const sp = shape(d); if (sp.length) { checks.schema = 'FAIL'; problems.push(...sp.map((x) => `schema: ${x}`)); return { ok: false, checks, problems }; }
  checks.schema = 'OK';
  const body = canonical(bodyOf(d));
  if ((await sha256Hex(body)) !== d.proof_sha256) fail('hash', 'proof_sha256 is not sha256 of the canonical body'); else checks.hash = 'OK';
  const key = opt.keys?.[d.signature.key_id];
  if (!key) fail('signature', `no public key for key_id ${d.signature.key_id}`); else if (!(await edVerify(key, body, d.signature.sig))) fail('signature', 'Ed25519 signature does not verify'); else checks.signature = 'OK';
  const ids = new Set(); let dup = false; for (const f of d.facts) { if (ids.has(f.id)) dup = true; ids.add(f.id); }
  const bad = d.claims.flatMap((c) => c.cites.filter((x) => !ids.has(x)).map((x) => `${c.id}→${x}`));
  if (dup) fail('claims', 'duplicate fact id'); else if (bad.length) fail('claims', `claims cite facts that are not in the proof: ${bad.join(', ')}`); else checks.claims = 'OK';
  // third-party evidence: each attestation is an Ed25519 signature over the canonical fact without its attestation
  const att = d.facts.filter((f) => f.source_kind === 'THIRD_PARTY');
  if (!att.length) checks.attestations = 'NONE';
  else { let ok = true; for (const f of att) { const k = f.attestation && opt.keys?.[f.attestation.key_id];
      if (!f.attestation || f.attestation.alg !== 'Ed25519') { ok = false; problems.push(`attestations: fact ${f.id} has no Ed25519 attestation`); }
      else if (!k) { ok = false; problems.push(`attestations: no public key for attester ${f.attestation.key_id}`); }
      else if (!(await edVerify(k, canonical(factBody(f)), f.attestation.sig))) { ok = false; problems.push(`attestations: fact ${f.id} attestation does not verify`); } }
    checks.attestations = ok ? 'OK' : 'FAIL'; }
  if (opt.ledger) {
    const rows = new Map(opt.ledger.map((r) => [r.seq, r.hash]));
    const miss = d.facts.filter((f) => f.ledger && rows.get(f.ledger.seq) !== f.ledger.hash).map((f) => f.id);
    const head = opt.ledger.length ? opt.ledger.reduce((a, r) => (r.seq > a.seq ? r : a)).hash : null;
    if (miss.length) fail('ledger', `facts not in the given Ledger: ${miss.join(', ')}`);
    else if (d.ledger_head !== undefined && head !== d.ledger_head && !opt.ledger.some((r) => r.hash === d.ledger_head)) fail('ledger', 'ledger_head is not a row of the given Ledger');
    else checks.ledger = 'OK';
  } else checks.ledger = 'NOT_CHECKED';
  if (d.policy.body !== undefined || opt.policies?.[d.policy.id] !== undefined) {
    const pb = d.policy.body !== undefined ? d.policy.body : opt.policies[d.policy.id];
    if ((await sha256Hex(canonical(pb))) !== d.policy.sha256) fail('policy', 'policy.sha256 is not sha256 of the canonical policy'); else checks.policy = 'OK';
  } else checks.policy = 'NOT_CHECKED';
  const texts = [...d.claims.map((c) => c.text), d.verdict.reason ?? '', ...(d.limits ?? [])].map((t) => String(t).toLowerCase());
  const hits = FORBIDDEN.filter((w) => texts.some((t) => new RegExp(`(^|[^\\p{L}])${w}`, 'u').test(t)));
  if (hits.length) fail('text', `forbidden words: ${hits.join(', ')}`); else checks.text = 'OK';
  return { ok: !problems.length, checks, problems };
}
