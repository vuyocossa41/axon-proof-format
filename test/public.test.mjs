// AXON open proof format v0 — self-contained tests of the public package. Node >= 22, no dependencies, no network.
//   node --test test/public.test.mjs
// Signing here uses node:crypto directly (not the issuer's code), so these tests also show that an independent signer meets SPEC §3.
// All keys and documents are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, sign } from 'node:crypto';
import { verifyProof, canonical, sha256Hex, bodyOf, factBody } from '../axon-verify.mjs';

const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
const EX = JSON.parse(read('example.json'));
const EX_KEY = read('example.pub').trim();
const keyPair = () => { const k = generateKeyPairSync('ed25519'); return { priv: k.privateKey, pub: k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') }; };
const sig = (priv, obj) => sign(null, Buffer.from(canonical(obj), 'utf8'), priv).toString('base64');
const clone = (x) => structuredClone(x);
/** sign a body as an issuer would (SPEC §3) */
async function issue(body, priv) { return { ...body, proof_sha256: await sha256Hex(canonical(body)), signature: { alg: 'Ed25519', key_id: body.issuer.key_id, sig: sig(priv, body) } }; }
const ME = keyPair();
const mine = (doc) => ({ [doc.issuer.key_id]: ME.pub });
const base = () => { const b = bodyOf(clone(EX)); b.issuer = { name: 'TEST ISSUER (SYNTHETIC)', key_id: 'test-1' }; return b; };
const ledgerOf = (doc) => [...doc.facts.filter((f) => f.ledger).map((f) => f.ledger), { seq: 99, hash: doc.ledger_head }];
const failed = (r) => Object.entries(r.checks).filter(([, v]) => v === 'FAIL').map(([k]) => k);

test('T1 canonical form vectors (SPEC §3): an independent implementation must produce these exact strings and hashes', async () => {
  assert.equal(canonical({ b: 1, a: [2, { d: null, c: 'é"' }], e: true }), '{"a":[2,{"c":"é\\"","d":null}],"b":1,"e":true}');
  assert.equal(await sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.throws(() => canonical({ x: Infinity })); assert.throws(() => canonical({ x: undefined }));
  assert.equal(await sha256Hex(canonical(bodyOf(EX))), EX.proof_sha256);
});

test('T2 the example verifies with its public key; with no Ledger or policy supplied those checks say NOT_CHECKED or use the embedded body', async () => {
  const r = await verifyProof(EX, { keys: { [EX.issuer.key_id]: EX_KEY } });
  assert.equal(r.ok, true, r.problems.join('; '));
  assert.equal(r.checks.ledger, 'NOT_CHECKED');
  const withLedger = await verifyProof(EX, { keys: { [EX.issuer.key_id]: EX_KEY }, ledger: ledgerOf(EX) });
  assert.equal(withLedger.checks.ledger, 'OK');
});

test('T3 a proof signed here with node:crypto verifies: the format does not depend on the issuer code', async () => {
  const doc = await issue(base(), ME.priv);
  const r = await verifyProof(doc, { keys: mine(doc), ledger: ledgerOf(doc) });
  assert.equal(r.ok, true, r.problems.join('; '));
});

test('T4 attacks fail on the named check (SPEC §6)', async () => {
  const good = await issue(base(), ME.priv);
  const cases = [];
  const add = (name, doc, check, opt = {}) => cases.push({ name, doc, check, opt });
  { const d = clone(good); d.claims[0].text += ' x'; add('A1 bit flip in a claim', d, 'hash'); }
  { const b = base(); b.claims[0].text += ' x'; const d = await issue(b, ME.priv); d.signature.sig = good.signature.sig; add('A2 changed claim, hash recomputed', d, 'signature'); }
  { const other = keyPair(); add('A3 re-signed with another key under the same key_id', await issue(base(), other.priv), 'signature'); }
  { add('A4 fact not in the Ledger', good, 'ledger', { ledger: [{ seq: 99, hash: good.ledger_head }] }); }
  { const b = base(); b.claims[0].text = 'The register shows a clean record'; add('A6 forbidden word in a claim, properly signed', await issue(b, ME.priv), 'text'); }
  { const b = base(); b.claims[0].cites = ['NO_SUCH_FACT']; add('A7 claim cites a missing fact', await issue(b, ME.priv), 'claims'); }
  { const d = clone(good); delete d.signature; add('A8 signature removed', d, 'schema'); }
  { const d = clone(good); d.signature.key_id = 'other'; add('A9 key_id mismatch', d, 'schema'); }
  { const b = base(); b.facts.push(clone(b.facts[0])); add('A10 duplicate fact ids', await issue(b, ME.priv), 'claims'); }
  { const d = clone(good); d.format = 'axon-proof/v9'; add('A12 wrong format', d, 'schema'); }
  { const b = base(); b.verdict.reason = 'risk found'; add('A16 forbidden word in the verdict reason', await issue(b, ME.priv), 'text'); }
  { const other = await issue(base(), ME.priv); const b = base(); b.claims[0].text = 'another body'; const d = await issue(b, ME.priv); d.signature.sig = other.signature.sig; add('A19 signature lifted from another body', d, 'signature'); }
  { add('A20 unknown key', good, 'signature', { keys: {} }); }
  for (const c of cases) {
    const r = await verifyProof(c.doc, { keys: mine(good), ...c.opt });
    assert.equal(r.ok, false, `${c.name}: accepted`);
    assert.ok(failed(r).includes(c.check), `${c.name}: expected ${c.check} to FAIL, got ${JSON.stringify(r.checks)}`);
  }
});

test('T5 third-party facts: a valid attestation verifies; a forged or missing one fails', async () => {
  const tp = keyPair();
  const fact = { id: 'T1', source_kind: 'THIRD_PARTY', source_url: 'urn:synthetic:lender-record', snapshot_sha256: 'c'.repeat(64), fetched_at: '2026-12-14T10:00:00Z', value: 'synthetic' };
  const withFact = (att) => { const b = base(); b.facts.push(att ? { ...fact, attestation: att } : fact); b.claims[0].cites = [...b.claims[0].cites, 'T1']; return b; };
  const keys = (doc) => ({ ...mine(doc), 'tp-1': tp.pub });
  const ok = await issue(withFact({ alg: 'Ed25519', key_id: 'tp-1', sig: sig(tp.priv, factBody(fact)) }), ME.priv);
  assert.equal((await verifyProof(ok, { keys: keys(ok) })).checks.attestations, 'OK');
  const forged = await issue(withFact({ alg: 'Ed25519', key_id: 'tp-1', sig: sig(ME.priv, factBody(fact)) }), ME.priv);
  assert.ok(failed(await verifyProof(forged, { keys: keys(forged) })).includes('attestations'), 'A11 forged attestation');
  const none = await issue(withFact(null), ME.priv);
  const r = await verifyProof(none, { keys: keys(none) });
  assert.equal(r.ok, false, 'A18 unattested third-party fact');
});
