#!/usr/bin/env node
// usage: node proof-format/v0/verify-cli.mjs <proof.json> <key_id>=<public-key-file> [...] [--ledger ledger.jsonl] [--policy <id>=<policy.json>]
// Prints the checks; exit 0 only if the proof verifies.
import { readFileSync } from 'node:fs';
import { verifyProof } from './axon-verify.mjs';
const [file, ...rest] = process.argv.slice(2); const keys = {}; const policies = {}; let ledger;
for (let i = 0; i < rest.length; i++) {
  if (rest[i] === '--ledger') ledger = readFileSync(rest[++i], 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).map((r) => ({ seq: r.seq, hash: r.hash }));
  else if (rest[i] === '--policy') { const [id, f] = rest[++i].split('='); policies[id] = JSON.parse(readFileSync(f, 'utf8')); }
  else { const [id, f] = rest[i].split('='); keys[id] = readFileSync(f, 'utf8').trim(); }
}
if (!file) { console.error('usage: verify-cli.mjs <proof.json> <key_id>=<pubkey-file> [--ledger file.jsonl] [--policy id=file.json]'); process.exit(2); }
const r = await verifyProof(readFileSync(file, 'utf8'), { keys, ledger, policies });
console.log(JSON.stringify(r, null, 1)); process.exit(r.ok ? 0 : 1);
