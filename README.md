# AXON open proof format — v0 (draft)

A small, open JSON format for **proofs about company obligations built from public registers**, and a reference verifier anyone can run.
A proof states a conclusion, cites the public facts it rests on, names the policy applied and is signed (Ed25519). A reader holding the
issuer's public key can check it **without asking the issuer**.

Status: **v0 draft, published for comment (15 Dec 2026).** No compatibility promise before v1. All example data and keys are synthetic.

## Files

| File | What it is |
|---|---|
| `SPEC.md` | the format: fields, canonical form, hashing, signature, verifier checks, text rule, attacks, limits |
| `axon-proof-v0.schema.json` | JSON Schema of a proof |
| `axon-verify.mjs` | reference verifier: one file, no dependencies, WebCrypto only (Node ≥ 22, browsers, Workers) |
| `verify-cli.mjs` | command line wrapper |
| `example.json`, `example.pub` | a synthetic proof and its synthetic public key |
| `test/public.test.mjs` | canonical-form vectors, the example, and 15 attacks, with keys made by `node:crypto` |

## Try it

```bash
node verify-cli.mjs example.json axon-example-1=example.pub
```

```bash
node --test test/public.test.mjs
```

## What a passing check does and does not show

It shows the text was not changed after signing, every claim cites a fact in the proof, each public fact is a row of the issuer's Ledger
(when the Ledger is supplied), the policy is the one named, and the text avoids words of judgement. It does **not** show the conclusion is
right, that no Ledger row is missing, or that the source page is unchanged today (SPEC §7). Key distribution is out of scope for v0; no
production key exists yet.

## Comments

Open an issue. Changes before v1 come with a new `format` string.

## Licence

Not yet chosen. Until a licence file is added, no licence is granted beyond reading and running the files to verify proofs.
