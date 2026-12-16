# AXON open proof format — v0

Status: **v0 draft, published for comment.** No compatibility promise before v1.
Date: 15 Dec 2026.

## 1. Purpose

An AXON proof is a JSON document that states a conclusion about a company's obligations and shows the public facts it rests on.
Anyone holding the issuer's public key can check it **without asking AXON**:
- the text was not changed after signing;
- every claim cites a fact inside the proof;
- every public fact is a row of the issuer's append-only Ledger (when the Ledger is supplied);
- the policy applied is the one named;
- the text avoids words that state a judgement the facts cannot support.

The format covers proofs only. It does not show whether the conclusion is right: that is measured separately, by evaluations outside this format.

## 2. Document

All fields are required unless marked optional.

| Field | Type | Meaning |
|---|---|---|
| `format` | `"axon-proof/v0"` | format and version |
| `id` | string | proof id, unique per issuer |
| `issued_at` | ISO 8601 date-time | when the issuer signed it |
| `issuer` | `{name, key_id}` | who signs; `key_id` selects the public key |
| `obligation` | `{kind, inferred?, obligor?, obligee?}` | the obligation the proof is about. v0 uses `SECURED_DEBT`. `inferred: true` means the debt itself is not shown in a public source; it is inferred from a registered charge |
| `claims` | list of `{id, text, cites[]}` | plain-language statements; each cites ≥1 fact id |
| `facts` | list of fact (§2.1) | the evidence |
| `ledger_head` | 64 hex, optional | hash of the issuer's Ledger head when the proof was compiled |
| `policy` | `{id, sha256, body?}` | the rule set applied. `sha256` = SHA-256 of the canonical `body`. The body may be embedded or supplied by the verifier |
| `verdict` | `{rule_version, value, reason?, as_of?}` | the result of the policy on the facts |
| `limits` | list of strings, optional | what the proof does not show |
| `proof_sha256` | 64 hex | SHA-256 of the canonical body (§3) |
| `signature` | `{alg: "Ed25519", key_id, sig}` | Ed25519 signature, base64, over the canonical body. `key_id` must equal `issuer.key_id` |

### 2.1 Fact

| Field | Type | Meaning |
|---|---|---|
| `id` | string | unique within the proof |
| `source_kind` | `PUBLIC_REGISTER` \| `THIRD_PARTY` | where the fact comes from |
| `source_url` | string | the page or record read |
| `snapshot_sha256` | 64 hex | SHA-256 of the bytes read |
| `fetched_at` | ISO 8601 | when they were read |
| `value` | any JSON, optional | the value extracted |
| `ledger` | `{seq, hash}` | **required for `PUBLIC_REGISTER`**: the Ledger row that stores the read |
| `attestation` | `{alg: "Ed25519", key_id, sig}` | **required for `THIRD_PARTY`**: the third party's signature over the canonical fact without `attestation` |

Third-party evidence (for example a lender's own record, a verifier's confirmation) enters only signed by that third party. AXON cannot forge it, and the verifier needs the third party's public key.

JSON Schema: `axon-proof-v0.schema.json`. Example: `example.json` (synthetic, signed with a synthetic key; `example.pub`).

## 3. Canonical form and hashing

- **Canonical JSON:**
  - object keys sorted by UTF-16 code unit order (JavaScript `sort()`);
  - no whitespace;
  - strings and numbers as `JSON.stringify` writes them;
  - non-finite numbers and `undefined` are errors.
- **Body:** the document without `proof_sha256` and `signature`.
- `proof_sha256 = hex(SHA-256(UTF-8(canonical(body))))`.
- `signature.sig = base64(Ed25519.sign(issuer private key, UTF-8(canonical(body))))`.
- Public keys are distributed as SPKI DER, base64.

The test vectors in `test/public.test.mjs` (T1) are normative: any other implementation must give the same strings and hashes.

## 4. Verifier checks

Reference implementation: `axon-verify.mjs`. It is one file with no dependencies and uses WebCrypto only, so it runs in Node ≥ 22, browsers and Workers. A command line wrapper is `verify-cli.mjs`.

| Check | OK when | Otherwise |
|---|---|---|
| `schema` | the shape of §2 holds (incl. `signature.key_id = issuer.key_id`, Ledger row on every public fact) | FAIL; no other check runs |
| `hash` | `proof_sha256` matches the canonical body | FAIL |
| `signature` | the issuer key is known to the verifier and the signature verifies | FAIL |
| `claims` | fact ids are unique and every cited id exists | FAIL |
| `attestations` | every `THIRD_PARTY` fact has a valid attestation from a known key | FAIL; `NONE` when there are no third-party facts |
| `ledger` | every public fact's `{seq, hash}` is a row of the supplied Ledger and `ledger_head` is one of its rows | FAIL; `NOT_CHECKED` when no Ledger is supplied |
| `policy` | SHA-256 of the canonical policy body (embedded, or supplied by id) equals `policy.sha256` | FAIL; `NOT_CHECKED` when no body is available |
| `text` | no claim, verdict reason or limit contains a forbidden word (§5) | FAIL |

`ok` is true only when no check FAILed. A verifier that needs the Ledger or the policy checked must require `ledger: OK` and `policy: OK`, not just `ok`.

## 5. Text rule

These words are refused anywhere in claims, the verdict reason and limits, case-insensitive, at a word start: fraude, fraud, duplo financiamento, double financing, double-financing, risco, risk, ilegal, illegal, limpo, clean. A proof states what the register shows. It does not state intent or a judgement.

## 6. Pre-registered attacks (all must FAIL)

Each attack was fixed before the verifier was tested. `test/public.test.mjs` (T4, T5) runs 15 of them (A1–A4, A6–A12, A16, A18–A20) with keys made by `node:crypto`, independently of the issuer's own code; the rest run in the issuer's suite.

| Attack | What it does | Check that fails |
|---|---|---|
| A1 | bit flip in a claim | hash |
| A2 | changed claim with `proof_sha256` recomputed | signature |
| A3 | re-signed with another key under the issuer's `key_id` | signature |
| A4 | fact not in the Ledger | ledger |
| A5 | policy body swapped | policy |
| A6 | forbidden word in a claim, properly signed | text |
| A7 | claim cites a missing fact | claims |
| A8 | signature removed | schema |
| A9 | `key_id` mismatch | schema |
| A10 | duplicate fact ids | claims |
| A11 | forged third-party attestation | attestations |
| A12 | wrong format | schema |
| A13 | public fact without a Ledger row | schema |
| A14 | `ledger_head` outside the Ledger | ledger |
| A15 | empty claim | schema |
| A16 | forbidden word in the verdict reason | text |
| A17 | forbidden word in the limits | text |
| A18 | unattested third-party fact | attestations |
| A19 | signature lifted from another body | signature |
| A20 | unknown key | signature |
| A21 | unknown `source_kind` | schema |

The issuer mutation-tests the verifier (24 mutants); none may survive.

## 7. Limits of v0

- **Key distribution is out of scope.** The verifier trusts the keys it is given. The real AXON key is not created yet and will never be in the repository.
- **The Ledger check proves membership, not completeness.** A verifier given only some Ledger rows cannot tell that a fact was left out.
- **`snapshot_sha256` is not re-fetched.** The verifier does not download the source again. The page may have changed since.
- **`inferred: true` obligations are inferences** from registered charges. They are not amounts, balances or the debt itself.
- **No revocation or expiry.** A proof states what was true at `as_of`.
- **No compatibility promise** before v1. v0 changes only with a new `format` string.
