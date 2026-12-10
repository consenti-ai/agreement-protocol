# Consenti and the Legal Context Protocol: Interoperability v0.1

**Status:** Draft proposal. The hash conversion, the reading of a `legal-context.json` document, the check of fetched terms against it, the reverse mapping and the x402 consistency check (§4 to §7) are implemented in the reference verifier (`src/lcp.ts`). Nothing else here describes running code.
**Profile ID:** `consenti/lcp-interop/v0.1`
**Refers to:** [Legal Context Protocol v1.0](https://github.com/legal-context-protocol/legal-context-protocol/blob/main/spec/legal-context-protocol-v1.md) (Integra Ledger and the American Arbitration Association, draft of 24 June 2026), [Discovery Spec v0.1](./well-known-agreements-spec.md), [Authority to Accept Terms v0.3](./authority-to-accept-terms-v0.3.md), [x402 Binding v0.2](./x402-binding-v0.2.md)
**Maintainer:** Consenti (FHBK Technologies, Inc.)
**License:** MIT

---

## 1. Purpose

The Legal Context Protocol (LCP) lets a service publish a reference to its terms at `/.well-known/legal-context.json`, optionally with `atrHash`, a SHA-256 digest of the terms document. Its levels run from browsewrap (Level 1) through provable terms (Level 2) and signed acceptance (Level 3) to hooks for dispute resolution and other recourse (Level 4). LCP states that it does not capture who authorized an agent or within what limits, and leaves that to authorization protocols (LCP §9).

Consenti records an acceptance of terms and, where the seller requires it, whether the accepting agent had its principal's authority to accept them. The two protocols address the same terms document from different sides.

This profile lets a service that publishes LCP move to Consenti acceptance without publishing a second terms document or a second hash, and lets a Consenti publisher be discovered by LCP clients. It defines:

1. How an `atrHash` and a Consenti `terms_hash` identify the same document (§3).
2. How a Consenti client reads `legal-context.json` and checks the terms it fetches against it (§4).
3. What an acceptance record built against LCP-discovered terms records about where they came from (§5).
4. How a Consenti publisher can also publish `legal-context.json` (§6).
5. How the two protocols' x402 carriers must agree when both are present (§7).

## 2. Where each protocol fits

A seller chooses how much evidence it needs. This profile does not change that choice; it gives it one terms document across the range.

| Seller's need | LCP | Consenti |
|---|---|---|
| Terms are findable | Level 1: `terms` URL | Discovery v0.1 directory |
| Which terms applied is provable | Level 2: `atrHash`, fetched and checked before paying | `terms_hash`, the same digest (§3) |
| A party signed acceptance of those terms | Level 3: signed acceptance; structure and signature standard left to deployments | Acceptance record (Agreement Schema), signed and optionally anchored |
| The agent was authorized by its principal to accept | Out of scope (LCP §9) | Authority v0.3: grant, approval, Level 1A verification |
| A human signs where the agent may not | Advised above a threshold (LCP Level 3, §4.4) | Signature Routing v0.1 |
| Recourse: dispute forum, returns, escrow | Level 4: `disputeResolution`, `returns`, `api` | Not addressed; the forum is whatever the terms document says |

A low-value pay-per-call service may need nothing beyond LCP Level 2. Consenti adds evidence where a commitment's value or duration makes "the agent was not allowed to agree to that" a plausible defense: sessions, subscriptions, and commitments above a value band (x402 Binding v0.2 §3).

## 3. Hash equivalence

### 3.1 The digests are the same

LCP defines `atrHash` as the SHA-256 of the terms document as a standalone downloadable file, and requires a document with an `atrHash` to be served byte-for-byte identical on every request (LCP Level 2). The verifier checks a Consenti `terms_hash` the same way: SHA-256 over the bytes as received, with no canonicalization (`termsDocumentMatches`).

For a terms document discovered through LCP, `terms_hash` MUST be computed over the bytes as served. Under that rule an `atrHash` and a `terms_hash` for the same document are the same 32 bytes in two encodings:

| | Encoding | Example |
|---|---|---|
| LCP `atrHash` | `0x` + 64 hex digits; lowercase recommended, comparison on decoded bytes | `0x7f83b165…9069` |
| Consenti `terms_hash` | `sha256:` + 64 lowercase hex digits | `sha256:7f83b165…9069` |

### 3.2 Conversion and comparison

- To convert an `atrHash` to a `terms_hash`, check it matches `^0x[0-9a-fA-F]{64}$`, drop the `0x`, lowercase the hex, and prefix `sha256:`.
- To convert in the other direction, check `^sha256:[0-9a-f]{64}$` and replace the prefix with `0x`.
- Two values identify the same document when their decoded 32 bytes are equal, whichever encoding each uses. Implementations MUST compare decoded bytes, not strings, as LCP requires for `atrHash`.

LCP's `disputeResolution.clauseId` (`sha256:0x` + 64 hex digits) identifies a clause, not the terms document, and is not a `terms_hash`.

## 4. Reading `legal-context.json`

### 4.1 Discovery order

A Consenti client looking for a seller's terms fetches `/.well-known/agreements.json` first. Where that returns no directory, it MAY fetch `/.well-known/legal-context.json` from the same origin. Where both exist and both name a terms document, their hashes MUST identify the same document (§3.2); if they differ, the client MUST NOT accept either and SHOULD report the conflict.

### 4.2 Field mapping

| LCP field | Consenti terms entry field | Rule |
|---|---|---|
| `terms` (required, absolute HTTPS URL) | `terms_ref` | Copied. A document without an absolute `https://` URL in `terms` is rejected. |
| `atrHash` | `terms_hash` | Converted under §3.2. A value that does not match the LCP pattern is rejected. |
| `acceptanceRequired` | `required` | Copied; `false` where absent, as in LCP. A value that is not a boolean is rejected. |
| `termsFormat` | none | Informational only. |
| `disputeResolution`, `returns`, `contact`, `api` | none | Not mapped. LCP says these fields index the terms document and do not bind; the terms document controls (LCP §2.5). A Consenti verifier reads the forum from the terms document, never from these fields. |

A Consenti directory also requires `acceptance_endpoint`, which LCP has no equivalent for. Where acceptance travels inside a payment (x402 Binding v0.2 §2.2), no endpoint is needed. Otherwise the acceptor keeps the record and the seller learns of it only if the acceptor sends it. Whether a seller's LCP `api` accepts Consenti records is for that seller to say; this profile does not assume it.

### 4.3 Advertised level

The client records which LCP level the document advertises, from the fields present:

| Fields present | Advertised level |
|---|---|
| `terms` only | 1 |
| `atrHash` | 2 |
| `atrHash` and `acceptanceRequired: true` | 3 |
| Any of `disputeResolution`, `returns`, `api`, on top of Level 2 or 3 | 4 |

This is what the document advertises, not what a transaction achieved. LCP treats levels as independent and advisory; a service may publish `acceptanceRequired: true` without an `atrHash`, which this profile records as Level 1 with `required: true`.

### 4.4 Checking the fetched terms

The client fetches the document at `terms` and hashes the bytes it received.

- **Level 2 and above (publisher-declared hash).** The computed digest MUST equal the `atrHash`. If it does not, the client MUST NOT accept, matching LCP §5.3 step 4. The resulting `terms_hash` is one the seller declared.
- **Level 1 (no `atrHash`).** The client MAY accept against the digest it computed. That hash shows only what the acceptor received; the seller never committed to it, and the seller can later dispute that this was the document served. Records made this way MUST say so (§5), and verifiers MUST NOT report them as matching seller-declared terms.

In either case the client keeps the exact bytes it hashed. A hash without the document cannot later show what the terms said.

Where the seller supplies a per-transaction hash at the proposal phase (LCP §5.2, for example in an x402 `PaymentRequired`), that hash governs the transaction and the discovery document is informational (LCP §5.1). The same check applies against the proposal's hash.

## 5. The acceptance record

An acceptance record built against LCP-discovered terms uses the Agreement Schema unchanged. `terms_ref.terms_url` is the LCP `terms` URL and `terms_ref.terms_hash` is the digest from §4.4. The record SHOULD carry where the terms came from, in its `extensions` member:

```json
{
  "extensions": {
    "consenti/lcp-interop/v0.1": {
      "discovery_url": "https://seller.example/.well-known/legal-context.json",
      "advertised_level": 2,
      "hash_source": "publisher_declared"
    }
  }
}
```

| Field | Meaning |
|---|---|
| `discovery_url` | The `legal-context.json` the terms were found through |
| `advertised_level` | §4.3 |
| `hash_source` | `publisher_declared` where the hash came from the seller (an `atrHash` or a proposal-phase hash); `acceptor_computed` at Level 1 |

`extensions` is covered by `agreement_hash` under the default exclusions, so this provenance is fixed by the acceptor's signature and by any anchor. A record carrying it MUST NOT list `extensions` in `canonicalization.excluded_fields`.

Everything else is as for any acceptance record. Where the seller requires authority evidence, the record carries an `authority` object under Authority v0.3, and Level 1A runs unchanged; LCP has no part in it. A Consenti acceptance record contains the elements LCP lists for Level 3 evidence (the terms hash, a digital signature, a timestamp and an identity binding) and is offered as one concrete structure for it, since LCP leaves the structure to deployments. Whether an LCP deployment accepts it is that deployment's decision.

## 6. Publishing both

A Consenti publisher MAY also publish `legal-context.json` so that LCP clients discover the same terms. From one directory terms entry:

| Consenti terms entry | LCP field |
|---|---|
| `terms_ref` (an absolute `https://` URL) | `terms` |
| `terms_hash` | `atrHash`, converted under §3.2 |
| `required` | `acceptanceRequired` |

The publisher MUST then serve the terms document byte-stable (LCP Level 2), and the two files MUST identify the same document. A directory with several terms entries maps only one to LCP, which names one document; the publisher chooses the entry that governs the transactions LCP clients will make, usually the general terms of service.

LCP fields with no Consenti source (`disputeResolution`, `returns`, `contact`, `api`) are the publisher's to add.

## 7. x402: when both carriers are present

LCP illustrates `atrHash` riding in x402 v2 either in `accepts[].extra.atrHash` or in an `extensions.legalContext` entry whose `info` is `{ "type": "sha256", "value": "0x…" }` (LCP Appendix C.4). x402 Binding v0.2 carries `terms_ref.terms_hash` in `extensions.consenti`. A seller may send both, for example while LCP clients and Consenti clients share one endpoint.

Where a `PaymentRequired` carries a Consenti `terms_hash` and any LCP hash, every one of them MUST identify the same document (§3.2). A buyer MUST NOT accept, and a seller check (x402 Binding v0.2 §4.1 step 1) MUST fail, if they disagree. An LCP `legalContext` entry whose `type` is not `sha256` (for example `ipfs` or `url`) carries no digest and is not compared.

**Settlement binding.** LCP §8.3 describes patterns for committing `atrHash` to the settlement transaction. The x402 Binding v0.2 nonce (§6) is an instance of LCP's Id-Reuse pattern (§8.3.5): the ERC-3009 nonce is a hash with the agreement as one input, so it verifies a candidate agreement against the chain but does not let an auditor recover it from the chain alone. It commits to `agreement_hash`, which covers `terms_hash`, so it also commits to the LCP-identified terms. It shares the pattern's limits, and like it applies only where ERC-3009 is the settlement primitive. Solana and other non-EVM networks are open in both protocols (x402 Binding v0.2 §10).

## 8. Security considerations

- **Hash before trust.** Neither protocol's structured fields are terms. A client reads the forum, price and limits from the document it hashed, after the hash check.
- **Level 1 is unpinned.** Without an `atrHash` the seller can serve different bytes to different clients. `hash_source: acceptor_computed` keeps this visible; sellers who want acceptances to stand should publish an `atrHash`.
- **Terms location.** LCP does not require the terms document to share an origin with the discovery document. At Level 2 and above the hash pins the content wherever it is hosted. At Level 1 the discovery document served over TLS from the seller's domain is the only link between the seller and the terms.
- **Discovery conflicts.** Two discovery files naming different documents are treated as a failure (§4.1), not resolved by preference, because either could be stale or injected.
- **Caching.** LCP clients cache the discovery document for at most 24 hours. Discovery v0.1 §8 has its own 24-hour rule for `agreements.json`. A client using both applies each to its own file; neither rule replaces the transaction-time hash check (§4.4).

## 9. Open questions

- **Canonicalization wording.** Discovery v0.1 §5.2 and the Agreement Schema describe `terms_hash` as the SHA-256 of the *canonicalized* terms document, while the reference verifier hashes bytes as received. This profile follows the verifier, which is also what LCP requires. The core documents should be reconciled through the RFC process; this profile does not change them.
- **Acceptance delivery.** Whether LCP's `api` should define a place to submit a signed acceptance record, which would give LCP sellers an equivalent of `acceptance_endpoint`.
- **Solana settlement binding.** An SPL Memo instruction carrying the commitment is a candidate for both protocols. It depends on whether x402's exact-SVM scheme and its facilitators admit an extra instruction.
- **Per-transaction terms.** How a Consenti directory should represent LCP's ephemeral per-transaction documents (LCP §6.1).
- **Feedback from the LCP authors**, whose characterization of their protocol should take precedence over ours where the two differ.

---

**Protocol:** Consenti Agreement Protocol
**Repository:** `github.com/consenti-ai/agreement-protocol`
**License:** MIT
**Contact:** eric@blocksee.co
