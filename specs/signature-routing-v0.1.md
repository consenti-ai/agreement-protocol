# Consenti Signature Routing v0.1

### Routing an agreement to people when an agent may not accept alone

**Status:** Draft proposal. A demo implementation exists (`consenti-ai/agentic-trust-stack-demo`); the reference verifier does not implement it.
**Protocol ID:** `consenti/signature-routing/v0.1`
**Date:** 29 November 2026
**Revised:** 9 December 2026: signer binding (§6.1) replaces the rule that any human acceptance meets any `minimum_status` (§7); signer commitments use the salted construction of Privacy Architecture §2.1 (§3.1, §5); invitations on the no-grant path (§4.2). Reported by Blake Morrison.
**Extends:** [Discovery Spec v0.1](./well-known-agreements-spec.md) · Agreement Schema v0.1 · [Authority to Accept Terms v0.3](./authority-to-accept-terms-v0.3.md)
**Companion document:** [Consenti x402 Binding v0.2](./x402-binding-v0.2.md)
**Maintainer:** Consenti (FHBK Technologies, Inc.)
**License:** MIT

---

## 1. Purpose

Under UETA § 14 and ESIGN, 15 U.S.C. § 7001(h), an agent's acceptance of terms binds its principal. Authority v0.3 lets a principal limit what its agent may accept, and says what an agent does at the limit: halt, or obtain an approval. It does not say where the agreement goes next.

This document defines that step. When an agent may not accept terms on its own, it routes the agreement to an **agreements service** for human signature. The seller holds its gate closed until the signatures exist, and the result is recorded so that it joins the same evidence chain as an agent's acceptance.

An agreements service is any service that presents a document to named people, collects their signatures, and returns a completion record. The protocol names the role and no vendor.

**Scope.** Routing fixed, published terms for signature. Not negotiation, not the signing ceremony, and not revised or party-specific terms, which are left to a later document.

## 2. When an agent routes

Routing is decided during authority evaluation (Authority v0.3 §12), before anything is signed.

| Trigger | Authority v0.3 state | Mode |
|---|---|---|
| The agent holds no grant, and its principal or the seller requires more than `unauthorized` | `unauthorized` | `human_acceptance` |
| The terms exceed the grant: value over `max_value`, a prohibited clause, an unlisted counterparty | `exceeded_scope` | `human_acceptance` |
| The commitment is inside the grant and above `requires_approval_above` | approval required | `approval` |
| The seller's directory or payment policy demands human signature at this value | per seller | `approval`, or `human_acceptance` without a grant |

An agent in `exceeded_scope` MUST NOT send an acceptance record. An approval cannot repair a scope failure.

## 3. Declarations

### 3.1 The principal, in the grant

`accept_terms` gains an optional member, covered by the principal's signature:

```json
"escalation": {
  "route": "signature",
  "services": [ { "type": "blocksee", "uri": "https://api.blocksee.co" } ],
  "signers": [ { "commitment": "sha256:…", "salt": "…" } ]
}
```

`services[].type` is an open string. `signers` are commitments to the people authorized to sign, built as in Privacy Architecture §2.1 with a fresh salt per signer. The grant is private: the salt travels with it so that the seller or service it is shown to can match a signer, while a grant reference or hash seen elsewhere reveals nobody.

### 3.2 The seller, in the directory entry

```json
"signature_routing": {
  "accepted_services": ["*"],
  "countersign": false,
  "required_above": { "amount": "10000.00", "currency": "USD" }
}
```

`["*"]` accepts any service whose completion record meets §5. `countersign: true` means the seller also signs; published terms are already the seller's offer, so the default is false. `required_above` is optional.

### 3.3 Choosing the service

- An agent with a grant MUST use a service its grant names, and SHOULD check that the seller accepts it.
- A service named only by the counterparty MUST NOT be used by an agent that holds a grant.
- An agent with no grant uses a service from its own configuration. The record then shows no principal-signed choice of service.

## 4. Flow

```
Agent A                         Service B              Agreements service      People
  |-- discover, fetch, verify terms_hash -------->|            |                  |
  |-- evaluate grant: route required              |            |                  |
  |-- POST acceptance_endpoint                    |            |                  |
  |     signature request (§4.1) ---------------->|            |                  |
  |<-- 202 Accepted (pending_id, status_url) -----|            |                  |
  |                 signing request, carrying terms_hash ----->|-- present ------>|
  |                                               |            |<-- sign ---------|
  |-- gated action ------------------------------>|            |                  |
  |<-- 409 signatures_pending --------------------|            |                  |
  |                               completion record <----------|                  |
  |                               build acceptance record, anchor                 |
  |-- GET status_url ---------------------------->|            |                  |
  |<-- accepted (agreement_id, agreement_hash) ---|            |                  |
```

### 4.1 Signature request

POSTed to the directory's `acceptance_endpoint` in place of an acceptance record:

```json
{
  "type": "consenti/signature-request/v0.1",
  "terms_ref": { "terms_hash": "sha256:…", "terms_url": "https://…" },
  "mode": "human_acceptance",
  "service": { "type": "blocksee", "uri": "https://api.blocksee.co" },
  "signers": [ { "name": "…", "email": "…" } ],
  "routed_by": {
    "agent": { "type": "did", "value": "did:web:…" },
    "grant": { "source_type": "consenti_native", "ref": "https://…", "grant_hash": "sha256:…" },
    "authority_status": "exceeded_scope",
    "reason": "Price 60.00 USD exceeds this grant's max_value 25.00."
  }
}
```

### 4.2 Rules

- The seller MUST reject a request whose `terms_hash` is not current (409, as for a stale acceptance).
- The seller answers 202 with `pending_id`, `status_url`, `expires_at` and the terms binding of §5.
- Until completion the seller MUST answer gated actions with 409 and `"error": "signatures_pending"`. It MUST NOT request or settle payment.
- Either party's system MAY create the signing request at the service. Whoever does MUST put the `terms_hash` and terms URL in the document people sign.
- A seller that sends signing invitations MUST NOT send them to arbitrary addresses a caller supplies. It restricts signers to addresses that match the grant's `signers` commitments or that it already holds for the buyer's account (§6.1). On the no-grant path the `signers` in a request are the agent's assertion and nothing more; a seller with no account address to send to MUST NOT send invitations and answers 403, leaving the agent's own side to create the signing request.
- A pending request expires. After `expires_at` the agent starts again against the then-current terms.

## 5. Completion record

The agreements service's result, as the seller records it:

| Element | Purpose |
|---|---|
| `terms_hash`, `terms_url` | Joins the signed document to the published terms |
| `rendering_hash` | Hash of the exact document shown for signature; people sign a rendering, the terms hash covers canonical JSON |
| `service`, service record reference | Where the signatures can be checked |
| `signer_commitments` | Who signed, without plaintext identity. Salted as in Privacy Architecture §2.1; salts stay in the seller's private record |
| `signer_binding` | How the signers are tied to the principal (§6.1) |
| `completed_at`, and per-signature times where the service gives them | Commitment-window evaluation (Authority v0.3 §9) |
| `attested_by` | `signer_key` where each signer signed with a key they control; `service` where only the service vouches |

`attested_by: "service"` is weaker evidence. Under Authority v0.3's key-ownership rule it is the service's attestation that a person signed, not the principal's own act, and a verifier reports it as such. A seller MAY require `signer_key`.

## 6. The resulting record

**Human acceptance.** A standard acceptance record with `acceptor.acceptor_type: "human"`, `acceptance_method: "signature"`, and:

```json
"extensions": {
  "consenti/signature-routing/v0.1": {
    "mode": "human_acceptance",
    "routed_by": { "…": "from the signature request" },
    "completion": { "…": "§5" }
  }
}
```

The agent appears only in `routed_by`. No `authority` object is attached, because no agent authority is asserted.

### 6.1 Signer binding

A signature shows that a person signed. It does not show that the person is the principal the agent acts for, and on the no-grant path the agent chose who would be asked. The completion record therefore states how the signers were tied to the principal:

| `signer_binding` | Meaning |
|---|---|
| `grant` | Every signer matched a `signers` commitment in a grant signed by the principal (§3.1) |
| `seller_account` | The seller confirmed each signer controls the buyer's account with the seller, by sign-in or by an address already verified on that account |
| `none` | The signers are whoever the routing request named. Nothing ties them to the principal |

The seller records the binding it actually checked. A verifier reports `none` when the record gives no binding.

**Approval.** The agent's own acceptance record, with the completion record referenced from `authority.approval` (`source_type: "signature_service"`), status `authorized`. Not implemented in the demo.

Either record is hashed and anchored exactly as in v0.1.

## 7. Interaction with the x402 binding

A human acceptance carries no `authority.status`, and the binding's acceptance levels are stated in those statuses. A human acceptance counts at the level its signer binding supports (§6.1):

| `signer_binding` | Counts as |
|---|---|
| `grant` | `authorized`: the principal named these signers in advance |
| `seller_account` | `granted_only`: the signer controls the paying account, but the principal never designated them |
| `none` | `unauthorized`: a person signed, and nothing shows it was the principal or someone the principal chose |

The earlier rule, that any human acceptance meets any `minimum_status`, let an agent with no grant satisfy the strictest band by naming its own signers. The payment is tied to the agreement by its nonce as usual; with no `authority` object in the record, the nonce's `authority_commitment` term is 32 zero bytes (x402 Binding v0.2 §6). With no grant there is no principal-signed `payment_accounts` list, so the payment-account check does not apply and a verifier reports the payment as bound to the agreement and not bound to a grant.

## 8. Security considerations

- **Service steering.** §3.3. An invitation from a service the principal never chose is also a phishing pattern.
- **Invitation abuse.** §4.2. An open acceptance endpoint that mails signing links is a spam relay.
- **Signer substitution.** An agent without a grant can route terms to a person it controls or to itself through a mailbox. §6.1 and §7 keep such a signature from meeting bands above `unauthorized`.
- **Rendering mismatch.** A rendering that differs from the canonical terms defeats the signature. Verifiers should be able to regenerate `rendering_hash` from the terms document and the service's template.
- **Service compromise.** A compromised service can forge completions for everyone it serves. Signer-held keys remove that.
- **Custody.** The agreements service holds the document. Parties who need zero custody need a service that supports it.

## 9. Open questions

- Is `seller_account` binding worth `granted_only`, or only `unauthorized`? It proves control of the paying account, which is closer to the principal than an agent-named signer and short of a designation by the principal.
- Is the 202 pending state part of Discovery or of this document alone?
- Should `signer_key` attestation be mandatory above a value?
- How does `aggregate_cap` count a routed commitment the agent did not accept?
- Should the agent sign its `routed_by` statement?
- Ratification after an unauthorized acceptance, where people sign after an agent has already accepted without authority, is deliberately left out. Should it be a third mode?

## 10. Implementation status

| Component | Status |
|---|---|
| `human_acceptance` mode, signature request, 202, `signatures_pending`, completion record | Demo implementation, tested against a mock agreements service |
| `escalation` in the grant, `signature_routing` in the directory | Demo implementation |
| `approval` mode | Specified here; not implemented |
| `attested_by: "signer_key"` | Not implemented by any service known to this document |
| Verifier support | None |

*Design rationale, not legal advice. The record states what happened; it does not determine enforceability, authority, or liability.*
