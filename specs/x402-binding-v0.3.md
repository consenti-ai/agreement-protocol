# Consenti x402 Binding v0.3 (working draft)

**Status:** Working draft, incomplete. **Not implemented in the reference verifier.** Every MUST in this document is a proposed rule, not a description of running code (§5).
**Date:** 29 December 2026
**Amends:** [Consenti x402 Binding v0.2](./x402-binding-v0.2.md). Everything in v0.2 applies except where this document changes it. Section numbers written "v0.2 §n" refer to that document.
**Binding ID:** `consenti/x402-binding/v0.2`, unchanged for now. The rule below adds no required field and does not change the nonce derivation, so it needs no new identifier. v0.3 gets its own identifier if a later change to this draft requires one.
**Maintainer:** Consenti (FHBK Technologies, Inc.)
**License:** MIT

---

## 0. What changed from v0.2

| v0.2 | v0.3 working draft |
|---|---|
| `payment_seq` "increments for each payment", with no rule for a retry | `payment_seq` counts purchases, not attempts (§1, §2) |
| `nonce_salt` is random, with no rule on reuse | One `nonce_salt` per purchase, so every attempt at a purchase has the same nonce and the token contract accepts only one of them (§2.1) |
| No rule for a buyer whose payment may have settled but whose response was lost | Send the same signed payload again; if it has expired, sign again with the same nonce (§2.2, §2.3) |
| The seller check runs per payload | At most one settlement per purchase, whatever the nonce, including when payloads arrive together (§3) |

Records and payments made under v0.2 verify exactly as before.

---

## 1. The Problem

An x402 payment can settle while the response that reports it is lost. The buyer then cannot tell a payment that failed from one that succeeded. If it signs another payment, both can settle.

The nonce of v0.2 §6 does not prevent this. It includes `nonce_salt`, which the buyer chooses at random, so a payment rebuilt with a new salt has a new nonce even when `payment_seq` has not moved. Both payments are correctly bound to the agreement, and the token contract sees two unrelated authorizations.

**Terms used here**

- **Purchase:** one payment that the agreement calls for, identified by the pair (`agreement_hash`, `payment_seq`). An agreement paid once has one purchase, with `payment_seq` 0. The second payment of a monthly agreement is a different purchase, with `payment_seq` 1.
- **Attempt:** one signed `PaymentPayload` for a purchase.
- **Unresolved:** the state of a purchase for which a payload has been sent, or may have been, and it is not yet known whether it settled.

A purchase settles at most once. A lost response is not evidence that a payment failed.

---

## 2. Buyer Rules

### 2.1 One salt per purchase

The buyer MUST choose `nonce_salt` once for each purchase and use it for every attempt at that purchase. Every attempt MUST also use the same payer account, asset and network, and the same `authority` object. All attempts then have the same nonce at the same token contract, which accepts a given nonce from a given payer once. However many attempts are signed, at most one can settle.

The buyer MUST store `nonce_salt` and the complete signed payload, in storage that survives a restart, before sending the payload for the first time. A buyer that loses the salt loses this protection, and cannot later show which agreement the payment belongs to. Where several processes act for one buyer, they need a shared record.

Different purchases SHOULD have different salts. Reusing a salt within one purchase reveals nothing new: the seller already holds it, and only one nonce reaches the chain.

### 2.2 When no answer arrives

After a timeout, a dropped connection, or any answer that does not include a settlement result, the purchase is unresolved. The buyer:

- MUST NOT change `nonce_salt` or raise `payment_seq`;
- SHOULD send the same payload again, unchanged;
- MAY look for the settlement on-chain by the nonce (v0.2 §9, step 2).

### 2.3 Signing again

If the authorization has expired, or the seller refused the payload for a reason the buyer can correct, the buyer MAY sign a new attempt with the same `payment_seq` and the same `nonce_salt`. It does not need to establish first that the earlier attempt failed. If the earlier one did settle, the contract rejects the new one, and the buyer asks for the original outcome (§3.2).

Changing the salt, payer account, asset, network or `authority` object for the same purchase removes the contract's protection, because the new attempt has a different nonce or goes to a different contract or payer. The buyer MAY do so only when no earlier attempt can ever settle, which it shows for each earlier nonce by either:

1. **Expiry.** A finalized block has a timestamp at or after the `validBefore` of every attempt signed with that nonce, and at that block `authorizationState(from, nonce)` is false.
2. **Cancellation.** A finalized `AuthorizationCanceled(from, nonce)` event exists. `cancelAuthorization` is optional in ERC-3009, so not every asset offers it.

A seller's statement that it did not settle is not enough. `transferWithAuthorization` can be submitted by anyone who holds the signature, so a payload that has left the buyer can still settle until it expires. A read of a block that is not final, or a failure to read the chain, is not enough either.

### 2.4 When `payment_seq` increases

`payment_seq` increases only for a further payment that the agreement calls for. It MUST NOT increase because of a timeout, an error or a retry. This replaces "increments for each payment under the same agreement" in v0.2 §6.

---

## 3. Seller Rules

### 3.1 One settlement per purchase

The seller MUST NOT settle more than one payment for a purchase, whatever nonces the payloads carry. The seller cannot rely on the buyer to follow §2.1.

The check for an earlier settlement and the claim on the purchase MUST be one atomic step, made before the payment is submitted for settlement. Running the seller check (v0.2 §4) on two payloads at the same time and recording the results afterwards does not meet this rule, because both can pass before either is recorded.

If an attempt fails the seller check and was never submitted, the seller releases the claim. The claim and the outcome MUST survive a restart of the seller's service.

The seller MUST refuse a `payment_seq` that the agreement does not call for. This is part of the nonce step (v0.2 §4.1, step 5).

### 3.2 Repeated and competing payloads

| The purchase | Payload received | The seller |
|---|---|---|
| Settled | Carries the nonce that settled | Returns the original outcome, with the original settlement response. Does not settle again |
| Settled | Carries a different nonce | MUST NOT settle it. Returns the original outcome and states that the submitted payment was not settled |
| Claimed, outcome not known | Carries the claimed nonce | Reports the purchase as unresolved, or waits and returns the outcome |
| Claimed, outcome not known | Carries a different nonce | MUST NOT settle it. Reports the purchase as unresolved |

The original outcome includes the settlement response as first issued, so a buyer that lost it ends up with the same receipt. The seller returns it only to a caller it would have given it to the first time.

How "unresolved" and "not settled" are expressed in the `consenti` extension is open (§6).

### 3.3 When the seller does not know the outcome

A facilitator may time out after submitting a transaction. The seller then MUST keep its claim on the purchase, and MUST NOT settle a payload with a different nonce, or report the payment as failed, until it has established from the chain that the claimed nonce settled or can no longer settle. It MAY submit a payload with the claimed nonce again.

### 3.4 Validity window

The payment terms step (v0.2 §4.1, step 6) also checks that the authorization is inside its `validAfter` and `validBefore` window.

---

## 4. Verification

A verifier that finds two successful settlements for one (`agreement_hash`, `payment_seq`) reports both as bound and reports the purchase as **paid more than once**. It may not have been given the payload of a second settlement, so it MUST NOT report that a purchase was paid only once.

The rules in §2 and §3 concern the conduct of buyer and seller. Breaking them does not make an acceptance or its authority evidence invalid.

---

## 5. Implementation Status

The reference verifier implements none of this document. Its nonce derivation (`computeX402Nonce`) is unchanged and remains correct.

A change proposed to the stack demo (`consenti-ai/agentic-trust-stack-demo`) implements one salt per purchase, resending and re-signing on the buyer's side, and §3.1, §3.2 for settled purchases and §3.4 on the seller's, with simulated settlement. State is held in memory, so it does not meet the storage requirements of §2.1 and §3.1. It does not implement the two exceptions in §2.3 or the unresolved states of §3.2 and §3.3.

---

## 6. Open Questions

- **The x402 `payment-identifier` extension.** It carries a client-supplied `id` that servers can use to deduplicate payment requests. A buyer could send a value derived from (`agreement_hash`, `payment_seq`), so that servers which do not implement Consenti also deduplicate. Whether this binding should require it, and how to derive the value without publishing a link between the agreement and the wallet, is undecided.
- **Field names** for the unresolved and not-settled results in the settlement response.
- **Permit2 and non-EVM networks.** §2.1 and §2.3 depend on how ERC-3009 treats a nonce. Each other scheme needs its own rule, alongside its nonce binding (v0.2 §6.3).

Other changes proposed for v0.3, including a signed terms declaration in `PaymentRequired` and settlement references in both payloads, are not in this draft.

---

**Protocol:** Consenti Agreement Protocol
**Repository:** `github.com/consenti-ai/agreement-protocol`
**License:** MIT
**Contact:** eric@blocksee.co
