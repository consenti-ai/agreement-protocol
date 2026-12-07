/**
 * Consenti and the Legal Context Protocol: Interoperability v0.1
 * (consenti/lcp-interop/v0.1). See specs/lcp-interop-v0.1.md.
 *
 * Reads an LCP /.well-known/legal-context.json document as a Consenti terms
 * entry, checks fetched terms against it, maps a Consenti terms entry back to
 * LCP, and checks that LCP and Consenti hashes in one x402 PaymentRequired
 * name the same document. No runtime dependencies.
 *
 * @license MIT
 */

import { createHash } from 'crypto';

export const LCP_INTEROP_ID = 'consenti/lcp-interop/v0.1';

const ATR_HASH = /^0x[0-9a-fA-F]{64}$/;
const TERMS_HASH = /^sha256:[0-9a-fA-F]{64}$/;

// ─── §3 Hash equivalence ─────────────────────────────────────────────────────

/** LCP `atrHash` (0x + 64 hex) to Consenti `terms_hash` (sha256: + 64 lowercase hex). Null if malformed. */
export function atrHashToTermsHash(atrHash: unknown): string | null {
  if (typeof atrHash !== 'string' || !ATR_HASH.test(atrHash)) return null;
  return 'sha256:' + atrHash.slice(2).toLowerCase();
}

/** Consenti `terms_hash` to LCP `atrHash`, lowercase. Null if malformed. */
export function termsHashToAtrHash(termsHash: unknown): string | null {
  if (typeof termsHash !== 'string' || !TERMS_HASH.test(termsHash)) return null;
  return '0x' + termsHash.slice(7).toLowerCase();
}

/** The 32 bytes of either encoding, as lowercase hex. Null if neither form. */
function decodeDigest(h: unknown): string | null {
  if (typeof h !== 'string') return null;
  if (ATR_HASH.test(h)) return h.slice(2).toLowerCase();
  if (TERMS_HASH.test(h)) return h.slice(7).toLowerCase();
  return null;
}

/**
 * True when two hashes, each an `atrHash` or a `terms_hash`, decode to the same
 * 32 bytes (§3.2). False if either is malformed.
 */
export function sameTermsDocument(a: unknown, b: unknown): boolean {
  const x = decodeDigest(a);
  const y = decodeDigest(b);
  return x !== null && x === y;
}

// ─── §4 Reading legal-context.json ───────────────────────────────────────────

export type LcpAdvertisedLevel = 1 | 2 | 3 | 4;
export type HashSource = 'publisher_declared' | 'acceptor_computed';

/** A Consenti terms entry derived from an LCP discovery document (§4.2). */
export interface LcpTermsEntry {
  terms_ref: string;
  /** Converted `atrHash`; null at Level 1, where the seller declared no hash. */
  terms_hash: string | null;
  required: boolean;
  advertised_level: LcpAdvertisedLevel;
  discovery_url: string;
}

export interface LcpReadResult {
  entry: LcpTermsEntry | null;
  errors: string[];
}

function isAbsoluteHttps(u: unknown): u is string {
  if (typeof u !== 'string') return false;
  try {
    return new URL(u).protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Read a parsed `legal-context.json` as a Consenti terms entry (§4.2, §4.3).
 * Unrecognized fields are ignored, as LCP requires. Fields that LCP says do
 * not bind (disputeResolution, returns, contact, api) are not mapped; their
 * presence only raises the advertised level.
 */
export function readLegalContext(doc: unknown, discoveryUrl: string): LcpReadResult {
  const errors: string[] = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { entry: null, errors: ['legal-context.json must be a JSON object.'] };
  }
  const d = doc as Record<string, unknown>;

  if (!isAbsoluteHttps(discoveryUrl)) errors.push('discovery_url must be an absolute https:// URL.');
  if (!isAbsoluteHttps(d.terms)) errors.push('terms must be an absolute https:// URL (LCP §2.4).');

  let termsHash: string | null = null;
  if (d.atrHash !== undefined) {
    termsHash = atrHashToTermsHash(d.atrHash);
    if (termsHash === null) errors.push('atrHash must be 0x followed by 64 hex digits (LCP §2.5).');
  }

  if (d.acceptanceRequired !== undefined && typeof d.acceptanceRequired !== 'boolean') {
    errors.push('acceptanceRequired must be a boolean.');
  }
  if (errors.length) return { entry: null, errors };

  const required = d.acceptanceRequired === true;
  const recourse = d.disputeResolution !== undefined || d.returns !== undefined || d.api !== undefined;
  let level: LcpAdvertisedLevel = 1;
  if (termsHash) level = recourse ? 4 : required ? 3 : 2;

  return {
    entry: {
      terms_ref: d.terms as string,
      terms_hash: termsHash,
      required,
      advertised_level: level,
      discovery_url: discoveryUrl,
    },
    errors,
  };
}

export interface LcpTermsCheck {
  /** `pass`: usable for acceptance. `fail`: the bytes are not the declared terms; do not accept. */
  result: 'pass' | 'fail';
  /** The `terms_hash` to put in the acceptance record. Null on fail. */
  terms_hash: string | null;
  hash_source: HashSource | null;
  reasons: string[];
}

/**
 * Check fetched terms bytes against an LCP-derived entry (§4.4). Hashes the
 * bytes as received, as termsDocumentMatches does. Where the transaction
 * carries a proposal-phase hash (LCP §5.2), pass it as `proposalHash`; it then
 * governs in place of the discovery document's `atrHash`.
 */
export function checkLcpTerms(
  entry: LcpTermsEntry,
  bytes: string | Uint8Array,
  proposalHash?: string
): LcpTermsCheck {
  const computed = 'sha256:' + createHash('sha256').update(bytes).digest('hex');
  const declared = proposalHash ?? entry.terms_hash;

  if (declared === null || declared === undefined) {
    return {
      result: 'pass',
      terms_hash: computed,
      hash_source: 'acceptor_computed',
      reasons: ['No publisher-declared hash (LCP Level 1): the hash shows only what the acceptor received.'],
    };
  }
  if (decodeDigest(declared) === null) {
    return { result: 'fail', terms_hash: null, hash_source: null, reasons: ['Declared hash is malformed.'] };
  }
  if (!sameTermsDocument(computed, declared)) {
    return {
      result: 'fail',
      terms_hash: null,
      hash_source: null,
      reasons: ['Fetched terms do not match the declared hash; do not accept (LCP §5.3 step 4).'],
    };
  }
  return { result: 'pass', terms_hash: computed, hash_source: 'publisher_declared', reasons: [] };
}

/** The record's `extensions` member for LCP provenance (§5). */
export interface LcpProvenance {
  discovery_url: string;
  advertised_level: LcpAdvertisedLevel;
  hash_source: HashSource;
}

export function lcpProvenance(entry: LcpTermsEntry, check: LcpTermsCheck): Record<string, LcpProvenance> {
  if (check.result !== 'pass' || !check.hash_source) {
    throw new Error('lcpProvenance: terms check did not pass; no record should be built.');
  }
  return {
    [LCP_INTEROP_ID]: {
      discovery_url: entry.discovery_url,
      advertised_level: entry.advertised_level,
      hash_source: check.hash_source,
    },
  };
}

// ─── §6 Publishing both ──────────────────────────────────────────────────────

/** A Consenti Discovery v0.1 terms entry, the fields §6 reads. */
export interface DirectoryTermsEntry {
  terms_ref: string;
  terms_hash: string;
  required?: boolean;
}

/** Map one Consenti terms entry to a minimal `legal-context.json` (§6). */
export function legalContextFromTermsEntry(entry: DirectoryTermsEntry): {
  doc: Record<string, unknown> | null;
  errors: string[];
} {
  const errors: string[] = [];
  if (!isAbsoluteHttps(entry?.terms_ref)) errors.push('terms_ref must be an absolute https:// URL to map to LCP terms.');
  const atrHash = termsHashToAtrHash(entry?.terms_hash);
  if (atrHash === null) errors.push('terms_hash must be sha256: followed by 64 hex digits.');
  if (errors.length) return { doc: null, errors };
  return {
    doc: { terms: entry.terms_ref, atrHash, acceptanceRequired: entry.required === true },
    errors,
  };
}

// ─── §7 x402: both carriers present ──────────────────────────────────────────

export interface X402TermsConsistency {
  /** `not_applicable` when fewer than two digests are present to compare. */
  result: 'pass' | 'fail' | 'not_applicable';
  /** Every digest found, by where it was found. */
  hashes: { location: string; value: unknown }[];
  reasons: string[];
}

const obj = (v: unknown): Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

/**
 * Check that every terms digest in an x402 v2 PaymentRequired names the same
 * document (§7): `extensions.consenti.terms_ref.terms_hash`,
 * `extensions.legalContext.info.value` where `info.type` is `sha256`, and each
 * `accepts[i].extra.atrHash`. A malformed digest fails.
 */
export function checkX402TermsConsistency(paymentRequired: unknown): X402TermsConsistency {
  const hashes: { location: string; value: unknown }[] = [];
  const reasons: string[] = [];
  const pr = obj(paymentRequired);
  const ext = obj(pr.extensions);

  const consenti = obj(obj(ext.consenti).terms_ref).terms_hash;
  if (consenti !== undefined) hashes.push({ location: 'extensions.consenti.terms_ref.terms_hash', value: consenti });

  const lc = obj(obj(ext.legalContext).info);
  if (lc.type === 'sha256' && lc.value !== undefined) {
    hashes.push({ location: 'extensions.legalContext.info.value', value: lc.value });
  }

  if (Array.isArray(pr.accepts)) {
    pr.accepts.forEach((a: unknown, i: number) => {
      const atrHash = obj(obj(a).extra).atrHash;
      if (atrHash !== undefined) hashes.push({ location: `accepts[${i}].extra.atrHash`, value: atrHash });
    });
  }

  for (const h of hashes) {
    if (decodeDigest(h.value) === null) reasons.push(`${h.location} is not a SHA-256 digest in either encoding.`);
  }
  if (reasons.length) return { result: 'fail', hashes, reasons };
  if (hashes.length < 2) return { result: 'not_applicable', hashes, reasons };

  const first = hashes[0];
  for (const h of hashes.slice(1)) {
    if (!sameTermsDocument(first.value, h.value)) {
      reasons.push(`${h.location} names a different document from ${first.location}.`);
    }
  }
  return { result: reasons.length ? 'fail' : 'pass', hashes, reasons };
}
