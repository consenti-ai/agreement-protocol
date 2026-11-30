/**
 * Consenti Authority to Accept Terms v0.3 — Level 1A reference verifier
 *
 * Implements specs/authority-to-accept-terms-v0.3.md:
 *   §4    the accept_terms scope object, its validation, and attenuation (§4.4)
 *   §6    the Approval Event
 *   §7    the v0.3 authority object (v0.2 objects are read as consenti_native)
 *   §9    commitment time: asserted time, trusted time, the window, and the
 *         pass / fail / unknown table of §9.4
 *   §10   the eight-step Level 1A procedure
 * and, from specs/x402-binding-v0.2.md, only §6: the payment nonce as a
 * registered commitment to the authority object, and x402_settlement as a
 * trusted-time source.
 *
 * Authority sources: `consenti_native` only (Appendix A). Every other
 * source_type returns `unknown` at step 1. The mappings for W3C VCs, AP2, AAP,
 * AAuth, ERC-7710 and UCAN are specified in the draft and not implemented.
 *
 * Trusted time: `anchor` and `x402_settlement`, each read through a provider
 * the caller supplies. `rfc3161` is not implemented.
 *
 * What this verifier cannot establish, and says so in its result:
 *   - The value, terms class and clauses of a commitment. They are not in the
 *     acceptance record. The caller reads them from the terms document and
 *     passes them in; anything not supplied is reported as unknown.
 *   - aggregate_cap. It needs the agent's other commitments, which no single
 *     record carries. It is reported in `warnings` and does not affect the result.
 *   - Whether an approval reached the principal over a channel the agent does
 *     not control. The verifier checks the key; the channel is a claim.
 *
 * Design rule, as in authority.ts: fail closed. A step that cannot be
 * completed is `unknown`, never `pass`.
 *
 * @license MIT
 */

import { createHash } from 'crypto';
import { canonicalize, sha256, computeAgreementHash } from './verifier.js';
import type { AcceptanceRecord, AnchorProvider, Identifier } from './verifier.js';
import {
  DELEGATION_CREDENTIAL_TYPE,
  checkRevocation,
  computeCredentialHash,
  computePrincipalCommitment,
  resolveCommitmentWindow,
  signingInput,
  verifyDetachedSignature,
} from './authority.js';
import type {
  CommitmentWindow,
  DelegationCredential,
  DetachedSignature,
  KeyOwnershipCheck,
  KeyResolver,
  Money,
  RevocationFetcher,
  RevocationList,
  TrustedTimeSource,
} from './authority.js';

// ─── Constants ───────────────────────────────────────────────────────────────

export const AUTHORITY_PROTOCOL = 'consenti/authority/v0.3';
export const APPROVAL_EVENT_TYPE = 'consenti/approval/v0.3';
export const X402_BINDING_ID = 'consenti/x402-binding/v0.2';

/** Grant sources this verifier implements. Everything else is `unknown`. */
export const IMPLEMENTED_GRANT_SOURCES = ['consenti_native'] as const;
/** Approval sources this verifier implements. */
export const IMPLEMENTED_APPROVAL_SOURCES = ['consenti_approval'] as const;

// ─── Types ───────────────────────────────────────────────────────────────────

export type StepResult = 'pass' | 'fail' | 'unknown' | 'not_applicable';

export interface Step {
  result: StepResult;
  /** Why the step did not pass, or what a pass rested on. Human-readable. */
  reasons: string[];
}

export interface AssetValuation {
  /** CAIP-19 asset identifier. */
  asset: string;
  currency: string;
  /** Value of one whole unit of the asset in `currency`, as a decimal string. */
  rate: string;
}

/** §4. Unknown members are preserved; they are under the principal's signature. */
export interface AcceptTermsScope {
  type: 'accept_terms';
  vocabulary?: string;
  counterparties: string[];
  terms_classes: string[];
  max_value: Money;
  aggregate_cap?: Money & { period: string };
  prohibited_clauses?: string[];
  requires_approval_above?: Money;
  payment_accounts?: string[];
  asset_valuation?: AssetValuation[];
  [member: string]: unknown;
}

/** §7. */
export interface AuthorityV03 {
  status: string;
  grant?: {
    source_type: string;
    ref?: string | null;
    grant_hash: string;
    composite_with?: unknown;
  } | null;
  approval?: {
    source_type: string;
    ref?: string | null;
    event_hash: string;
  } | null;
}

/** §6. */
export interface ApprovalEvent {
  type: string;
  approval_id: string;
  grant_ref: { source_type: string; grant_hash: string };
  agreement_hash: string;
  decision: 'approved' | 'denied' | 'expired' | string;
  approved_by?: { commitment?: string; method?: string; channel?: string };
  presented?: { summary_hash?: string; disclosed_clause_paths?: string[] } | null;
  comprehension?: { attested?: boolean; attestation_ref?: string; method?: string };
  approved_at: string;
  expires_at?: string;
  signature: DetachedSignature;
}

/**
 * Facts about the commitment that the acceptance record does not carry. The
 * caller establishes them from the terms document (after checking its hash,
 * see termsDocumentMatches) and is trusted for them. Anything omitted makes
 * the part of the scope check that needs it `unknown`.
 */
export interface CommitmentFacts {
  /**
   * Value of this single commitment: an amount in a currency, or an amount of
   * a CAIP-19 asset in whole units (not atomic units). An asset amount is
   * compared with the grant's limits only through the grant's own
   * asset_valuation (§4.2).
   */
  value?: Money | { asset: string; amount: string } | null;
  /** The clause vocabulary the two lists below were classified under. */
  vocabulary?: string;
  /** Terms classes this agreement falls in, from that vocabulary. */
  terms_classes?: string[];
  /** Clause types this agreement contains, from that vocabulary. */
  clauses?: string[];
}

/** A published clause vocabulary (§4.3). None exists yet; callers supply their own. */
export interface ClauseVocabulary {
  terms_classes: string[];
  clauses: string[];
}

/**
 * Reads x402 settlements. `resolve` returns the successful settlement whose
 * ERC-3009 nonce equals `nonce`, with its block time, or null. The verifier
 * computes the nonce itself; it never takes one from a payload.
 */
export interface X402SettlementProvider {
  name: string;
  resolve(nonce: string): Promise<{ settled_at: string; transaction_ref: string } | null>;
}

export interface Level1AOptions {
  /** The grant the record's authority object refers to. Native credential only. */
  grant?: unknown;
  /** The approval the authority object refers to, where there is one. */
  approval?: unknown;
  /** See CommitmentFacts. */
  commitment?: CommitmentFacts;
  keyResolver: KeyResolver;
  /** Fetches the principal's revocation list. Without it, step 4 is unknown. */
  fetchRevocationList?: RevocationFetcher;
  /** Required for principals that are not DIDs. See authority.ts. */
  keyOwnership?: KeyOwnershipCheck;
  /** Anchor lookup: a trusted time, and authority_commitment where the anchor carries it. */
  anchorProvider?: AnchorProvider;
  /**
   * x402 Binding v0.2 §6. The salt and sequence number are public values from
   * the payment payload; the settlement itself is read through `settlements`.
   */
  x402?: { nonce_salt: string; payment_seq: number | bigint; settlements: X402SettlementProvider };
  /** Clause vocabularies the caller recognizes, by name. */
  vocabularies?: Record<string, ClauseVocabulary>;
  /** Margin around either end of the window inside which a boundary is ambiguous. Default 1. */
  ambiguityWindowSec?: number;
  /** Revocation list freshness tolerance. Default 300. */
  maxListAgeSec?: number;
  /** For tests. Production callers leave it unset. */
  now?: () => Date;
}

export interface Level1AResult {
  /**
   * `valid` only if every step passes; `invalid` if any step fails; `unknown`
   * otherwise (§10.1). `not_asserted` is outside the spec's three results: the
   * record asserts no authority (no authority object, or status
   * `unauthorized`), so there is nothing for Level 1A to verify. Such a record
   * is a valid commitment by the agent on its own account.
   */
  result: 'valid' | 'invalid' | 'unknown' | 'not_asserted';
  /** The status the record asserts, normalized (`delegated_only` reads as `granted_only`). */
  status: string | null;
  steps: {
    grant: Step;
    window: Step;
    validity: Step;
    revocation: Step;
    signature_binding: Step;
    scope: Step;
    approval: Step;
    authority_commitment: Step;
  };
  agreementHash: string;
  /** Hash of the record's authority object as written, or null without one. */
  authorityCommitment: string | null;
  window: CommitmentWindow | null;
  /** Structural defects that make the record non-conformant. Any entry means `invalid`. */
  malformed: string[];
  warnings: string[];
  /** True when the principal claims key compromise. Surface it prominently (§11). */
  retroactiveRevocation: boolean;
  /** Whether the approval links a comprehension attestation. Null without an approval. Never inferred (§6.3). */
  comprehensionAttested: boolean | null;
}

// ─── Small helpers ───────────────────────────────────────────────────────────

const stripPrefix = (h: string | undefined | null): string => String(h ?? '').replace(/^sha256:/, '');
const isHash = (h: unknown): boolean => typeof h === 'string' && /^sha256:[0-9a-f]{64}$/.test(h);
const step = (result: StepResult, ...reasons: string[]): Step => ({ result, reasons });

/** fail beats unknown beats pass. `not_applicable` is ignored. */
function worst(...results: StepResult[]): StepResult {
  if (results.includes('fail')) return 'fail';
  if (results.includes('unknown')) return 'unknown';
  if (results.includes('pass')) return 'pass';
  return 'not_applicable';
}

// Decimal strings are compared exactly. Money never goes through a float.
interface Dec { n: bigint; scale: number }

function parseDecimal(value: unknown): Dec | null {
  if (typeof value !== 'string' || !/^\d+(\.\d+)?$/.test(value)) return null;
  const [whole, frac = ''] = value.split('.');
  return { n: BigInt(whole + frac), scale: frac.length };
}

function compareDecimal(a: Dec, b: Dec): number {
  const scale = Math.max(a.scale, b.scale);
  const an = a.n * 10n ** BigInt(scale - a.scale);
  const bn = b.n * 10n ** BigInt(scale - b.scale);
  return an < bn ? -1 : an > bn ? 1 : 0;
}

const multiplyDecimal = (a: Dec, b: Dec): Dec => ({ n: a.n * b.n, scale: a.scale + b.scale });

function isMoney(m: unknown): m is Money {
  const o = m as Money;
  return !!o && typeof o === 'object' && typeof o.currency === 'string' && o.currency.length > 0 && parseDecimal(o.amount) !== null;
}

/** ISO 8601 duration to seconds, with a year as 365 days and a month as 30. Null if unparseable. */
function durationSeconds(period: unknown): number | null {
  if (typeof period !== 'string') return null;
  const m = /^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(period);
  if (!m || period === 'P' || period.endsWith('T')) return null;
  const [y, mo, w, d, h, mi, s] = m.slice(1).map((x) => Number(x ?? 0));
  return ((y * 365 + mo * 30 + w * 7 + d) * 24 + h) * 3600 + mi * 60 + s;
}

/** True when `bytes`, hashed as received, equals the record's terms_hash. Hash before trust. */
export function termsDocumentMatches(record: AcceptanceRecord, bytes: string | Uint8Array): boolean {
  const digest = createHash('sha256').update(bytes).digest('hex');
  return digest === stripPrefix(record.terms_ref?.terms_hash);
}

/** Hash of a complete JSON artifact, signature included. Used for grant_hash and event_hash. */
export function computeArtifactHash(artifact: unknown): string {
  return 'sha256:' + sha256(canonicalize(artifact));
}

/** Hash of the canonical authority object as it appears in the record (§8). */
export function computeAuthorityObjectCommitment(authority: unknown): string {
  return 'sha256:' + sha256(canonicalize(authority));
}

// ─── x402 Binding v0.2 §6 ────────────────────────────────────────────────────

/** 32 zero bytes: the authority term for a record with no authority object. */
export const NO_AUTHORITY_COMMITMENT = 'sha256:' + '00'.repeat(32);

/**
 * nonce = SHA-256( binding id || agreement_hash || authority_commitment ||
 *                  nonce_salt || uint64_be(payment_seq) )
 * Hashes are raw 32 bytes; nonce_salt is base64url of at least 16 raw bytes.
 * Returns 0x-prefixed hex, the form an ERC-3009 nonce takes.
 */
export function computeX402Nonce(
  agreementHash: string,
  authorityCommitment: string | null,
  nonceSalt: string,
  paymentSeq: number | bigint
): string {
  const hash = Buffer.from(stripPrefix(agreementHash), 'hex');
  const authority = Buffer.from(stripPrefix(authorityCommitment ?? NO_AUTHORITY_COMMITMENT), 'hex');
  const salt = Buffer.from(nonceSalt ?? '', 'base64url');
  if (hash.length !== 32) throw new Error('agreement_hash must be 32 bytes');
  if (authority.length !== 32) throw new Error('authority_commitment must be 32 bytes');
  if (salt.length < 16) throw new Error('nonce_salt must be at least 16 bytes');
  const seq = BigInt(paymentSeq);
  if (seq < 0n || seq > 0xffffffffffffffffn) throw new Error('payment_seq must fit in an unsigned 64-bit integer');
  const seqBytes = Buffer.alloc(8);
  seqBytes.writeBigUInt64BE(seq);
  return (
    '0x' +
    createHash('sha256')
      .update(Buffer.concat([Buffer.from(X402_BINDING_ID, 'utf8'), hash, authority, salt, seqBytes]))
      .digest('hex')
  );
}

// ─── accept_terms (§4) ───────────────────────────────────────────────────────

const isStringList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string' && x.length > 0);
const isWildcard = (v: string[]): boolean => v.length === 1 && v[0] === '*';

/** Structural validation of an accept_terms object. Empty means well-formed. */
export function validateAcceptTermsScope(scope: unknown): string[] {
  const errors: string[] = [];
  const s = scope as AcceptTermsScope;
  if (!s || typeof s !== 'object') return ['accept_terms scope is missing.'];
  if (s.type !== 'accept_terms') errors.push('scope.type must be the literal "accept_terms".');
  if (!isStringList(s.counterparties)) {
    errors.push('scope.counterparties must be a non-empty list; unbounded is ["*"], never omission.');
  }
  if (!isStringList(s.terms_classes)) {
    errors.push('scope.terms_classes must be a non-empty list; any class is ["*"].');
  }
  if (!isMoney(s.max_value)) errors.push('scope.max_value must be { amount: decimal string, currency }.');
  if (s.prohibited_clauses !== undefined && !(Array.isArray(s.prohibited_clauses) && s.prohibited_clauses.every((c) => typeof c === 'string'))) {
    errors.push('scope.prohibited_clauses must be a list of strings.');
  }
  const namesClasses = isStringList(s.terms_classes) && !isWildcard(s.terms_classes);
  const namesClauses = Array.isArray(s.prohibited_clauses) && s.prohibited_clauses.length > 0;
  if ((namesClasses || namesClauses) && (typeof s.vocabulary !== 'string' || !s.vocabulary)) {
    errors.push('scope.vocabulary is required when terms_classes or prohibited_clauses name anything.');
  }
  if (s.requires_approval_above !== undefined && !isMoney(s.requires_approval_above)) {
    errors.push('scope.requires_approval_above must be { amount, currency }.');
  }
  if (s.aggregate_cap !== undefined && !(isMoney(s.aggregate_cap) && durationSeconds(s.aggregate_cap.period) !== null)) {
    errors.push('scope.aggregate_cap must be { amount, currency, period: ISO 8601 duration }.');
  }
  if (s.payment_accounts !== undefined && !(Array.isArray(s.payment_accounts) && s.payment_accounts.every((a) => typeof a === 'string'))) {
    errors.push('scope.payment_accounts must be a list of CAIP-10 strings.');
  }
  if (s.asset_valuation !== undefined) {
    const ok =
      Array.isArray(s.asset_valuation) &&
      s.asset_valuation.every(
        (v) => v && typeof v.asset === 'string' && typeof v.currency === 'string' && parseDecimal(v.rate) !== null
      );
    if (!ok) errors.push('scope.asset_valuation must be a list of { asset, currency, rate: decimal string }.');
  }
  return errors;
}

/**
 * Reads a native credential's scope as an accept_terms object. A v0.2 scope is
 * mapped member for member: `actions` to `terms_classes`,
 * `requires_authorization_above` to `requires_approval_above`. A v0.2 scope
 * names no vocabulary, so any class or clause limit in it evaluates as unknown.
 */
export function readScope(scope: unknown): AcceptTermsScope | null {
  const s = scope as Record<string, unknown>;
  if (!s || typeof s !== 'object') return null;
  if (s.type === 'accept_terms') return s as AcceptTermsScope;
  if (Array.isArray(s.actions)) {
    const mapped: Record<string, unknown> = {
      type: 'accept_terms',
      counterparties: s.counterparties,
      terms_classes: s.actions,
      max_value: s.max_value,
    };
    if (s.aggregate_cap !== undefined) mapped.aggregate_cap = s.aggregate_cap;
    if (s.prohibited_clauses !== undefined) mapped.prohibited_clauses = s.prohibited_clauses;
    if (s.requires_authorization_above !== undefined) mapped.requires_approval_above = s.requires_authorization_above;
    return mapped as AcceptTermsScope;
  }
  return null;
}

/**
 * §4.4. Checks that `child` is narrower than or equal to `parent`, member by
 * member. `violations` are definite; `undetermined` lists comparisons that
 * could not be made. Level 1A does not call this for the native credential,
 * which has no parent; it is here for sources and callers that derive scopes.
 */
export function checkAttenuation(
  child: AcceptTermsScope,
  parent: AcceptTermsScope
): { violations: string[]; undetermined: string[] } {
  const violations: string[] = [];
  const undetermined: string[] = [];

  if ((child.vocabulary ?? null) !== (parent.vocabulary ?? null)) violations.push('vocabulary differs from the parent.');

  const subset = (name: string, c: string[] | undefined, p: string[] | undefined, wildcard: boolean) => {
    if (p === undefined) return c === undefined || violations.push(`${name} is present in the child and absent in the parent.`);
    if (c === undefined) return violations.push(`${name} is absent in the child; omission is not narrower.`);
    if (wildcard && isWildcard(p)) return;
    if (wildcard && isWildcard(c)) return violations.push(`${name} is ["*"] in the child and bounded in the parent.`);
    const extra = c.filter((x) => !p.includes(x));
    if (extra.length) violations.push(`${name} adds ${extra.join(', ')}.`);
  };
  subset('counterparties', child.counterparties, parent.counterparties, true);
  subset('terms_classes', child.terms_classes, parent.terms_classes, true);
  if (parent.payment_accounts !== undefined) subset('payment_accounts', child.payment_accounts, parent.payment_accounts, false);

  const ceiling = (name: string, c: Money | undefined, p: Money | undefined, requiredIfParent: boolean) => {
    if (p === undefined) return;
    if (c === undefined) {
      if (requiredIfParent) violations.push(`${name} is present in the parent and absent in the child.`);
      return;
    }
    if (c.currency !== p.currency) return violations.push(`${name} is in ${c.currency}; the parent carries ${p.currency}.`);
    const cd = parseDecimal(c.amount);
    const pd = parseDecimal(p.amount);
    if (!cd || !pd) return undetermined.push(`${name} amounts are not decimal strings.`);
    if (compareDecimal(cd, pd) > 0) violations.push(`${name} ${c.amount} exceeds the parent's ${p.amount}.`);
  };
  ceiling('max_value', child.max_value, parent.max_value, true);
  ceiling('aggregate_cap', child.aggregate_cap, parent.aggregate_cap, true);
  ceiling('requires_approval_above', child.requires_approval_above, parent.requires_approval_above, true);
  if (child.aggregate_cap && parent.aggregate_cap) {
    const cs = durationSeconds(child.aggregate_cap.period);
    const ps = durationSeconds(parent.aggregate_cap.period);
    if (cs === null || ps === null) undetermined.push('aggregate_cap periods could not be compared.');
    else if (cs > ps) violations.push('aggregate_cap period is longer than the parent\'s.');
  }

  const missing = (parent.prohibited_clauses ?? []).filter((c) => !(child.prohibited_clauses ?? []).includes(c));
  if (missing.length) violations.push(`prohibited_clauses drops ${missing.join(', ')}.`);

  for (const v of child.asset_valuation ?? []) {
    const match = (parent.asset_valuation ?? []).find((p) => p.asset === v.asset && p.currency === v.currency);
    if (!match) violations.push(`asset_valuation adds ${v.asset} in ${v.currency}.`);
    else {
      const a = parseDecimal(v.rate);
      const b = parseDecimal(match.rate);
      if (!a || !b) undetermined.push(`asset_valuation rate for ${v.asset} is not a decimal string.`);
      else if (compareDecimal(a, b) !== 0) violations.push(`asset_valuation revalues ${v.asset}.`);
    }
  }
  return { violations, undetermined };
}

/**
 * Converts a commitment's value into `currency`, using only the grant's own
 * declared valuation (§4.2). Returns null when it cannot be expressed there.
 */
function valueIn(
  value: NonNullable<CommitmentFacts['value']>,
  currency: string,
  scope: AcceptTermsScope
): Dec | null {
  if ('currency' in value) return value.currency === currency ? parseDecimal(value.amount) : null;
  const amount = parseDecimal(value.amount);
  const entry = (scope.asset_valuation ?? []).find(
    (v) => v.asset.toLowerCase() === value.asset.toLowerCase() && v.currency === currency
  );
  const rate = entry ? parseDecimal(entry.rate) : null;
  return amount && rate ? multiplyDecimal(amount, rate) : null;
}

/** How a commitment's value compares with one of the grant's limits. */
function compareWithLimit(
  facts: CommitmentFacts | undefined,
  limit: Money,
  scope: AcceptTermsScope
): 'within' | 'above' | 'unknown' {
  if (!facts?.value) return 'unknown';
  const v = valueIn(facts.value, limit.currency, scope);
  const l = parseDecimal(limit.amount);
  if (!v || !l) return 'unknown';
  return compareDecimal(v, l) > 0 ? 'above' : 'within';
}

/**
 * Step 6. The agreement against accept_terms: counterparty, terms class,
 * max_value and prohibited_clauses, under the named vocabulary.
 */
export function evaluateScope(
  scope: AcceptTermsScope,
  record: AcceptanceRecord,
  facts: CommitmentFacts | undefined,
  vocabularies: Record<string, ClauseVocabulary> = {}
): Step {
  const reasons: string[] = [];
  const parts: StepResult[] = [];

  // Counterparty: the publisher named inside the hashed record.
  const publisher = record.publisher?.identifier?.value;
  if (isWildcard(scope.counterparties)) {
    parts.push('pass');
  } else if (publisher && scope.counterparties.includes(publisher)) {
    parts.push('pass');
  } else {
    parts.push('fail');
    reasons.push(`Counterparty ${publisher ?? '(none)'} is not among the grant's counterparties.`);
  }

  // Value against max_value.
  const value = compareWithLimit(facts, scope.max_value, scope);
  if (value === 'within') parts.push('pass');
  else if (value === 'above') {
    parts.push('fail');
    reasons.push(`The commitment's value exceeds max_value ${scope.max_value.amount} ${scope.max_value.currency}.`);
  } else {
    parts.push('unknown');
    reasons.push(
      !facts?.value
        ? 'The commitment\'s value was not supplied; max_value could not be checked.'
        : `The commitment's value cannot be expressed in ${scope.max_value.currency}: the grant declares no ` +
            'asset_valuation for it. Market prices are never used.'
    );
  }

  // Terms class and prohibited clauses, under the grant's vocabulary.
  const needsClasses = !isWildcard(scope.terms_classes);
  const prohibited = scope.prohibited_clauses ?? [];
  if (needsClasses || prohibited.length > 0) {
    const vocab = scope.vocabulary ? vocabularies[scope.vocabulary] : undefined;
    if (!vocab) {
      parts.push('unknown');
      reasons.push(`Clause vocabulary ${scope.vocabulary ?? '(none named)'} is not recognized by this verifier.`);
    } else if (!facts || facts.vocabulary !== scope.vocabulary) {
      parts.push('unknown');
      reasons.push(
        `The agreement was classified under ${facts?.vocabulary ?? 'no vocabulary'}; the grant names ${scope.vocabulary}.`
      );
    } else {
      const unknownNames = [...(needsClasses ? scope.terms_classes : []).filter((c) => !vocab.terms_classes.includes(c)),
        ...prohibited.filter((c) => !vocab.clauses.includes(c))];
      if (unknownNames.length) {
        parts.push('unknown');
        reasons.push(`The grant uses names the vocabulary does not define: ${unknownNames.join(', ')}.`);
      }
      if (needsClasses) {
        if (!facts.terms_classes || facts.terms_classes.length === 0) {
          parts.push('unknown');
          reasons.push('The agreement\'s terms classes were not supplied.');
        } else {
          const outside = facts.terms_classes.filter((c) => !scope.terms_classes.includes(c));
          parts.push(outside.length ? 'fail' : 'pass');
          if (outside.length) reasons.push(`Terms class ${outside.join(', ')} is outside the grant.`);
        }
      }
      if (prohibited.length > 0) {
        if (!facts.clauses) {
          parts.push('unknown');
          reasons.push('The agreement\'s clauses were not supplied; prohibited_clauses could not be checked.');
        } else {
          const hit = facts.clauses.filter((c) => prohibited.includes(c));
          parts.push(hit.length ? 'fail' : 'pass');
          if (hit.length) reasons.push(`The agreement contains prohibited clause ${hit.join(', ')}.`);
        }
      }
    }
  }
  return step(worst(...parts), ...reasons);
}

// ─── Authority object (§7) ───────────────────────────────────────────────────

const STATUSES = ['authorized', 'granted_only', 'unauthorized', 'exceeded_scope'];

/**
 * Reads an authority object in v0.3 form. A v0.2 object (`delegation`,
 * `authorization`, status `delegated_only`) is read as `consenti_native`.
 * Returns null for a value that is not an object.
 */
export function readAuthority(authority: unknown): AuthorityV03 | null {
  const a = authority as {
    status: string;
    grant?: AuthorityV03['grant'];
    approval?: AuthorityV03['approval'];
    delegation?: { credential_hash: string };
    authorization?: { event_hash: string };
  };
  if (!a || typeof a !== 'object') return null;
  const status = a.status === 'delegated_only' ? 'granted_only' : a.status;
  if (a.grant !== undefined || a.approval !== undefined || (!a.delegation && !a.authorization)) {
    return { status, grant: a.grant ?? null, approval: a.approval ?? null };
  }
  return {
    status,
    grant: a.delegation
      ? { source_type: 'consenti_native', ref: null, grant_hash: a.delegation.credential_hash, composite_with: null }
      : null,
    approval: a.authorization
      ? { source_type: 'consenti_authorization_v0.2', ref: null, event_hash: a.authorization.event_hash }
      : null,
  };
}

/** Structural validation of a (normalized) authority object. Empty means well-formed. */
export function validateAuthority(authority: AuthorityV03): string[] {
  const errors: string[] = [];
  if (!STATUSES.includes(authority.status)) {
    return [`authority.status "${authority.status}" is not one of ${STATUSES.join(', ')}.`];
  }
  const { grant, approval } = authority;
  if (grant) {
    if (typeof grant.source_type !== 'string' || !grant.source_type) errors.push('authority.grant.source_type is required.');
    if (!isHash(grant.grant_hash)) errors.push('authority.grant.grant_hash must be sha256:<64 hex>.');
  }
  if (approval) {
    if (typeof approval.source_type !== 'string' || !approval.source_type) errors.push('authority.approval.source_type is required.');
    if (!isHash(approval.event_hash)) errors.push('authority.approval.event_hash must be sha256:<64 hex>.');
  }
  switch (authority.status) {
    case 'authorized':
      if (!grant || !approval) errors.push('status "authorized" requires both a grant and an approval reference.');
      break;
    case 'granted_only':
      if (!grant) errors.push('status "granted_only" requires a grant reference.');
      if (approval) errors.push('status "granted_only" must not carry an approval reference; use "authorized".');
      break;
    case 'unauthorized':
      if (grant || approval) errors.push('status "unauthorized" asserts no grant; it must not carry references.');
      break;
    case 'exceeded_scope':
      if (!grant) errors.push('status "exceeded_scope" requires the grant it exceeded.');
      break;
  }
  return errors;
}

// ─── Keys and signatures, as step results ────────────────────────────────────

/**
 * Whether a signing key is the principal's (§15, key ownership), as a step
 * result. A DID principal's key must be a fragment of that DID. It must also
 * not be the agent key the grant names: where a principal publishes agent keys
 * in its own DID document, the fragment rule alone would let an agent sign its
 * own grant, approval or revocation list.
 */
async function principalKeyStep(
  principal: Identifier,
  keyRef: string,
  agentKeyRef: string | undefined,
  keyOwnership: KeyOwnershipCheck | undefined,
  label: string,
  reasons: string[]
): Promise<StepResult> {
  if (agentKeyRef && keyRef === agentKeyRef) {
    reasons.push(`${label} is signed with the agent's own key ${keyRef}. An agent cannot issue its own authority.`);
    return 'fail';
  }
  if (principal.type === 'did') {
    if (keyRef.startsWith(principal.value + '#')) return 'pass';
    reasons.push(`${label}: key ${keyRef} is not a verification method of principal DID ${principal.value}.`);
    return 'fail';
  }
  if (!keyOwnership) {
    reasons.push(`${label}: principal identifier type "${principal.type}" needs options.keyOwnership to establish key ownership.`);
    return 'unknown';
  }
  try {
    if (await keyOwnership(principal, keyRef)) return 'pass';
    reasons.push(`${label}: the keyOwnership check rejected ${keyRef}.`);
    return 'fail';
  } catch (err) {
    reasons.push(`${label}: the keyOwnership check could not complete: ${(err as Error).message}`);
    return 'unknown';
  }
}

/** A detached signature as a step result. Unsupported algorithm or unresolvable key is unknown, not fail. */
async function signatureStep(
  input: string,
  signature: DetachedSignature | undefined,
  keyResolver: KeyResolver,
  label: string,
  reasons: string[]
): Promise<StepResult> {
  if (!signature || typeof signature.value !== 'string' || typeof signature.public_key_ref !== 'string') {
    reasons.push(`${label} is missing.`);
    return 'fail';
  }
  if (signature.algorithm !== 'ES256') {
    reasons.push(`${label}: algorithm ${signature.algorithm} is not implemented by this verifier.`);
    return 'unknown';
  }
  let key: CryptoKey | null = null;
  try {
    key = await keyResolver(signature.public_key_ref);
  } catch (err) {
    reasons.push(`${label}: key resolution failed for ${signature.public_key_ref}: ${(err as Error).message}`);
    return 'unknown';
  }
  if (!key) {
    reasons.push(`${label}: public key ${signature.public_key_ref} could not be resolved.`);
    return 'unknown';
  }
  const errors: string[] = [];
  const resolved = key;
  const ok = await verifyDetachedSignature(input, signature, async () => resolved, label, errors);
  if (!ok) reasons.push(...errors);
  return ok ? 'pass' : 'fail';
}

// ─── Level 1A (§10) ──────────────────────────────────────────────────────────

/**
 * Runs the Level 1A procedure on an acceptance record.
 *
 * The verifier derives the asserted time from the record, the trusted time
 * from the anchor and settlement providers, and the end of the window from its
 * own clock. None of them is a caller input (§9.2).
 */
export async function verifyLevel1A(record: AcceptanceRecord, options: Level1AOptions): Promise<Level1AResult> {
  const warnings: string[] = [];
  const malformed: string[] = [];
  const pending = (): Step => step('unknown', 'Not evaluated: an earlier step did not produce what this one needs.');
  const steps: Level1AResult['steps'] = {
    grant: pending(),
    window: pending(),
    validity: pending(),
    revocation: pending(),
    signature_binding: pending(),
    scope: pending(),
    approval: pending(),
    authority_commitment: pending(),
  };

  let agreementHash = '';
  try {
    agreementHash = computeAgreementHash(record);
  } catch (err) {
    malformed.push(`agreement_hash could not be computed: ${(err as Error).message}`);
  }
  const rawAuthority = record.authority ?? null;
  const authority = readAuthority(rawAuthority);
  const authorityCommitment = rawAuthority ? computeAuthorityObjectCommitment(rawAuthority) : null;

  const finish = (forced?: Level1AResult['result'], extra: Partial<Level1AResult> = {}): Level1AResult => {
    const results = Object.values(steps).map((s) => s.result);
    const result: Level1AResult['result'] =
      forced ??
      (malformed.length > 0 || results.includes('fail')
        ? 'invalid'
        : results.includes('unknown')
          ? 'unknown'
          : 'valid');
    return {
      result,
      status: authority?.status ?? null,
      steps,
      agreementHash,
      authorityCommitment,
      window: null,
      malformed,
      warnings,
      retroactiveRevocation: false,
      comprehensionAttested: null,
      ...extra,
    };
  };

  // Nothing asserted: there is nothing for Level 1A to verify.
  if (!authority || authority.status === 'unauthorized') {
    if (authority) malformed.push(...validateAuthority(authority));
    for (const s of Object.values(steps)) {
      s.result = 'not_applicable';
      s.reasons = ['The record asserts no authority.'];
    }
    return finish(malformed.length ? 'invalid' : 'not_asserted');
  }

  // Record structure (§7).
  malformed.push(...validateAuthority(authority));
  const excluded = record.canonicalization?.excluded_fields;
  if (!Array.isArray(excluded) || !excluded.includes('authority')) {
    malformed.push(
      'authority is present but not listed in canonicalization.excluded_fields. Records carrying authority ' +
        'MUST exclude it from agreement_hash; verifiers MUST reject records that do not (§7).'
    );
  }
  if (authority.status === 'exceeded_scope') {
    malformed.push('The record declares status "exceeded_scope": by its own account the commitment falls outside the grant.');
  }
  if (malformed.length > 0 && !authority.grant) return finish('invalid');
  const grantRef = authority.grant!;

  // ── Step 1. Verify the grant ───────────────────────────────────────────────
  let credential: DelegationCredential | null = null;
  let scope: AcceptTermsScope | null = null;
  {
    const reasons: string[] = [];
    const parts: StepResult[] = [];
    if (!(IMPLEMENTED_GRANT_SOURCES as readonly string[]).includes(grantRef.source_type)) {
      steps.grant = step('unknown', `Grant source_type "${grantRef.source_type}" is not implemented by this verifier.`);
    } else if (grantRef.composite_with) {
      steps.grant = step('unknown', 'Composite grants (§5.3) are not implemented for the native credential.');
    } else if (!options.grant) {
      steps.grant = step('unknown', 'The grant was not supplied; the record only references it.');
    } else {
      const c = options.grant as DelegationCredential;
      const structure: string[] = [];
      if (c.type !== DELEGATION_CREDENTIAL_TYPE) structure.push(`Grant type must be ${DELEGATION_CREDENTIAL_TYPE}.`);
      const required: Array<[unknown, string]> = [
        [c.delegation_id, 'delegation_id'],
        [c.principal?.identifier?.value, 'principal.identifier'],
        [c.principal?.commitment, 'principal.commitment'],
        [c.agent?.identifier, 'agent.identifier'],
        [c.agent?.public_key_ref, 'agent.public_key_ref'],
        [c.issued_at, 'issued_at'],
        [c.expires_at, 'expires_at'],
        [c.revocation?.check_url, 'revocation.check_url'],
        [c.signature, 'signature'],
      ];
      for (const [v, name] of required) if (!v) structure.push(`Grant is missing required field ${name}.`);
      const read = readScope(c.scope);
      structure.push(...(read ? validateAcceptTermsScope(read) : ['Grant carries no readable scope.']));

      if (structure.length > 0) {
        steps.grant = step('fail', ...structure);
      } else {
        // R6: the record commits to this exact grant.
        if (stripPrefix(computeCredentialHash(c)) === stripPrefix(grantRef.grant_hash)) parts.push('pass');
        else {
          parts.push('fail');
          reasons.push('grant_hash in the record does not match the grant presented.');
        }
        if (stripPrefix(c.principal.commitment) === stripPrefix(computePrincipalCommitment(c.principal.identifier))) parts.push('pass');
        else {
          parts.push('fail');
          reasons.push('principal.commitment does not match the hash of principal.identifier.');
        }
        // R1: the principal's signature, under a key the principal controls.
        const owned = await principalKeyStep(
          c.principal.identifier, c.signature.public_key_ref, c.agent.public_key_ref, options.keyOwnership, 'Grant', reasons
        );
        parts.push(owned);
        parts.push(
          owned === 'fail'
            ? 'fail'
            : await signatureStep(signingInput(c), c.signature, options.keyResolver, 'Grant signature', reasons)
        );
        if (c.chain_binding) warnings.push('The grant carries chain_binding, which this verifier does not check.');
        steps.grant = step(worst(...parts), ...reasons);
        if (steps.grant.result !== 'fail') {
          credential = c;
          scope = read;
        }
      }
    }
  }

  // ── Step 2. Form the commitment window ─────────────────────────────────────
  const verifiedAt = (options.now ? options.now() : new Date()).toISOString();
  const trustedTimes: Array<{ time: string; source: TrustedTimeSource }> = [];
  let anchorCommitment: string | null | undefined; // undefined: no anchor; null: anchor without the field
  let settlementFound = false;

  if (options.anchorProvider && agreementHash) {
    try {
      const anchor = await options.anchorProvider.resolve(agreementHash);
      if (anchor && stripPrefix(anchor.agreement_hash) === agreementHash) {
        trustedTimes.push({ time: anchor.anchored_at, source: 'anchor' });
        anchorCommitment = anchor.authority_commitment ?? null;
      } else {
        warnings.push(`No anchor for this agreement_hash via ${options.anchorProvider.name}.`);
      }
    } catch (err) {
      warnings.push(`Anchor lookup failed: ${(err as Error).message}`);
    }
  }
  if (options.x402 && agreementHash) {
    try {
      const nonce = computeX402Nonce(agreementHash, authorityCommitment, options.x402.nonce_salt, options.x402.payment_seq);
      const settlement = await options.x402.settlements.resolve(nonce);
      if (settlement) {
        settlementFound = true;
        trustedTimes.push({ time: settlement.settled_at, source: 'x402_settlement' });
      } else {
        warnings.push(
          `No x402 settlement found via ${options.x402.settlements.name} for the nonce derived from this record and its authority object.`
        );
      }
    } catch (err) {
      warnings.push(`x402 settlement lookup failed: ${(err as Error).message}`);
    }
  }
  if (record.anchoring?.anchored_at && trustedTimes.length === 0) {
    warnings.push('The record reports anchoring.anchored_at. It is self-reported and was not used as a trusted time.');
  }

  // The earliest trusted time closes the window (§9.3).
  const usable = trustedTimes.filter((t) => !Number.isNaN(Date.parse(t.time))).sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  const trusted = usable[0] ?? null;
  const windowErrors: string[] = [];
  const marginSec = options.ambiguityWindowSec ?? 1;
  const resolved = resolveCommitmentWindow(
    { asserted: record.acceptor?.accepted_at, trusted, verifiedAt },
    windowErrors,
    marginSec
  );
  if (!resolved) {
    steps.window = step('fail', ...windowErrors);
    return finish(undefined, {});
  }
  steps.window = step(
    'pass',
    trusted
      ? `Window closes at a trusted ${trusted.source} time.`
      : 'No trusted time: the window runs to the verification time, and this result will degrade when the grant expires or is revoked (§9.5).'
  );
  const { startMs, endMs } = resolved;
  const marginMs = marginSec * 1000;
  const near = (t: number): boolean => Math.abs(t - startMs) <= marginMs || Math.abs(t - endMs) <= marginMs;
  const inside = (t: number): boolean => t >= startMs && t <= endMs;
  const iso = (t: number): string => new Date(t).toISOString();

  // ── Steps 3 to 6 need the grant ────────────────────────────────────────────
  let retroactiveRevocation = false;
  if (credential && scope) {
    // Step 3. Validity over the window (§9.4).
    {
      const issued = Date.parse(credential.issued_at);
      const expires = Date.parse(credential.expires_at);
      if (Number.isNaN(issued) || Number.isNaN(expires)) {
        steps.validity = step('fail', 'Grant issued_at or expires_at is not a valid timestamp.');
      } else if (issued >= expires) {
        steps.validity = step('fail', 'Grant issued_at must precede expires_at.');
      } else if (near(issued) || near(expires)) {
        steps.validity = step('unknown', 'A grant boundary falls within the ambiguity margin of an end of the commitment window.');
      } else if (expires < startMs) {
        steps.validity = step('fail', `The grant expired at ${iso(expires)}, before the commitment window starts.`);
      } else if (issued > endMs) {
        steps.validity = step('fail', `The grant was issued at ${iso(issued)}, after the commitment window ends.`);
      } else if (inside(issued) || inside(expires)) {
        steps.validity = step(
          'unknown',
          `A grant boundary (${inside(issued) ? 'issuance ' + iso(issued) : 'expiry ' + iso(expires)}) falls inside the ` +
            `commitment window ${iso(startMs)} to ${iso(endMs)}. The order of events cannot be established.`
        );
      } else {
        steps.validity = step('pass');
      }
    }

    // Step 4. Revocation over the window, by the native source's signed list.
    if (!options.fetchRevocationList) {
      steps.revocation = step('unknown', 'No revocation fetcher was supplied; status over the window cannot be determined.');
    } else {
      const reasons: string[] = [];
      let seen: RevocationList | null = null;
      const fetcher: RevocationFetcher = async (url) => (seen = await options.fetchRevocationList!(url));
      const outcome = await checkRevocation(
        credential,
        resolved,
        {
          commitment: { asserted: record.acceptor.accepted_at },
          keyResolver: options.keyResolver,
          fetchRevocationList: fetcher,
          keyOwnership: options.keyOwnership,
          ambiguityWindowSec: options.ambiguityWindowSec,
          maxListAgeSec: options.maxListAgeSec,
        },
        reasons,
        warnings
      );
      retroactiveRevocation = outcome.retroactive;
      const listKey = (seen as RevocationList | null)?.signature?.public_key_ref;
      if (listKey && listKey === credential.agent.public_key_ref) {
        steps.revocation = step('unknown', 'The revocation list is signed with the agent\'s own key; it cannot vouch for the agent\'s status.');
      } else if (outcome.status === 'not_revoked') {
        steps.revocation = step('pass');
      } else if (outcome.status === 'revoked') {
        steps.revocation = step('fail', ...reasons);
      } else {
        steps.revocation = step('unknown', ...reasons);
      }
    }

    // Step 5. Bind the agreement signature to the grant's agent key (R2).
    {
      const reasons: string[] = [];
      const parts: StepResult[] = [];
      if (record.acceptor?.acceptor_type !== 'agent') {
        parts.push('fail');
        reasons.push(`Acceptor type is "${record.acceptor?.acceptor_type}"; a grant binds an agent acceptor.`);
      }
      if (canonicalize(record.acceptor?.identifier ?? null) !== canonicalize(credential.agent.identifier)) {
        parts.push('fail');
        reasons.push('The acceptor is not the agent the grant names.');
      }
      const agentKey = credential.agent.public_key_ref;
      const bound = (record.signatures ?? []).filter((s) => s.signer === 'acceptor' && s.public_key_ref === agentKey);
      if (bound.length === 0) {
        parts.push('fail');
        reasons.push(`The record carries no acceptor signature under the agent key ${agentKey} named in the grant.`);
      } else {
        const each: StepResult[] = [];
        const sigReasons: string[] = [];
        for (const s of bound) {
          each.push(
            await signatureStep(
              agreementHash,
              { algorithm: s.algorithm, public_key_ref: agentKey, value: s.signature },
              options.keyResolver,
              'Agent signature',
              sigReasons
            )
          );
        }
        // One valid signature under the named key is enough.
        const best: StepResult = each.includes('pass') ? 'pass' : each.includes('unknown') ? 'unknown' : 'fail';
        parts.push(best);
        if (best !== 'pass') reasons.push(...sigReasons);
      }
      steps.signature_binding = step(worst(...parts), ...reasons);
    }

    // Step 6. Scope.
    steps.scope = evaluateScope(scope, record, options.commitment, options.vocabularies);
    if (scope.aggregate_cap) {
      warnings.push(
        `aggregate_cap (${scope.aggregate_cap.amount} ${scope.aggregate_cap.currency} per ${scope.aggregate_cap.period}) was not ` +
          'evaluated: it depends on the agent\'s other commitments, which this record does not carry.'
      );
    }
  }

  // ── Step 7. Approval ───────────────────────────────────────────────────────
  let comprehensionAttested: boolean | null = null;
  {
    const threshold = scope?.requires_approval_above;
    const above = scope && threshold ? compareWithLimit(options.commitment, threshold, scope) : null;
    if (!authority.approval) {
      if (!scope) {
        steps.approval = step('unknown', 'Whether an approval was required depends on the grant, which was not verified.');
      } else if (!threshold) {
        steps.approval = step('not_applicable', 'The grant sets no approval threshold and the record carries no approval.');
      } else if (above === 'within') {
        steps.approval = step('not_applicable', 'The commitment is at or below requires_approval_above; no approval is required.');
      } else if (above === 'above') {
        steps.approval = step(
          'fail',
          `The commitment exceeds requires_approval_above ${threshold.amount} ${threshold.currency} and the record carries no approval.`
        );
      } else {
        steps.approval = step('unknown', 'The grant sets an approval threshold and the commitment\'s value could not be compared with it.');
      }
    } else if (!(IMPLEMENTED_APPROVAL_SOURCES as readonly string[]).includes(authority.approval.source_type)) {
      steps.approval = step('unknown', `Approval source_type "${authority.approval.source_type}" is not implemented by this verifier.`);
    } else if (!options.approval) {
      steps.approval = step('unknown', 'The approval was not supplied; the record only references it.');
    } else {
      const a = options.approval as ApprovalEvent;
      const reasons: string[] = [];
      const parts: StepResult[] = [];
      const must = (ok: boolean, why: string) => {
        parts.push(ok ? 'pass' : 'fail');
        if (!ok) reasons.push(why);
      };
      must(a.type === APPROVAL_EVENT_TYPE, `Approval type must be ${APPROVAL_EVENT_TYPE}.`);
      must(stripPrefix(computeArtifactHash(a)) === stripPrefix(authority.approval.event_hash), 'event_hash in the record does not match the approval presented.');
      must(stripPrefix(a.agreement_hash) === agreementHash, 'The approval binds a different agreement_hash.');
      must(
        !!a.grant_ref && stripPrefix(a.grant_ref.grant_hash) === stripPrefix(grantRef.grant_hash) && a.grant_ref.source_type === grantRef.source_type,
        'The approval does not reference the grant the record acts under.'
      );
      must(a.decision === 'approved', `The approval's decision is "${a.decision}", not "approved".`);
      must(!!a.presented && isHash(a.presented.summary_hash), 'The approval does not record what was presented to the approver (presented.summary_hash, §6.2).');

      // Signature, under a principal key that is not the agent's.
      if (!credential) {
        parts.push('unknown');
        reasons.push('The approval\'s signing key cannot be tied to the principal without a verified grant.');
      } else {
        const owned = await principalKeyStep(
          credential.principal.identifier, a.signature?.public_key_ref ?? '', credential.agent.public_key_ref,
          options.keyOwnership, 'Approval', reasons
        );
        parts.push(owned);
        parts.push(owned === 'fail' ? 'fail' : await signatureStep(signingInput(a), a.signature, options.keyResolver, 'Approval signature', reasons));
      }

      // Times against the window (§9.4). An approval binds agreement_hash, so
      // it cannot predate the record; it is checked against the window's end.
      const approvedAt = Date.parse(a.approved_at);
      const expiresAt = a.expires_at === undefined ? null : Date.parse(a.expires_at);
      if (Number.isNaN(approvedAt) || (expiresAt !== null && Number.isNaN(expiresAt))) {
        parts.push('fail');
        reasons.push('approved_at or expires_at is not a valid timestamp.');
      } else {
        if (expiresAt !== null && expiresAt <= approvedAt) {
          parts.push('fail');
          reasons.push('The approval expires at or before the time it was given.');
        }
        if (approvedAt > endMs + marginMs) {
          parts.push('fail');
          reasons.push(`The approval is dated ${iso(approvedAt)}, after the commitment window ends at ${iso(endMs)}.`);
        } else if (Math.abs(approvedAt - endMs) <= marginMs) {
          parts.push('unknown');
          reasons.push('The approval\'s time is within the ambiguity margin of the end of the commitment window.');
        } else parts.push('pass');

        if (expiresAt === null) {
          warnings.push('The approval carries no expires_at. Short-lived approvals are the reference default (§6.1).');
        } else if (expiresAt < startMs - marginMs) {
          parts.push('fail');
          reasons.push(`The approval expired at ${iso(expiresAt)}, before the commitment window starts.`);
        } else if (expiresAt <= endMs + marginMs) {
          parts.push('unknown');
          reasons.push(
            `The approval expired at ${iso(expiresAt)}, inside the commitment window ${iso(startMs)} to ${iso(endMs)}. ` +
              'Whether the commitment preceded expiry cannot be established. Approved records need prompt anchoring (§9.5).'
          );
        } else parts.push('pass');
      }

      if (a.approved_by?.method && ['sms', 'email'].includes(a.approved_by.method)) {
        warnings.push(`The approval was given by ${a.approved_by.method}, which is weaker evidence than a phishing-resistant authenticator.`);
      }
      warnings.push('The channel an approval travelled over is a claim in the approval; this verifier checks the signing key, not the channel.');
      comprehensionAttested = a.comprehension?.attested === true;
      steps.approval = step(worst(...parts), ...reasons);
    }
  }

  // ── Step 8. Commitment to the authority object ─────────────────────────────
  {
    const reasons: string[] = [];
    const parts: StepResult[] = [];
    if (typeof anchorCommitment === 'string') {
      const match = stripPrefix(anchorCommitment) === stripPrefix(authorityCommitment);
      parts.push(match ? 'pass' : 'fail');
      if (!match) reasons.push('The anchor\'s authority_commitment does not match the authority object in the record.');
    }
    if (settlementFound) {
      // The settlement was located by a nonce this verifier derived from the
      // record's own authority object, so finding it is the match.
      parts.push('pass');
    }
    if (parts.length === 0) {
      parts.push('unknown');
      reasons.push(
        anchorCommitment === null
          ? 'The anchor carries agreement_hash only, with no authority_commitment, and no binding commitment was found. ' +
              'The authority object could have been replaced after the fact.'
          : 'No anchor or binding commitment to the authority object was found. The authority object could have been replaced after the fact.'
      );
    }
    steps.authority_commitment = step(worst(...parts), ...reasons);
  }

  return finish(undefined, { window: resolved.window, retroactiveRevocation, comprehensionAttested });
}
