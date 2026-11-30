import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { canonicalize, computeAgreementHash } from '../src/verifier.js';
import type { AcceptanceRecord, AnchorProvider } from '../src/verifier.js';
import { computePrincipalCommitment, signingInput } from '../src/authority.js';
import type { RevocationList } from '../src/authority.js';
import {
  verifyLevel1A,
  checkAttenuation,
  validateAcceptTermsScope,
  computeArtifactHash,
  computeAuthorityObjectCommitment,
  computeX402Nonce,
  termsDocumentMatches,
  NO_AUTHORITY_COMMITMENT,
} from '../src/level1a.js';
import type { AcceptTermsScope, Level1AOptions, X402SettlementProvider } from '../src/level1a.js';

// ─── Fixtures ────────────────────────────────────────────────────────────────

const PRINCIPAL_DID = 'did:web:acme.example';
const PRINCIPAL_KEY = `${PRINCIPAL_DID}#key-1`;
const AGENT_KEY = `${PRINCIPAL_DID}#agent-key-3`;
const ATTACKER_KEY = 'did:web:attacker.example#key-1';
const REVOCATION_URL = 'https://acme.example/.well-known/delegations/revoked.json';
const SELLER = 'supplier.example';
const VOCAB = 'consenti/clauses/test/v0.1';

const ACCEPTED = '2026-11-15T12:00:00Z';
const ANCHORED = '2026-11-15T12:00:30Z';
const NOW = '2026-11-15T12:05:00Z';

type KeyPair = { publicKey: CryptoKey; privateKey: CryptoKey };
const gen = (): Promise<KeyPair> =>
  webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as Promise<KeyPair>;
const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

async function sign(key: CryptoKey, input: string): Promise<string> {
  return b64url(
    new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(input)))
  );
}
async function signDoc<T extends object>(doc: T, key: CryptoKey, ref: string, algorithm = 'ES256'): Promise<T & { signature: any }> {
  const body = { ...(doc as any) };
  delete body.signature;
  return { ...body, signature: { algorithm, public_key_ref: ref, value: await sign(key, signingInput(body)) } };
}

let principal: KeyPair, agent: KeyPair, attacker: KeyPair;
const keys = new Map<string, CryptoKey>();
const keyResolver = async (ref: string) => keys.get(ref) ?? null;

async function setup() {
  if (principal) return;
  [principal, agent, attacker] = await Promise.all([gen(), gen(), gen()]);
  keys.set(PRINCIPAL_KEY, principal.publicKey);
  keys.set(AGENT_KEY, agent.publicKey);
  keys.set(ATTACKER_KEY, attacker.publicKey);
}

const baseScope = (over: Partial<AcceptTermsScope> = {}): AcceptTermsScope => ({
  type: 'accept_terms',
  counterparties: [SELLER],
  terms_classes: ['*'],
  max_value: { amount: '100.00', currency: 'USD' },
  ...over,
});

async function makeGrant(over: Record<string, any> = {}, signer?: { key: CryptoKey; ref: string; algorithm?: string }) {
  const identifier = { type: 'did', value: PRINCIPAL_DID };
  const body = {
    type: 'consenti/delegation/v0.2',
    delegation_id: 'dlg_test01',
    principal: { identifier, commitment: computePrincipalCommitment(identifier) },
    agent: { identifier: { type: 'did', value: `${PRINCIPAL_DID}:agents:procurebot` }, public_key_ref: AGENT_KEY },
    scope: baseScope(),
    issued_at: '2026-11-01T00:00:00Z',
    expires_at: '2026-12-31T23:59:59Z',
    revocation: { check_url: REVOCATION_URL },
    ...over,
  };
  const s = signer ?? { key: principal.privateKey, ref: PRINCIPAL_KEY };
  return signDoc(body, s.key, s.ref, s.algorithm);
}

/** Builds a signed record. `authority` is attached after signing, as §12 orders it. */
async function makeRecord(grant: any, opts: { status?: string; approval?: any; acceptedAt?: string; signKey?: CryptoKey; excluded?: string[] } = {}) {
  const record: any = {
    protocol_version: 'consenti/v0.1',
    agreement_id: '01JDXK7P8QRSTUVWXYZ0123456',
    created_at: opts.acceptedAt ?? ACCEPTED,
    publisher: { identifier: { type: 'domain', value: SELLER } },
    acceptor: { acceptor_type: 'agent', identifier: grant.agent.identifier, accepted_at: opts.acceptedAt ?? ACCEPTED },
    terms_ref: { terms_hash: 'sha256:' + 'ab'.repeat(32), terms_url: `https://${SELLER}/.well-known/agreements/tos.json` },
    acceptance_method: 'agent_protocol',
    anchoring: null,
    signatures: null,
    canonicalization: { method: 'RFC8785', hash_algorithm: 'SHA-256', excluded_fields: opts.excluded ?? ['anchoring', 'signatures', 'authority'] },
  };
  const hash = computeAgreementHash(record);
  record.signatures = [{
    signer: 'acceptor', algorithm: 'ES256', public_key_ref: AGENT_KEY,
    signature: await sign(opts.signKey ?? agent.privateKey, hash), signed_at: ACCEPTED,
  }];
  record.authority = {
    status: opts.status ?? 'granted_only',
    grant: { source_type: 'consenti_native', ref: 'https://acme.example/.well-known/grants/procurebot.json', grant_hash: computeArtifactHash(grant), composite_with: null },
  };
  return record as AcceptanceRecord;
}

async function makeApproval(record: AcceptanceRecord, grant: any, over: Record<string, any> = {}, signer?: { key: CryptoKey; ref: string }) {
  const body = {
    type: 'consenti/approval/v0.3',
    approval_id: 'apv_test01',
    grant_ref: { source_type: 'consenti_native', grant_hash: computeArtifactHash(grant) },
    agreement_hash: 'sha256:' + computeAgreementHash(record),
    decision: 'approved',
    approved_by: { commitment: 'sha256:' + '9c'.repeat(32), method: 'webauthn', channel: 'principal_device' },
    presented: { summary_hash: 'sha256:' + '1a'.repeat(32), disclosed_clause_paths: ['clauses.value'] },
    approved_at: '2026-11-15T12:00:10Z',
    expires_at: '2026-11-15T12:15:10Z',
    ...over,
  };
  const s = signer ?? { key: principal.privateKey, ref: PRINCIPAL_KEY };
  return signDoc(body, s.key, s.ref);
}

function attachApproval(record: AcceptanceRecord, approval: any): void {
  const a = record.authority as any;
  a.status = 'authorized';
  a.approval = { source_type: 'consenti_approval', ref: 'https://acme.example/approvals/apv_test01.json', event_hash: computeArtifactHash(approval) };
}

async function revocationList(revoked: Array<{ revoked_at: string; effective?: string }> = [], updatedAt = NOW, signed = true): Promise<RevocationList> {
  const body: any = {
    protocol_version: 'consenti/authorization/v0.2',
    updated_at: updatedAt,
    revoked: revoked.map((r) => ({ delegation_id: 'dlg_test01', revoked_at: r.revoked_at, effective: r.effective ?? 'prospective' })),
  };
  return signed ? signDoc(body, principal.privateKey, PRINCIPAL_KEY) : body;
}

/** An anchor that carries authority_commitment, as core §8 specifies. */
function anchorFor(record: AcceptanceRecord, opts: { at?: string; withAuthority?: boolean; authority?: unknown } = {}): AnchorProvider {
  const hash = computeAgreementHash(record);
  // Computed now: an anchor fixes the authority object as it stood when anchored.
  const commitment = computeAuthorityObjectCommitment(opts.authority ?? record.authority);
  return {
    name: 'test-anchor',
    resolve: async (h) =>
      h === hash
        ? {
            agreement_hash: hash,
            anchored_at: opts.at ?? ANCHORED,
            transaction_ref: '0xanchor',
            ...(opts.withAuthority === false ? {} : { authority_commitment: commitment }),
          }
        : null,
  };
}

async function options(record: AcceptanceRecord, grant: any, over: Partial<Level1AOptions> = {}): Promise<Level1AOptions> {
  const list = await revocationList();
  return {
    grant,
    commitment: { value: { amount: '60.00', currency: 'USD' } },
    keyResolver,
    fetchRevocationList: async () => list,
    anchorProvider: anchorFor(record),
    now: () => new Date(NOW),
    ...over,
  };
}

// ─── The happy paths ─────────────────────────────────────────────────────────

test('1A: granted_only record with an anchored authority commitment is valid', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.result, 'valid', JSON.stringify(r.steps, null, 1));
  assert.equal(r.status, 'granted_only');
  assert.equal(r.steps.approval.result, 'not_applicable');
  assert.equal(r.window?.endSource, 'anchor');
  for (const name of ['grant', 'window', 'validity', 'revocation', 'signature_binding', 'scope', 'authority_commitment'] as const) {
    assert.equal(r.steps[name].result, 'pass', name);
  }
});

test('1A: authorized record with a principal approval is valid, and comprehension is not inferred', async () => {
  await setup();
  const grant = await makeGrant({ scope: baseScope({ requires_approval_above: { amount: '50.00', currency: 'USD' } }) });
  const record = await makeRecord(grant);
  const approval = await makeApproval(record, grant);
  attachApproval(record, approval);
  const r = await verifyLevel1A(record, await options(record, grant, { approval }));
  assert.equal(r.result, 'valid', JSON.stringify(r.steps, null, 1));
  assert.equal(r.steps.approval.result, 'pass');
  assert.equal(r.comprehensionAttested, false);
});

test('1A: an x402 settlement supplies both the trusted time and the authority commitment', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const salt = b64url(new Uint8Array(16).fill(7));
  const nonce = computeX402Nonce(computeAgreementHash(record), computeAuthorityObjectCommitment(record.authority), salt, 0);
  const settlements: X402SettlementProvider = {
    name: 'test-chain',
    resolve: async (n) => (n === nonce ? { settled_at: ANCHORED, transaction_ref: '0xsettle' } : null),
  };
  const r = await verifyLevel1A(record, await options(record, grant, { anchorProvider: undefined, x402: { nonce_salt: salt, payment_seq: 0, settlements } }));
  assert.equal(r.result, 'valid', JSON.stringify(r.steps, null, 1));
  assert.equal(r.window?.endSource, 'x402_settlement');

  // Replace the authority object after settlement: the nonce no longer matches.
  (record.authority as any).status = 'authorized';
  const swapped = await verifyLevel1A(record, await options(record, grant, { anchorProvider: undefined, x402: { nonce_salt: salt, payment_seq: 0, settlements } }));
  assert.notEqual(swapped.result, 'valid');
  assert.notEqual(swapped.steps.authority_commitment.result, 'pass');
});

// ─── Step 8: the authority object must be committed ──────────────────────────

test('1A step 8: without any commitment to the authority object the result is unknown, never valid', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const none = await verifyLevel1A(record, await options(record, grant, { anchorProvider: undefined }));
  assert.equal(none.result, 'unknown');
  assert.equal(none.steps.authority_commitment.result, 'unknown');
  assert.equal(none.window?.endSource, 'verification_time');

  const hashOnly = await verifyLevel1A(record, await options(record, grant, { anchorProvider: anchorFor(record, { withAuthority: false }) }));
  assert.equal(hashOnly.result, 'unknown');
  assert.match(hashOnly.steps.authority_commitment.reasons[0], /agreement_hash only/);
});

test('1A step 8: an authority object swapped after anchoring fails', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const anchor = anchorFor(record);
  const wider = await makeGrant({ delegation_id: 'dlg_test01', scope: baseScope({ max_value: { amount: '1000000.00', currency: 'USD' } }) });
  (record.authority as any).grant.grant_hash = computeArtifactHash(wider);
  const r = await verifyLevel1A(record, await options(record, wider, { anchorProvider: anchor }));
  assert.equal(r.steps.grant.result, 'pass');
  assert.equal(r.steps.authority_commitment.result, 'fail');
  assert.equal(r.result, 'invalid');
});

// ─── Step 1: the grant ───────────────────────────────────────────────────────

test('1A step 1: a grant that is not the one the record committed to fails', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const other = await makeGrant({ delegation_id: 'dlg_other' });
  const r = await verifyLevel1A(record, await options(record, other));
  assert.equal(r.steps.grant.result, 'fail');
  assert.equal(r.result, 'invalid');
});

test('1A step 1: a grant signed by someone other than the principal fails', async () => {
  await setup();
  const grant = await makeGrant({}, { key: attacker.privateKey, ref: ATTACKER_KEY });
  const record = await makeRecord(grant);
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.steps.grant.result, 'fail');
});

test('1A step 1: an agent cannot sign its own grant, even with a key in the principal DID document', async () => {
  await setup();
  const grant = await makeGrant({ scope: baseScope({ max_value: { amount: '999999.00', currency: 'USD' } }) }, { key: agent.privateKey, ref: AGENT_KEY });
  const record = await makeRecord(grant);
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.steps.grant.result, 'fail');
  assert.match(r.steps.grant.reasons.join(' '), /agent's own key/);
  assert.equal(r.result, 'invalid');
});

test('1A step 1: unimplemented sources, algorithms and missing grants are unknown, not valid and not invalid', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const missing = await verifyLevel1A(record, await options(record, undefined));
  assert.equal(missing.steps.grant.result, 'unknown');
  assert.equal(missing.result, 'unknown');

  (record.authority as any).grant.source_type = 'w3c_vc';
  const vc = await verifyLevel1A(record, await options(record, grant, { anchorProvider: anchorFor(record) }));
  assert.equal(vc.steps.grant.result, 'unknown');
  assert.equal(vc.result, 'unknown');

  const eddsa = await makeGrant({}, { key: principal.privateKey, ref: PRINCIPAL_KEY, algorithm: 'EdDSA' });
  const rec2 = await makeRecord(eddsa);
  const r = await verifyLevel1A(rec2, await options(rec2, eddsa));
  assert.equal(r.steps.grant.result, 'unknown');
});

// ─── Steps 2 to 4: time ──────────────────────────────────────────────────────

test('1A step 2: a record asserting a time after its own anchor fails', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant, { acceptedAt: '2026-11-15T12:03:00Z' });
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.steps.window.result, 'fail');
  assert.equal(r.result, 'invalid');
});

test('1A step 3: expiry before the window fails; expiry inside it is unknown; issuance after it fails', async () => {
  await setup();
  const expired = await makeGrant({ expires_at: '2026-11-10T00:00:00Z' });
  let record = await makeRecord(expired);
  assert.equal((await verifyLevel1A(record, await options(record, expired))).steps.validity.result, 'fail');

  // No trusted time, checked a year on: the expiry now sits inside the window.
  const grant = await makeGrant();
  record = await makeRecord(grant);
  const later = await verifyLevel1A(record, await options(record, grant, { anchorProvider: undefined, now: () => new Date('2027-11-15T12:00:00Z') }));
  assert.equal(later.steps.validity.result, 'unknown');
  assert.notEqual(later.result, 'valid');

  // The same record with an anchor does not degrade.
  const anchored = await verifyLevel1A(record, await options(record, grant, {
    now: () => new Date('2027-11-15T12:00:00Z'),
    fetchRevocationList: async () => revocationList([], '2027-11-15T12:00:00Z'),
  }));
  assert.equal(anchored.result, 'valid', JSON.stringify(anchored.steps, null, 1));

  const future = await makeGrant({ issued_at: '2026-11-20T00:00:00Z' });
  record = await makeRecord(future);
  assert.equal((await verifyLevel1A(record, await options(record, future))).steps.validity.result, 'fail');
});

test('1A step 4: revocation before the window fails, inside it is unknown, after it passes', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const run = async (revokedAt: string) =>
    verifyLevel1A(record, await options(record, grant, { fetchRevocationList: async () => revocationList([{ revoked_at: revokedAt }]) }));
  assert.equal((await run('2026-11-15T11:00:00Z')).steps.revocation.result, 'fail');
  assert.equal((await run('2026-11-15T12:00:15Z')).steps.revocation.result, 'unknown');
  assert.equal((await run('2026-11-15T12:02:00Z')).steps.revocation.result, 'pass');
});

test('1A step 4: backdating into the life of a revoked grant cannot produce valid', async () => {
  await setup();
  // Revoked at 12:00:20. The agent commits afterwards and asserts 12:00:00.
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const r = await verifyLevel1A(record, await options(record, grant, { fetchRevocationList: async () => revocationList([{ revoked_at: '2026-11-15T12:00:20Z' }]) }));
  assert.equal(r.steps.revocation.result, 'unknown');
  assert.notEqual(r.result, 'valid');
});

test('1A step 4: an unsigned, stale or unfetchable revocation list is unknown', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const unsigned = await revocationList([], NOW, false);
  assert.equal((await verifyLevel1A(record, await options(record, grant, { fetchRevocationList: async () => unsigned }))).steps.revocation.result, 'unknown');
  const stale = await revocationList([], '2026-11-15T11:00:00Z');
  assert.equal((await verifyLevel1A(record, await options(record, grant, { fetchRevocationList: async () => stale }))).steps.revocation.result, 'unknown');
  assert.equal((await verifyLevel1A(record, await options(record, grant, { fetchRevocationList: undefined }))).steps.revocation.result, 'unknown');
  assert.equal((await verifyLevel1A(record, await options(record, grant, { fetchRevocationList: async () => null }))).steps.revocation.result, 'unknown');
});

test('1A step 4: a retroactive revocation is surfaced', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const r = await verifyLevel1A(record, await options(record, grant, {
    fetchRevocationList: async () => revocationList([{ revoked_at: '2026-11-15T11:00:00Z', effective: 'retroactive' }]),
  }));
  assert.equal(r.retroactiveRevocation, true);
  assert.equal(r.result, 'invalid');
});

// ─── Step 5: signature binding ───────────────────────────────────────────────

test('1A step 5: a record signed by a key other than the one the grant names fails', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant, { signKey: attacker.privateKey });
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.steps.signature_binding.result, 'fail');

  const other = await makeRecord(grant);
  (other.acceptor as any).identifier = { type: 'did', value: 'did:web:someone-else.example' };
  const r2 = await verifyLevel1A(other, await options(other, grant));
  assert.equal(r2.steps.signature_binding.result, 'fail');
});

// ─── Step 6: scope ───────────────────────────────────────────────────────────

test('1A step 6: value above max_value fails; value not supplied is unknown', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  const over = await verifyLevel1A(record, await options(record, grant, { commitment: { value: { amount: '100.01', currency: 'USD' } } }));
  assert.equal(over.steps.scope.result, 'fail');
  const exact = await verifyLevel1A(record, await options(record, grant, { commitment: { value: { amount: '100', currency: 'USD' } } }));
  assert.equal(exact.steps.scope.result, 'pass');
  const absent = await verifyLevel1A(record, await options(record, grant, { commitment: undefined }));
  assert.equal(absent.steps.scope.result, 'unknown');
  assert.equal(absent.result, 'unknown');
});

test('1A step 6: an asset amount is compared only through the grant\'s declared valuation', async () => {
  await setup();
  const ASSET = 'eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  const priced = await makeGrant({ scope: baseScope({ asset_valuation: [{ asset: ASSET, currency: 'USD', rate: '1' }] }) });
  let record = await makeRecord(priced);
  assert.equal((await verifyLevel1A(record, await options(record, priced, { commitment: { value: { asset: ASSET, amount: '60' } } }))).steps.scope.result, 'pass');
  assert.equal((await verifyLevel1A(record, await options(record, priced, { commitment: { value: { asset: ASSET, amount: '100.5' } } }))).steps.scope.result, 'fail');

  const unpriced = await makeGrant();
  record = await makeRecord(unpriced);
  const r = await verifyLevel1A(record, await options(record, unpriced, { commitment: { value: { asset: ASSET, amount: '60' } } }));
  assert.equal(r.steps.scope.result, 'unknown');
  assert.equal((await verifyLevel1A(record, await options(record, unpriced, { commitment: { value: { amount: '60', currency: 'EUR' } } }))).steps.scope.result, 'unknown');
});

test('1A step 6: a counterparty the grant does not list fails', async () => {
  await setup();
  const grant = await makeGrant({ scope: baseScope({ counterparties: ['someone-else.example'] }) });
  const record = await makeRecord(grant);
  assert.equal((await verifyLevel1A(record, await options(record, grant))).steps.scope.result, 'fail');
});

test('1A step 6: class and clause limits are unknown without a recognized vocabulary, and enforced with one', async () => {
  await setup();
  const grant = await makeGrant({ scope: baseScope({ vocabulary: VOCAB, terms_classes: ['purchase'], prohibited_clauses: ['auto_renew'] }) });
  const record = await makeRecord(grant);
  const value = { amount: '60.00', currency: 'USD' };
  const vocabularies = { [VOCAB]: { terms_classes: ['purchase', 'data_access'], clauses: ['auto_renew', 'arbitration_waiver'] } };

  const unrecognized = await verifyLevel1A(record, await options(record, grant, { commitment: { value, vocabulary: VOCAB, terms_classes: ['purchase'], clauses: [] } }));
  assert.equal(unrecognized.steps.scope.result, 'unknown');

  const ok = await verifyLevel1A(record, await options(record, grant, { vocabularies, commitment: { value, vocabulary: VOCAB, terms_classes: ['purchase'], clauses: ['arbitration_waiver'] } }));
  assert.equal(ok.steps.scope.result, 'pass');

  const prohibited = await verifyLevel1A(record, await options(record, grant, { vocabularies, commitment: { value, vocabulary: VOCAB, terms_classes: ['purchase'], clauses: ['auto_renew'] } }));
  assert.equal(prohibited.steps.scope.result, 'fail');

  const wrongClass = await verifyLevel1A(record, await options(record, grant, { vocabularies, commitment: { value, vocabulary: VOCAB, terms_classes: ['data_access'], clauses: [] } }));
  assert.equal(wrongClass.steps.scope.result, 'fail');

  const drift = await verifyLevel1A(record, await options(record, grant, { vocabularies, commitment: { value, vocabulary: 'consenti/clauses/test/v0.2', terms_classes: ['purchase'], clauses: [] } }));
  assert.equal(drift.steps.scope.result, 'unknown');

  const unclassified = await verifyLevel1A(record, await options(record, grant, { vocabularies, commitment: { value, vocabulary: VOCAB, terms_classes: ['purchase'] } }));
  assert.equal(unclassified.steps.scope.result, 'unknown');
});

// ─── Step 7: approval ────────────────────────────────────────────────────────

const thresholdGrant = () => makeGrant({ scope: baseScope({ requires_approval_above: { amount: '50.00', currency: 'USD' } }) });

test('1A step 7: above the threshold with no approval fails; below it none is required', async () => {
  await setup();
  const grant = await thresholdGrant();
  const record = await makeRecord(grant);
  const above = await verifyLevel1A(record, await options(record, grant));
  assert.equal(above.steps.approval.result, 'fail');
  assert.equal(above.result, 'invalid');
  const below = await verifyLevel1A(record, await options(record, grant, { commitment: { value: { amount: '50.00', currency: 'USD' } } }));
  assert.equal(below.steps.approval.result, 'not_applicable');
  assert.equal(below.result, 'valid');
});

test('1A step 7: an approval the agent signed itself fails', async () => {
  await setup();
  const grant = await thresholdGrant();
  const record = await makeRecord(grant);
  const approval = await makeApproval(record, grant, {}, { key: agent.privateKey, ref: AGENT_KEY });
  attachApproval(record, approval);
  const r = await verifyLevel1A(record, await options(record, grant, { approval }));
  assert.equal(r.steps.approval.result, 'fail');
  assert.match(r.steps.approval.reasons.join(' '), /agent's own key/);
});

test('1A step 7: an approval for another agreement, another grant, a denial, or with nothing presented fails', async () => {
  await setup();
  const grant = await thresholdGrant();
  for (const over of [
    { agreement_hash: 'sha256:' + 'ee'.repeat(32) },
    { grant_ref: { source_type: 'consenti_native', grant_hash: 'sha256:' + 'dd'.repeat(32) } },
    { decision: 'denied' },
    { presented: null },
  ]) {
    const record = await makeRecord(grant);
    const approval = await makeApproval(record, grant, over);
    attachApproval(record, approval);
    const r = await verifyLevel1A(record, await options(record, grant, { approval }));
    assert.equal(r.steps.approval.result, 'fail', JSON.stringify(over));
  }
});

test('1A step 7: an approval swapped for a different one fails on event_hash', async () => {
  await setup();
  const grant = await thresholdGrant();
  const record = await makeRecord(grant);
  const approval = await makeApproval(record, grant);
  attachApproval(record, approval);
  const other = await makeApproval(record, grant, { approval_id: 'apv_other' });
  const r = await verifyLevel1A(record, await options(record, grant, { approval: other }));
  assert.equal(r.steps.approval.result, 'fail');
});

test('1A step 7: approval times against the window', async () => {
  await setup();
  const grant = await thresholdGrant();
  const run = async (over: Record<string, any>, opts: Partial<Level1AOptions> = {}) => {
    const record = await makeRecord(grant);
    const approval = await makeApproval(record, grant, over);
    attachApproval(record, approval);
    return verifyLevel1A(record, await options(record, grant, { approval, ...opts }));
  };
  // Dated after the anchor that commits to it.
  assert.equal((await run({ approved_at: '2026-11-15T12:01:00Z', expires_at: '2026-11-15T12:16:00Z' })).steps.approval.result, 'fail');
  // Expired inside the window: the order cannot be established.
  assert.equal((await run({ expires_at: '2026-11-15T12:00:20Z' })).steps.approval.result, 'unknown');
  // Expired before the record asserts it was accepted.
  assert.equal((await run({ approved_at: '2026-11-15T11:00:00Z', expires_at: '2026-11-15T11:15:00Z' })).steps.approval.result, 'fail');
  // No trusted time, checked after the fifteen minutes: approved records degrade fastest (§9.5).
  const record = await makeRecord(grant);
  const approval = await makeApproval(record, grant);
  attachApproval(record, approval);
  const late = await verifyLevel1A(record, await options(record, grant, {
    approval, anchorProvider: undefined, now: () => new Date('2026-11-15T13:00:00Z'),
    fetchRevocationList: async () => revocationList([], '2026-11-15T13:00:00Z'),
  }));
  assert.equal(late.steps.approval.result, 'unknown');
});

test('1A step 7: a referenced approval that is not supplied is unknown', async () => {
  await setup();
  const grant = await thresholdGrant();
  const record = await makeRecord(grant);
  const approval = await makeApproval(record, grant);
  attachApproval(record, approval);
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.steps.approval.result, 'unknown');
  assert.equal(r.result, 'unknown');
});

// ─── Status and structure ────────────────────────────────────────────────────

test('1A: a record asserting no authority is not_asserted, not invalid', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  delete (record as any).authority;
  assert.equal((await verifyLevel1A(record, { keyResolver })).result, 'not_asserted');
  (record as any).authority = { status: 'unauthorized' };
  assert.equal((await verifyLevel1A(record, { keyResolver })).result, 'not_asserted');
  (record as any).authority = { status: 'unauthorized', grant: { source_type: 'consenti_native', grant_hash: 'sha256:' + 'aa'.repeat(32) } };
  assert.equal((await verifyLevel1A(record, { keyResolver })).result, 'invalid');
});

test('1A: authority not excluded from agreement_hash is rejected', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant, { excluded: ['anchoring', 'signatures'] });
  const r = await verifyLevel1A(record, await options(record, grant));
  assert.equal(r.result, 'invalid');
  assert.match(r.malformed.join(' '), /excluded_fields/);
});

test('1A: exceeded_scope and inconsistent status are invalid', async () => {
  await setup();
  const grant = await makeGrant();
  const record = await makeRecord(grant, { status: 'exceeded_scope' });
  assert.equal((await verifyLevel1A(record, await options(record, grant))).result, 'invalid');
  const noApproval = await makeRecord(grant, { status: 'authorized' });
  assert.equal((await verifyLevel1A(noApproval, await options(noApproval, grant))).result, 'invalid');
});

test('1A: a v0.2 authority object and scope are read as consenti_native', async () => {
  await setup();
  const grant = await makeGrant({ scope: { actions: ['*'], counterparties: ['*'], max_value: { amount: '100.00', currency: 'USD' } } });
  const record = await makeRecord(grant);
  (record as any).authority = { status: 'delegated_only', delegation: { delegation_id: 'dlg_test01', credential_hash: computeArtifactHash(grant) } };
  const r = await verifyLevel1A(record, await options(record, grant, { anchorProvider: anchorFor(record) }));
  assert.equal(r.status, 'granted_only');
  assert.equal(r.result, 'valid', JSON.stringify(r.steps, null, 1));
});

// ─── Helpers ─────────────────────────────────────────────────────────────────

test('computeX402Nonce follows binding §6 byte for byte', () => {
  const agreement = 'sha256:' + '11'.repeat(32);
  const authority = 'sha256:' + '22'.repeat(32);
  const saltBytes = Buffer.alloc(16, 3);
  const seq = Buffer.alloc(8);
  seq.writeBigUInt64BE(5n);
  const expected =
    '0x' +
    createHash('sha256')
      .update(Buffer.concat([Buffer.from('consenti/x402-binding/v0.2', 'utf8'), Buffer.alloc(32, 0x11), Buffer.alloc(32, 0x22), saltBytes, seq]))
      .digest('hex');
  assert.equal(computeX402Nonce(agreement, authority, saltBytes.toString('base64url'), 5), expected);
  // A record with no authority object uses 32 zero bytes.
  assert.equal(
    computeX402Nonce(agreement, null, saltBytes.toString('base64url'), 5),
    computeX402Nonce(agreement, NO_AUTHORITY_COMMITMENT, saltBytes.toString('base64url'), 5)
  );
  assert.notEqual(computeX402Nonce(agreement, null, saltBytes.toString('base64url'), 5), expected);
  assert.throws(() => computeX402Nonce(agreement, authority, Buffer.alloc(8).toString('base64url'), 0), /nonce_salt/);
});

test('checkAttenuation: a derived scope may only narrow', () => {
  const parent = baseScope({
    vocabulary: VOCAB, terms_classes: ['purchase', 'data_access'], prohibited_clauses: ['auto_renew'],
    aggregate_cap: { amount: '1000.00', currency: 'USD', period: 'P30D' },
    requires_approval_above: { amount: '50.00', currency: 'USD' },
    asset_valuation: [{ asset: 'eip155:1/erc20:0xabc', currency: 'USD', rate: '1' }],
  });
  const narrower = baseScope({
    vocabulary: VOCAB, terms_classes: ['purchase'], prohibited_clauses: ['auto_renew', 'arbitration_waiver'],
    max_value: { amount: '40.00', currency: 'USD' },
    aggregate_cap: { amount: '500.00', currency: 'USD', period: 'P7D' },
    requires_approval_above: { amount: '20.00', currency: 'USD' },
  });
  assert.deepEqual(checkAttenuation(narrower, parent).violations, []);

  const wider = baseScope({
    vocabulary: VOCAB, counterparties: ['*'], terms_classes: ['purchase', 'licence'], prohibited_clauses: [],
    max_value: { amount: '500.00', currency: 'USD' },
    aggregate_cap: { amount: '1000.00', currency: 'USD', period: 'P90D' },
    asset_valuation: [{ asset: 'eip155:1/erc20:0xabc', currency: 'USD', rate: '2' }],
  });
  const v = checkAttenuation(wider, parent).violations.join(' | ');
  for (const expected of [/counterparties/, /terms_classes adds licence/, /max_value/, /period is longer/, /drops auto_renew/, /requires_approval_above is present in the parent/, /revalues/]) {
    assert.match(v, expected);
  }
  assert.match(checkAttenuation(baseScope({ vocabulary: 'other' }), parent).violations.join(' '), /vocabulary/);
});

test('validateAcceptTermsScope: unbounded is explicit, never by omission', () => {
  assert.deepEqual(validateAcceptTermsScope(baseScope()), []);
  assert.ok(validateAcceptTermsScope({ ...baseScope(), counterparties: [] }).length > 0);
  assert.ok(validateAcceptTermsScope({ ...baseScope(), terms_classes: ['purchase'] }).some((e) => /vocabulary/.test(e)));
  assert.ok(validateAcceptTermsScope({ ...baseScope(), max_value: { amount: 100, currency: 'USD' } }).length > 0);
});

test('termsDocumentMatches hashes the bytes received', async () => {
  await setup();
  const text = canonicalize({ title: 'Terms', pricing: { amount: '60.00', currency: 'USD' } });
  const grant = await makeGrant();
  const record = await makeRecord(grant);
  (record.terms_ref as any).terms_hash = 'sha256:' + createHash('sha256').update(text).digest('hex');
  assert.equal(termsDocumentMatches(record, text), true);
  assert.equal(termsDocumentMatches(record, text + ' '), false);
});
