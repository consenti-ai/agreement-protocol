import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  LCP_INTEROP_ID,
  atrHashToTermsHash,
  termsHashToAtrHash,
  sameTermsDocument,
  readLegalContext,
  checkLcpTerms,
  lcpProvenance,
  legalContextFromTermsEntry,
  checkX402TermsConsistency,
} from '../src/lcp.js';
import { termsDocumentMatches } from '../src/level1a.js';
import { computeAgreementHash } from '../src/verifier.js';
import type { AcceptanceRecord } from '../src/verifier.js';

// ─── Fixtures ────────────────────────────────────────────────────────────────

const TERMS = 'Hello World!';
const HEX = createHash('sha256').update(TERMS).digest('hex');
const ATR = '0x' + HEX;
const TH = 'sha256:' + HEX;
const OTHER_HEX = createHash('sha256').update('different terms').digest('hex');
const DISCOVERY = 'https://seller.example/.well-known/legal-context.json';
const TERMS_URL = 'https://seller.example/legal/api-terms-v3.md';

// ─── §3 Hash equivalence ─────────────────────────────────────────────────────

test('atrHash and terms_hash convert both ways', () => {
  assert.equal(atrHashToTermsHash(ATR), TH);
  assert.equal(atrHashToTermsHash('0x' + HEX.toUpperCase()), TH);
  assert.equal(termsHashToAtrHash(TH), ATR);
  assert.equal(atrHashToTermsHash(atrHashToTermsHash(ATR)), null, 'a terms_hash is not an atrHash');
  assert.equal(atrHashToTermsHash('0x1234'), null);
  assert.equal(termsHashToAtrHash('sha256:0x' + HEX), null, 'LCP clauseId form is not a terms_hash');
  assert.equal(termsHashToAtrHash(undefined), null);
});

test('sameTermsDocument compares decoded bytes across encodings and case', () => {
  assert.ok(sameTermsDocument(ATR, TH));
  assert.ok(sameTermsDocument('0x' + HEX.toUpperCase(), TH));
  assert.ok(!sameTermsDocument(ATR, 'sha256:' + OTHER_HEX));
  assert.ok(!sameTermsDocument('0xnothex', '0xnothex'), 'malformed values never match');
});

test('the LCP example atrHash is the digest termsDocumentMatches computes for the same bytes', () => {
  const doc = JSON.parse(readFileSync(new URL('../examples/lcp-legal-context.json', import.meta.url), 'utf8'));
  const record = { terms_ref: { terms_hash: atrHashToTermsHash(doc.atrHash), terms_url: doc.terms } } as AcceptanceRecord;
  assert.ok(termsDocumentMatches(record, TERMS));
  assert.ok(!termsDocumentMatches(record, TERMS + '\n'), 'byte-stable serving matters');
});

// ─── §4 Reading legal-context.json ───────────────────────────────────────────

test('readLegalContext maps a Level 2 document', () => {
  const { entry, errors } = readLegalContext({ terms: TERMS_URL, atrHash: ATR }, DISCOVERY);
  assert.deepEqual(errors, []);
  assert.deepEqual(entry, {
    terms_ref: TERMS_URL,
    terms_hash: TH,
    required: false,
    advertised_level: 2,
    discovery_url: DISCOVERY,
  });
});

test('readLegalContext records the advertised level from the fields present', () => {
  const lvl = (doc: object) => readLegalContext(doc, DISCOVERY).entry?.advertised_level;
  assert.equal(lvl({ terms: TERMS_URL }), 1);
  assert.equal(lvl({ terms: TERMS_URL, acceptanceRequired: true }), 1, 'no hash stays Level 1');
  assert.equal(lvl({ terms: TERMS_URL, atrHash: ATR, acceptanceRequired: true }), 3);
  assert.equal(lvl({ terms: TERMS_URL, atrHash: ATR, disputeResolution: { method: 'x' } }), 4);
  assert.equal(lvl({ terms: TERMS_URL, disputeResolution: { method: 'x' } }), 1, 'recourse hooks without a hash stay Level 1');
  const l1 = readLegalContext({ terms: TERMS_URL, acceptanceRequired: true }, DISCOVERY).entry!;
  assert.equal(l1.required, true);
  assert.equal(l1.terms_hash, null);
});

test('readLegalContext ignores unrecognized and non-binding fields', () => {
  const { entry } = readLegalContext(
    { terms: TERMS_URL, atrHash: ATR, futureField: 1, contact: { legal: 'l@x' }, termsFormat: 'markdown' },
    DISCOVERY
  );
  assert.equal(entry!.terms_hash, TH);
  assert.deepEqual(Object.keys(entry!).sort(), ['advertised_level', 'discovery_url', 'required', 'terms_hash', 'terms_ref']);
});

test('readLegalContext rejects malformed documents', () => {
  const errs = (doc: unknown, url = DISCOVERY) => readLegalContext(doc, url).errors;
  assert.ok(errs(null).length);
  assert.ok(errs([]).length);
  assert.ok(errs({}).length, 'terms is required');
  assert.ok(errs({ terms: 'http://seller.example/t.md' }).length, 'terms must be https');
  assert.ok(errs({ terms: '/legal/t.md' }).length, 'terms must be absolute');
  assert.ok(errs({ terms: TERMS_URL, atrHash: HEX }).length, 'atrHash needs 0x');
  assert.ok(errs({ terms: TERMS_URL, atrHash: TH }).length, 'a terms_hash is not an atrHash');
  assert.ok(errs({ terms: TERMS_URL, acceptanceRequired: 'yes' }).length);
  assert.ok(errs({ terms: TERMS_URL }, 'http://seller.example/.well-known/legal-context.json').length);
});

test('checkLcpTerms passes matching bytes as publisher-declared', () => {
  const entry = readLegalContext({ terms: TERMS_URL, atrHash: ATR }, DISCOVERY).entry!;
  const check = checkLcpTerms(entry, new TextEncoder().encode(TERMS));
  assert.equal(check.result, 'pass');
  assert.equal(check.terms_hash, TH);
  assert.equal(check.hash_source, 'publisher_declared');
});

test('checkLcpTerms fails bytes that do not match atrHash', () => {
  const entry = readLegalContext({ terms: TERMS_URL, atrHash: ATR }, DISCOVERY).entry!;
  const check = checkLcpTerms(entry, 'tampered terms');
  assert.equal(check.result, 'fail');
  assert.equal(check.terms_hash, null);
  assert.throws(() => lcpProvenance(entry, check));
});

test('checkLcpTerms at Level 1 passes as acceptor-computed', () => {
  const entry = readLegalContext({ terms: TERMS_URL }, DISCOVERY).entry!;
  const check = checkLcpTerms(entry, TERMS);
  assert.equal(check.result, 'pass');
  assert.equal(check.terms_hash, TH);
  assert.equal(check.hash_source, 'acceptor_computed');
  assert.ok(check.reasons.length);
});

test('a proposal-phase hash governs over the discovery atrHash', () => {
  const entry = readLegalContext({ terms: TERMS_URL, atrHash: '0x' + OTHER_HEX }, DISCOVERY).entry!;
  assert.equal(checkLcpTerms(entry, TERMS).result, 'fail');
  const check = checkLcpTerms(entry, TERMS, ATR);
  assert.equal(check.result, 'pass');
  assert.equal(check.hash_source, 'publisher_declared');
  assert.equal(checkLcpTerms(entry, TERMS, 'not-a-hash').result, 'fail');
});

// ─── §5 Provenance ───────────────────────────────────────────────────────────

test('lcpProvenance builds the extensions member', () => {
  const entry = readLegalContext({ terms: TERMS_URL, atrHash: ATR, acceptanceRequired: true }, DISCOVERY).entry!;
  assert.deepEqual(lcpProvenance(entry, checkLcpTerms(entry, TERMS)), {
    [LCP_INTEROP_ID]: { discovery_url: DISCOVERY, advertised_level: 3, hash_source: 'publisher_declared' },
  });
});

test('LCP provenance is covered by agreement_hash under the default exclusions', () => {
  const entry = readLegalContext({ terms: TERMS_URL, atrHash: ATR }, DISCOVERY).entry!;
  const base = { protocol_version: 'consenti/v0.1', agreement_id: 'agr_1', terms_ref: { terms_url: TERMS_URL, terms_hash: TH } } as unknown as AcceptanceRecord;
  const withProv = { ...base, extensions: lcpProvenance(entry, checkLcpTerms(entry, TERMS)) } as AcceptanceRecord;
  assert.notEqual(computeAgreementHash(base), computeAgreementHash(withProv));
});

// ─── §6 Publishing both ──────────────────────────────────────────────────────

test('legalContextFromTermsEntry maps a directory entry and round-trips', () => {
  const { doc, errors } = legalContextFromTermsEntry({ terms_ref: TERMS_URL, terms_hash: TH, required: true });
  assert.deepEqual(errors, []);
  assert.deepEqual(doc, { terms: TERMS_URL, atrHash: ATR, acceptanceRequired: true });
  const back = readLegalContext(doc, DISCOVERY).entry!;
  assert.equal(back.terms_hash, TH);
  assert.equal(back.required, true);
});

test('legalContextFromTermsEntry rejects entries LCP cannot carry', () => {
  assert.ok(legalContextFromTermsEntry({ terms_ref: 'http://x.example/t', terms_hash: TH }).errors.length);
  assert.ok(legalContextFromTermsEntry({ terms_ref: TERMS_URL, terms_hash: 'sha256:3f2a...' }).errors.length);
  assert.equal(legalContextFromTermsEntry({ terms_ref: TERMS_URL, terms_hash: TH }).doc!.acceptanceRequired, false);
});

// ─── §7 x402 consistency ─────────────────────────────────────────────────────

const pr = (consenti?: string, lc?: { type: string; value: string }, extra?: string[]) => ({
  x402Version: 2,
  accepts: (extra ?? []).map((atrHash) => ({ scheme: 'exact', network: 'eip155:8453', extra: { atrHash } })),
  extensions: {
    ...(consenti ? { consenti: { binding: 'consenti/x402-binding/v0.2', terms_ref: { terms_url: TERMS_URL, terms_hash: consenti } } } : {}),
    ...(lc ? { legalContext: { info: lc, schema: {} } } : {}),
  },
});

test('checkX402TermsConsistency passes when every carrier names the same document', () => {
  const r = checkX402TermsConsistency(pr(TH, { type: 'sha256', value: ATR }, [ATR.toUpperCase().replace('0X', '0x')]));
  assert.equal(r.result, 'pass');
  assert.equal(r.hashes.length, 3);
});

test('checkX402TermsConsistency fails when carriers disagree', () => {
  const r = checkX402TermsConsistency(pr(TH, { type: 'sha256', value: '0x' + OTHER_HEX }));
  assert.equal(r.result, 'fail');
  assert.match(r.reasons[0], /legalContext/);
  assert.equal(checkX402TermsConsistency(pr(TH, undefined, [ATR, '0x' + OTHER_HEX])).result, 'fail');
});

test('checkX402TermsConsistency is not_applicable with one digest or non-digest LCP types', () => {
  assert.equal(checkX402TermsConsistency(pr(TH)).result, 'not_applicable');
  assert.equal(checkX402TermsConsistency(pr(TH, { type: 'url', value: TERMS_URL })).result, 'not_applicable');
  assert.equal(checkX402TermsConsistency({}).result, 'not_applicable');
  assert.equal(checkX402TermsConsistency(undefined).result, 'not_applicable');
});

test('checkX402TermsConsistency fails a malformed digest even when alone', () => {
  assert.equal(checkX402TermsConsistency(pr('sha256:3f2a...')).result, 'fail');
  assert.equal(checkX402TermsConsistency(pr(undefined, { type: 'sha256', value: 'nope' })).result, 'fail');
});
