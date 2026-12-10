export {
  verify,
  computeAgreementHash,
  computeAcceptorHash,
  canonicalize,
  sha256,
  VerificationLevel,
  AcceptorType,
} from './verifier.js';

export type {
  AcceptanceRecord,
  AnchorProvider,
  AnchorRecord,
  VerifyOptions,
  VerificationResult,
  Identifier,
  Publisher,
  Acceptor,
  TermsRef,
  Anchoring,
  Signature,
  Canonicalization,
} from './verifier.js';

// ─── v0.2: consenti/authorization/v0.2 ───────────────────────────────────────
export {
  AUTHORIZATION_PROTOCOL,
  DELEGATION_CREDENTIAL_TYPE,
  AuthorityStatus,
  computePrincipalCommitment,
  computeCredentialHash,
  computeAuthorityCommitment,
  signingInput,
  validateAuthorityObject,
  readAuthorityStatus,
  normalizeEs256Signature,
  verifyDetachedSignature,
  keyBelongsToPrincipal,
  checkRevocation,
  verifyDelegationCredential,
  verifyAgentBinding,
  resolveCommitmentWindow,
  commitmentFromAnchor,
  verifyDelegationForRecord,
} from './authority.js';

export type {
  Money,
  DelegationScope,
  DetachedSignature,
  DelegationCredential,
  AuthorityObject,
  RevocationEntry,
  RevocationList,
  KeyResolver,
  RevocationFetcher,
  KeyOwnershipCheck,
  RevocationStatus,
  RevocationResult,
  CredentialVerifyOptions,
  CredentialVerifyResult,
  BindingVerifyResult,
  CommitmentEvidence,
  CommitmentWindow,
  TrustedTimeSource,
} from './authority.js';

// ─── v0.3: consenti/authority/v0.3, Level 1A ─────────────────────────────────
export {
  AUTHORITY_PROTOCOL,
  APPROVAL_EVENT_TYPE,
  X402_BINDING_ID,
  IMPLEMENTED_GRANT_SOURCES,
  IMPLEMENTED_APPROVAL_SOURCES,
  NO_AUTHORITY_COMMITMENT,
  verifyLevel1A,
  evaluateScope,
  validateAcceptTermsScope,
  checkAttenuation,
  readScope,
  readAuthority,
  validateAuthority,
  computeArtifactHash,
  computeAuthorityObjectCommitment,
  computeX402Nonce,
  termsDocumentMatches,
} from './level1a.js';

export type {
  StepResult,
  Step,
  AssetValuation,
  AcceptTermsScope,
  AuthorityV03,
  ApprovalEvent,
  CommitmentFacts,
  ClauseVocabulary,
  X402SettlementProvider,
  Level1AOptions,
  Level1AResult,
} from './level1a.js';

// ─── consenti/lcp-interop/v0.1: Legal Context Protocol ───────────────────────
export {
  LCP_INTEROP_ID,
  atrHashToTermsHash,
  termsHashToAtrHash,
  sameTermsDocument,
  readLegalContext,
  checkLcpTerms,
  lcpProvenance,
  legalContextFromTermsEntry,
  checkX402TermsConsistency,
} from './lcp.js';

export type {
  LcpAdvertisedLevel,
  HashSource,
  LcpTermsEntry,
  LcpReadResult,
  LcpTermsCheck,
  LcpProvenance,
  DirectoryTermsEntry,
  X402TermsConsistency,
} from './lcp.js';
