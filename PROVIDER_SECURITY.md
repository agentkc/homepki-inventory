# HomePKI Manager — Provider Security

Milestone: v0.8.0-F10
Date: 2026-12-15
Status: Laboratory-qualified development controls

## 1. Security objectives

The provider infrastructure is designed to prevent:

- Cross-provider certificate identity contamination.
- Unauthorized capability promotion.
- Contradictory certificate assessments.
- Silent evidence substitution.
- Partial inventories being represented as complete.
- Unbounded canonical metadata serialization.
- Disclosure of provider-controlled error messages.
- Private key metadata being mistaken for authorization.

These controls complement the existing F9 UCM client
security controls documented in SECURITY.md.

## 2. Trust boundaries

Provider implementations are trusted server-side Go code.

Untrusted upstream certificate metadata must pass translation,
structural validation and completed-record integrity checks.

The registry is not a sandbox for hostile executable code.

Registered implementations must honor their interface contract.

Neither registry membership nor capability declaration
constitutes user authorization.

The future application must establish separate authorization
controls before exposing inventory or lifecycle functionality.

## 3. Registry security

The registry rejects:

- Nil provider interfaces.
- Typed-nil provider implementations.
- Invalid identities.
- Invalid capability sets.
- Duplicate provider instances.
- Excessive provider counts.

Identity and capability descriptors are snapshotted during
construction.

Caller modification of descriptor output cannot alter the
stored registry metadata.

The underlying provider implementation remains subject
to its own concurrency and ownership contract.

## 4. Inventory dispatch security

The service validates provider identity and capabilities
before and after inventory retrieval.

Returned certificate identities must belong to the
requested provider instance.

Duplicate canonical record identities are rejected.

Known provider categories have explicit record-source rules.

Unsupported assessment claims are rejected.

Explicitly unevaluated trust is permitted without declaring
trust-verification capability.

A provider error causes the complete inventory to be discarded.

Raw provider error strings are not returned by guarded dispatch.

The service does not guarantee that arbitrary metadata strings
are free of sensitive information.

## 5. Resource limits

| Resource | Limit |
|---|---:|
| Registered provider instances | 64 |
| Concurrent service scans | 4 |
| Concurrent scans per registered instance | 1 |
| Service request deadline | 90 seconds |
| Adapter request deadline | 75 seconds |
| Concurrent scans per UCM adapter | 4 |
| Records per inventory | 10000 |
| Compact JSON per record | 256 KiB |
| Compact JSON per inventory | 64 MiB |
| Individual canonical string | 16 KiB |
| Combined strings per record | 128 KiB |
| Entries per collection | 1024 |
| Canonical traversal depth | 24 |
| Canonical traversal nodes | 32768 |

The existing qualified UCM HTTP client applies additional
transport, response, pagination and certificate parsing limits.

The canonical byte budget includes JSON array brackets and
record separators.

JSON escaping is included in serialized size accounting.

Invalid UTF-8 is rejected at the canonical resource boundary.

Unknown traversal types fail closed.

Failed budget additions do not change accumulated accounting.

## 6. Resource protection boundaries

The byte budget measures compact JSON output.

It is not a precise measure of heap allocation, process
resident memory or peak concurrent resource usage.

A provider can allocate data before returning its inventory.

The canonical validator cannot prevent those prior allocations.

Concurrency limits apply to the corresponding service or
adapter instance.

The application must construct and reuse one shared inventory
service to obtain its intended global concurrency behavior.

An application-level multi-provider aggregate response
requires its own aggregate resource accounting.

The number of callers waiting for service slots is not
independently bounded by the current inventory service.

## 7. Cancellation and concurrency

Inventory requests use context deadlines.

Provider-specific slots are acquired before global service
slots, preventing requests queued for one provider from
consuming all active global slots.

Slots are released when retrieval completes or fails.

Cancellation is checked during retrieval and record validation.

Providers must honor context cancellation.

A noncooperative in-process implementation cannot be forcibly
terminated safely by the service.

The current service does not implement panic isolation for
arbitrary third-party provider implementations.

## 8. Evidence integrity

Reported API metadata, inspected DER metadata and TLS
observations remain distinct.

Original upstream timestamp strings remain diagnostic evidence.

Valid DER intervals cannot be replaced by conflicting API
validity intervals.

Unusable attempted DER inspection cannot silently fall back
to API validity.

Completed records undergo inspection and effective validity
consistency validation.

Usable provider-backed DER requires matching fingerprint
evidence and a positive DER size.

These checks validate internal evidence consistency. They
do not independently verify certificate signatures or issuers.

## 9. Health integrity

Completed health assessments are checked against effective
validity timestamps and the recorded evaluation time.

Remaining-day calculations must be consistent.

When thresholds are supplied, warning and critical
classifications must agree with those thresholds.

Revocation takes precedence over chronological status.

If a future provider omits threshold information, its warning
and critical classifications cannot be fully reconstructed.

Health evaluation does not establish certificate authenticity,
issuer trust or eligibility for lifecycle operations.

## 10. Comparison integrity

Comparison properties must have recognized states.

Duplicate properties are rejected.

Counters must match the actual property classifications.

Inspection status must be consistent with reported mismatches.

Metadata verification requires supporting comparison evidence,
native algorithm support and no inspection warnings.

These checks do not independently repeat the qualified UCM
comparison algorithm.

A metadata match is not a trust decision.

## 11. Private key integrity

Key availability, storage and status must agree with the
canonical consistency classification.

A stored location with explicitly unavailable key material
must not be represented as a consistently available stored key.

Provider key candidates require positive stored-key metadata
and known non-archived, non-revoked status.

Conservative refusal to designate a candidate is allowed.

The inventory representation must not establish:

- Verified private key possession.
- Private key export authorization.
- Renewal authorization.

The UCM adapter retains none of the private key bytes.

Future lifecycle functionality must establish separate
authorization and proof requirements.

## 12. Capability integrity

Declared capabilities are validated during registration.

Snapshot drift is rejected during retrieval.

Returned inspection, health, comparison, cryptographic,
revocation, private key and evaluated trust metadata must
conform to the provider capability declaration.

Private key assessments containing revocation status also
require the revocation metadata capability.

Read-only capability declarations must not contain lifecycle
operations.

Capability declarations are not evidence that an API credential
has the corresponding permission.

## 13. HTTPS security

The UCM client retains its F9 HTTPS transport controls,
including explicit origin validation, certificate verification,
bounded responses, timeouts and redirect restrictions.

Live qualification uses a laboratory trust certificate and
a read-only API credential.

This is HTTPS server authentication, not a claim that
mutual TLS client authentication is implemented.

The isolated UCM endpoint and its CA inventory are separate
trust concepts.

Successful authentication to the UCM HTTPS API does not
automatically establish trust in certificates returned by it.

## 14. Credential handling

The canonical registry and certificate record do not store
API credentials.

Credentials are supplied to the provider client by its caller.

Secure persistent credential storage and enrollment are
outside F10.

Live test credentials are supplied through temporary
environment variables.

Credentials must not appear in test logs, source code,
committed configuration or published qualification reports.

Environment variables are not a complete secret isolation
mechanism. Same-user and privileged process inspection
remain relevant considerations.

Production credential handling requires a separate design.

## 15. UI security requirements

Certificate metadata is untrusted display content.

The future dashboard must:

- Escape metadata according to its rendering context.
- Avoid inserting untrusted metadata directly into HTML.
- Display unavailable information explicitly.
- Preserve provenance labels.
- Distinguish validity from trust.
- Distinguish preliminary candidacy from authorization.
- Avoid using native record identifiers as filesystem paths.
- Prevent provider-controlled URLs from becoming automatic
  network requests.
- Apply independent authentication and authorization.

The canonical resource validator is not a replacement for
application-layer output encoding.

## 16. JSON security boundary

Canonical JSON round-trip behavior is qualified.

The canonical model is not currently exposed as a general
untrusted JSON ingestion API.

Go JSON decoding behavior, including unknown and duplicate
field handling, must not be assumed suitable for a future
security-sensitive ingestion endpoint.

A future ingestion interface requires explicit decoding,
schema and resource policies.

The qualified UCM client has its own upstream JSON controls.

## 17. Algorithm support boundary

Algorithm identification and algorithm verification are
different operations.

The ML-DSA laboratory certificate demonstrates that HomePKI
can retain structurally identified post-quantum metadata
without claiming native verification support.

The canonical algorithm family enumeration is broader than
the currently qualified UCM implementation.

Representational support must not be advertised as
cryptographic operation support.

## 18. Vulnerability qualification

The F10 source and compiled binary scans reported no
vulnerabilities using Go 1.27.5 and govulncheck v1.11.0.

The vulnerability database timestamp was:

    2026-12-11 21:51:05 UTC

These results apply to the qualified source and build
environment at the time of analysis.

The application binary does not yet link the new provider
infrastructure through application routes.

Provider test binaries were therefore separately scanned.

The original module retains its Go 1.22 compatibility baseline.

Building with Go 1.27.5 does not automatically enable all
modern Go module-version-dependent security defaults.

The module version and effective runtime defaults must be
reviewed before production release.

Go vulnerability scanning does not qualify operating system
packages, external C libraries, the UCM server installation
or undisclosed vulnerabilities.

## 19. Remaining security requirements

The following are not completed by F10:

- Secure provider enrollment and credential persistence.
- Production authorization policy.
- Independent TLS endpoint provider implementation.
- Smallstep provider implementation.
- Trust profile and endpoint binding.
- Independent chain and revocation verification.
- Certificate lifecycle authorization.
- Deployment rollback.
- Application request rate limiting.
- Aggregate multi-provider response budgeting.
- Full provider-native metadata preservation.
- Production application integration.

Some malformed or unsupported optional provider metadata
may be omitted during normalization.

The current canonical model is not a lossless archive of
every upstream API field.

Provider-native evidence must not be reconstructed from
missing canonical values.

## 20. Release posture

F10 is a development checkpoint.

It qualifies the read-only UCM provider infrastructure and
the provider-neutral foundation against the documented tests.

It does not authorize production certificate issuance,
renewal, revocation, private key export or automated deployment.

Existing production systems remain unchanged.
