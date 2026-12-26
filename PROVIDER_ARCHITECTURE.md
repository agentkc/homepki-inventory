# HomePKI Manager — Provider Architecture

Development milestone: v0.8.0-F10
Date: 2026-12-15
Status: Laboratory-qualified development infrastructure
Parent checkpoint: 2d937ebd72d84755a733d094c3eaa8de20831df5

## 1. Purpose

HomePKI Manager separates certificate inventory retrieval from
certificate presentation, health assessment, trust evaluation,
credential management and lifecycle authorization.

The provider-neutral architecture is intended to accommodate
multiple certificate authority implementations and independently
configured provider instances without making the application
dependent on a particular CA vendor.

The existing application remains unchanged during F10.

## 2. Architecture

    Existing HomePKI application
                |
        Future application integration
                |
        InventoryService
                |
            Registry
                |
        CapabilityProvider
                |
        InventoryProvider
                |
          UCM adapter
                |
         Qualified UCM client
                |
          UCM HTTPS API

Future adapters may include Smallstep and the existing TLS
endpoint inventory implementation.

Only the UCM adapter is implemented and laboratory-qualified
at this milestone.

Provider registration and inventory retrieval do not grant
authority to perform certificate lifecycle operations.

## 3. Package boundaries

### providers

Provider-neutral interfaces, certificate records, metadata,
assessment types, resource accounting and inventory dispatch.

This package does not depend on the UCM implementation.

### providers/ucm

Qualified UCM HTTPS client, API models, certificate inspection,
metadata normalization, comparison, health assessment and
private key metadata interpretation.

This package was qualified during F9 and remains unchanged
throughout F10.

### providers/ucmadapter

Translates UCM-specific models into canonical provider-neutral
records.

The adapter depends on both the canonical provider package
and the qualified UCM client.

The canonical package does not import the adapter.

## 4. Source file reference

| File | Responsibility |
|---|---|
| providers/provider.go | Provider identity and inventory interfaces |
| providers/certificate.go | Canonical certificate metadata and validity |
| providers/cryptography.go | Canonical cryptographic properties |
| providers/crypto_conflict.go | Typed cryptographic discrepancies |
| providers/health.go | Certificate health and revocation |
| providers/trust.go | Trust assessment representation |
| providers/inspection.go | Certificate inspection state |
| providers/private_key.go | Private key metadata |
| providers/comparison.go | Metadata comparison and coverage |
| providers/capabilities.go | Read-only capability declarations |
| providers/registry.go | Immutable provider registry |
| providers/inventory.go | Guarded inventory dispatch |
| providers/validity_evidence.go | Independent validity evidence |
| providers/assessment_integrity.go | Inspection and health consistency |
| providers/key_integrity.go | Key and comparison consistency |
| providers/resource_limits.go | Canonical inventory resource budgets |
| providers/ucmadapter/adapter.go | UCM inventory adapter |
| providers/ucmadapter/metadata.go | Metadata and provenance translation |
| providers/ucmadapter/cryptography.go | Cryptographic metadata translation |
| providers/ucmadapter/assessments.go | Health, key and comparison translation |
| providers/ucmadapter/validity_evidence.go | Timestamp evidence preservation |

Associated test files provide deterministic qualification,
adversarial tests, concurrent execution tests, fuzz targets and
opt-in live laboratory qualification.

## 5. Provider identity

A ProviderIdentity contains:

- InstanceID: the unique configured provider instance.
- Kind: the provider implementation category.

Supported dispatch categories are:

- inventory
- ucm
- smallstep

The Smallstep and TLS inventory categories define future
integration contracts, not completed provider adapters.

Provider identifiers are restricted to lowercase ASCII
letters, digits, underscores and hyphens, with a maximum
length of 64 characters.

The first character must be a lowercase letter or digit.

Registry identity is unique across provider kinds.

Multiple instances of the same kind are permitted.

## 6. Certificate identity

A RecordIdentity contains:

- ProviderID
- RecordID

RecordID is an opaque provider-native identifier.

The combination of provider instance and native identifier
uniquely identifies a canonical inventory record.

For example:

    ucm-primary / 42
    ucm-secondary / 42

These are distinct records, even if both providers return
the same native certificate identifier.

Record identifiers must never be interpreted directly as
filesystem paths or authorization tokens.

Certificate fingerprints are evidence identifiers, not
replacements for provider-scoped record identities.

## 7. Record source

Canonical records distinguish:

- ca_inventory
- tls_endpoint

CA inventory records must not fabricate TLS observations.

TLS endpoint records must not fabricate CA inventory claims.

UCM and Smallstep dispatch require CA inventory records.

The inventory provider category requires TLS endpoint records.

Unknown provider categories require an explicit source policy
before nonempty inventories can be accepted.

## 8. Canonical certificate metadata

Metadata is separated by provenance:

- Reported: metadata obtained from a provider API.
- Inspected: metadata derived from certificate DER inspection.
- Observed: metadata obtained through TLS endpoint observation.

The corresponding evidence source is explicitly recorded.

Reported and inspected values must not overwrite one another.

Unavailable information is not equivalent to an empty value.

Optional pointers distinguish unknown values from known
zero, false or empty values where supported.

SAN collections distinguish absent information from an
explicitly empty collection.

The UCM adapter does not produce observed TLS endpoint evidence.

## 9. Certificate validity

The model independently retains:

- ReportedValidityText
- ReportedValidity
- InspectedValidity
- ObservedValidity
- Validity

ReportedValidityText retains original upstream timestamp strings
for diagnostic purposes.

Malformed original timestamps may be preserved without being
accepted as normalized validity intervals.

Normalized validity intervals require nonzero timestamps
and chronological ordering.

The effective Validity interval identifies the evidence used
for health evaluation.

Usable DER validity takes precedence over API-reported validity.

Metadata-only inventory may use a valid API interval.

Invalid or unusable attempted DER inspection must not silently
fall back to API validity.

Original upstream timestamp precision can differ from the
precision encoded in an X.509 certificate. The qualified UCM
comparison rules account for this distinction.

## 10. Certificate inspection

Inspection statuses include:

- metadata_only
- fingerprint_verified
- x509_parsed
- metadata_verified
- algorithm_unsupported
- metadata_mismatch
- invalid

Fingerprint verification establishes consistency between
certificate content and the expected digest.

It does not establish certificate authenticity or issuer trust.

Usable DER requires successful fingerprint verification,
successful structural parsing and an appropriate inspection
classification.

At the completed inventory boundary, usable DER also requires
positive DER size and corresponding fingerprint evidence.

Metadata verification requires supporting comparison results
and the appropriate native algorithm support.

Structural parsing and native cryptographic support are
deliberately independent concepts.

## 11. Cryptographic metadata

The canonical model accommodates:

- RSA
- ECDSA
- EdDSA
- ML-DSA
- SLH-DSA
- ML-KEM
- XDH
- Hybrid
- Unknown

The model's ability to represent an algorithm family does not
mean the current provider implements or verifies that family.

Reported metadata and inspected properties remain separate.

Public key size and encoded public key length are distinct.

Algorithm identification does not imply native support,
successful signature verification or trusted certificate use.

Provider normalization results, supported conflict categories
and diagnostic warnings are retained where applicable.

The live ML-DSA-65 fixture demonstrates structural algorithm
identification without claiming native key support.

## 12. Metadata comparison

Comparison properties have four possible states:

- match
- mismatch
- unavailable
- not_applicable

Comparison counters must correspond to their property entries.

Duplicate property identifiers are rejected.

Compared equals matched plus mismatched.

Applicable match coverage is calculated as:

    100 * matched / (compared + unavailable)

Not-applicable properties are excluded from the denominator.

An unavailable property cannot be treated as a match.

Comparison consistency checks do not independently recompute
every property from certificate bytes.

Zero mismatches does not establish certificate trust.

## 13. Health assessment

Health classifications include:

- valid
- expiring
- critical
- expired
- revoked
- not_yet_valid
- unknown

Default warning threshold: 30 days.
Default critical threshold: 7 days.

The actual policy used is retained in the health assessment.

Threshold durations are serialized as nanoseconds.

Evaluation uses an explicit timestamp.

The UCM adapter uses a common evaluation clock for an inventory.

Remaining days are rounded down.

A certificate is expired at its NotAfter timestamp.

Revocation takes precedence over expiration.

Health classification is not equivalent to trust assessment.

A certificate may be chronologically valid while untrusted.

## 14. Revocation metadata

Provider-reported revocation remains API evidence.

The canonical model preserves:

- Reported revocation status.
- Original reported revocation timestamp, when supplied.
- Parsed revocation timestamp, when valid.
- Reported reason.
- Diagnostic warnings.

Malformed timestamp claims are retained for diagnosis but
must not become normalized timestamps.

Independent OCSP and CRL trust evaluation is not implemented
by the UCM adapter in F10.

## 15. Private key metadata

The private key assessment separates:

- Availability.
- Storage classification.
- Metadata consistency.
- Preliminary provider key candidacy.
- Possession verification.
- Exportability.
- Renewal eligibility.

The provider key candidate flag is a preliminary metadata
classification only.

It is not permission to retrieve, export or use a private key.

Archived and revoked certificates cannot be preliminary
stored-key candidates.

Private key possession remains not_evaluated.

Exportability remains unknown.

Renewal eligibility remains not_evaluated.

Private key bytes are not part of the canonical inventory.

## 16. Trust assessment

Trust assessment is independent of:

- Certificate expiration.
- Metadata comparison.
- Fingerprint verification.
- Algorithm identification.
- Private key availability.

The canonical representation accommodates chain verification
and hostname verification results with evidence provenance.

The UCM adapter explicitly reports unevaluated trust.

An EndpointTrusted result requires the corresponding TLS
observation assessment and successful structural validation.

Actual trust-profile binding and endpoint certificate
verification remain future integration requirements.

## 17. Provider capabilities

The canonical read-only capabilities are:

- inventory
- endpoint_inspection
- der_inspection
- metadata_comparison
- cryptographic_metadata
- health_assessment
- trust_assessment
- revocation_metadata
- private_key_metadata

Inventory is mandatory.

Metadata comparison requires DER inspection capability.

Trust assessment requires DER or endpoint inspection capability.

The UCM adapter declares seven read-only capabilities:

    inventory
    der_inspection
    metadata_comparison
    cryptographic_metadata
    health_assessment
    revocation_metadata
    private_key_metadata

It does not declare endpoint inspection or trust verification.

Capabilities describe implemented functionality, not credential
permissions or authorization decisions.

## 18. Registry

The registry is constructed using:

    NewRegistry(implementations ...CapabilityProvider)

The registry snapshots provider identities and capabilities.

It rejects duplicate identities and invalid capability sets.

Maximum registered provider instances: 64.

Registry discovery is deterministically ordered by instance ID.

Returned descriptors contain independently owned capability
collections.

The registry supports concurrent discovery.

Runtime enrollment and removal are not implemented.

The registry does not own provider connections.

## 19. Inventory service

The inventory service is constructed using:

    NewInventoryService(registry)

Inventory retrieval uses:

    Inventory(ctx, instanceID)

The service validates the provider identity and capability
snapshot before and after retrieval.

It checks record provenance, identity ownership, duplicates,
capability usage, assessment integrity and resource limits.

Failures return no partial certificate inventory.

Upstream errors are replaced with safe application errors.

The service relies on trusted in-process implementations
to honor context cancellation and return independently owned
records.

## 20. Integration example

The following is illustrative server-side code.

    client, err := ucm.New(origin, key, roots)
    if err != nil {
        return err
    }
    defer client.Close()

    adapter, err := ucmadapter.New(
        "ucm-primary",
        client,
        ucm.DefaultHealthPolicy(),
    )
    if err != nil {
        return err
    }

    registry, err := providers.NewRegistry(adapter)
    if err != nil {
        return err
    }

    service, err := providers.NewInventoryService(registry)
    if err != nil {
        return err
    }

    records, err := service.Inventory(ctx, "ucm-primary")
    if err != nil {
        return err
    }

The application must supply authorized configuration,
credentials and trusted roots through future secure
enrollment mechanisms.

This example is not a deployment procedure.

## 21. Integration roadmap

F11: Secure provider configuration and credential enrollment.

F12: Unified application inventory integration.

F13: Provider-aware dashboard and certificate presentation.

F14: Capability discovery and policy-aware functionality.

F15: Lifecycle planning and explicit authorization.

F16: Laboratory issuance and renewal qualification.

F17: Deployment and rollback mechanisms.

F18: Zoraxy end-to-end qualification.

The roadmap is subject to qualification findings and
implementation requirements.
