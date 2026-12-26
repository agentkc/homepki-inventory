# HomePKI Manager — UCM Provider Security

## Document identification

- Development release: v0.8.0
- Qualification phase: F9
- Qualification date: 2026-12-15
- Provider: Ultimate Certificate Manager
- Tested upstream release: UCM 3.9
- Scope: Read-only certificate inventory provider
- Base revision: 7c5f8cd

This document records implemented security controls,
qualification evidence and known limitations.

It is not an independent security certification.

## 1. Security architecture

The UCM provider retrieves certificate inventory through
authenticated HTTPS requests.

Upstream certificate metadata is treated as untrusted input.
When public certificate material is supplied, the provider
independently examines the certificate and compares supported
properties against upstream claims.

The provider distinguishes:

- Upstream metadata.
- Independently parsed certificate metadata.
- Certificate fingerprint consistency.
- Metadata contradictions.
- Unavailable properties.
- Non-applicable properties.
- Unsupported cryptographic algorithms.
- Reported private key availability.
- DER-derived certificate validity.

These classifications do not establish certificate trust,
private key possession or authorization to renew certificates.

## 2. Transport security

The provider enforces:

- HTTPS-only origin configuration.
- TLS 1.2 minimum.
- Certificate trust validation.
- TLS hostname validation.
- Rejection of credentials embedded in origin URLs.
- Rejection of origin paths, queries and fragments.
- Disabled HTTP redirect following.
- No automatic environment proxy configuration.
- Cloning of caller-supplied certificate trust pools.

API credentials are transmitted using the X-API-Key header.

Upstream error responses are not reproduced verbatim in
provider errors.

Transport qualification includes untrusted certificates,
incorrect hostnames, legacy TLS and same-origin and
cross-origin HTTPS redirects.

## 3. Credential protection

Credentials are validated before use.

The accepted credential representation is printable ASCII,
excluding whitespace, with a maximum length of 4096 bytes.

Credentials are internally represented using a pointer-backed
structure to reduce accidental exposure through recursive
Go formatting.

Redaction controls cover:

- Standard string formatting.
- Go syntax formatting.
- Direct and nested client formatting.
- Structured logging.
- JSON and text serialization.
- Map keys and values.
- Arrays and slices.
- Formatted error messages.

Qualification uses synthetic credentials.

These controls do not protect against deliberate reflection,
process memory inspection, memory dumps, or disclosure of
raw authenticated HTTP requests.

Credentials must not be included in configuration exports,
diagnostic bundles, screenshots or application logs.

## 4. Resource protection

| Control | Limit |
|---|---:|
| Inventory page size | 100 |
| Maximum inventory records | 10000 |
| Maximum response body per page | 8 MiB |
| Aggregate response body per scan | 64 MiB |
| Concurrent inventory scans per client | 4 |
| Connections per host per transport | 4 |
| Response header size | 64 KiB |
| Connection timeout | 5 seconds |
| TLS handshake timeout | 5 seconds |
| Response header timeout | 10 seconds |
| HTTP request timeout | 15 seconds |
| Inventory scan timeout | 60 seconds |
| Maximum certificate PEM input | 1 MiB |
| Maximum serial text input | 1024 bytes |
| Maximum serial integer size | 256 bits |
| JSON nesting processing limit | 64 |
| JSON token processing limit | 500000 |

Response body limits apply to the data consumed by the
inventory reader, including decompressed response data.

The aggregate limit is per inventory scan, not a global
process memory limit.

The serial-number limit is a defensive processing boundary,
not a statement of complete certificate standards compliance.

Failed inventory scans do not return partially accepted
inventories.

Concurrent scan admission is cancellation-aware.

## 5. JSON integrity

Inventory JSON is checked before application decoding.

Validation rejects:

- Duplicate object member names.
- Case-folded duplicate member names.
- Duplicate names expressed through JSON escapes.
- Invalid UTF-8.
- Unpaired Unicode surrogate escapes.
- Excessive nesting.
- Excessive token counts.
- Trailing JSON documents.
- Malformed JSON syntax.

Duplicate-name checks apply independently to nested objects.

Unknown fields remain permitted for upstream compatibility,
subject to structural validation.

SAN arrays encoded as JSON strings receive additional
Unicode and structural validation.

The JSON validator is not a general-purpose UCM schema
validator. Schema and pagination checks are performed
separately.

## 6. Certificate inspection

The provider accepts exactly one public certificate PEM
block and rejects additional blocks, private keys,
unexpected PEM headers and trailing non-whitespace data.

Certificate SHA-256 fingerprints are independently
calculated and compared against the expected upstream value.

The provider extracts supported X.509 properties, including:

- Subject and issuer attributes.
- Common name.
- Serial number.
- Validity timestamps.
- DNS SANs.
- IP address SANs.
- Email SANs.
- URI SANs.
- Microsoft UPN SANs.
- Public key algorithm.
- Public key size and curve where applicable.
- Signature algorithm where recognized.
- Basic constraints.
- Key usage and extended key usage.
- OCSP and CRL distribution locations.
- Unhandled critical extension identifiers.

Nonpositive and oversized DER serial numbers are rejected
before hexadecimal conversion.

Unknown signature algorithms are reported as unavailable
and produce an inspection warning.

Unknown or unsupported algorithms do not automatically
prevent inspection of unrelated certificate properties.

ASN.1 SAN validation rejects malformed outer structures,
invalid GeneralName tags and encodings, empty GeneralNames,
and malformed otherName value wrappers.

This is not exhaustive recursive ASN.1 conformance validation.

## 7. Metadata comparison

Comparison outcomes are explicitly classified as:

- Match.
- Mismatch.
- Unavailable.
- Not applicable.

Missing information is not silently interpreted as agreement.

Common-name comparison distinguishes an absent upstream
claim from an upstream claim contradicted by the DER.

Serial comparisons apply input and integer size limits.

Cryptographic conflicts are represented by stable identifiers:

| Identifier |
|---|
| algorithm_family_conflict |
| parameter_set_conflict |
| key_size_conflict |
| invalid_key_size |
| curve_conflict |
| post_quantum_conflict |
| security_category_conflict |

Human-readable warning text does not control conflict
classification.

Unknown future conflict identifiers conservatively produce
an additional comparison mismatch.

Conflict identifiers are deduplicated.

Existing early-return normalization behavior means that
conflict reporting is not guaranteed to enumerate every
possible simultaneous contradiction.

Distinguished-name comparison is limited to supported
simple attributes and is not full X.500 equivalence.

## 8. Inspection-state consistency

DER-derived metadata is usable only when:

- FingerprintVerified is true.
- X509Parsed is true.
- The inspection state is explicitly permitted.

Permitted states:

- x509_parsed
- metadata_verified
- metadata_mismatch
- algorithm_unsupported

Invalid, incomplete, empty and unknown inspection states
are not accepted as usable DER.

Metadata-only certificates and certificates without an
inspection retain the upstream API validity fallback.

Invalid DER inspection states do not silently fall back
to upstream validity metadata.

Usable DER validity additionally requires nonzero,
chronologically ordered validity timestamps.

This state validation does not authenticate inspection
objects manually constructed by application callers.

## 9. Cryptographic support boundaries

The provider supports metadata classification for RSA,
ECDSA, EdDSA and ML-DSA.

Unsupported public key algorithms can be structurally
identified where their encoded definitions are supported.

ML-DSA structural recognition does not establish native
signature verification or cryptographic trust.

Unknown algorithm identifiers are not treated as verified
cryptographic capabilities.

The provider does not independently establish:

- Certificate chain trust.
- Certificate signature authenticity.
- OCSP status.
- CRL revocation status.
- Private key possession.
- Private key exportability.
- Certificate renewal authorization.

## 10. Private key classification

Private key assessments are based on upstream metadata.

Reported private key availability and storage location
are considered separately.

Contradictory metadata produces an inconsistent
classification.

Provider key candidates are not automatically eligible
for renewal.

Revoked and archived certificates are excluded from
provider key candidacy.

No private key extraction or export is performed by
this inventory provider.

## 11. Qualification evidence

Qualification completed on 2026-12-15.

### Compiler compatibility

| Compiler | Qualification |
|---|---|
| Ubuntu Go 1.22.2 | PASS |
| Go 1.27.5 | PASS |

Ubuntu package revision: 1.22.2-2ubuntu0.5.

Preferred release build compiler at qualification:
Go 1.27.5.

The go.mod language declaration remains Go 1.22 for
source compatibility.

Go 1.22 compatibility is not equivalent to current
upstream Go security support.

The release compiler should be explicitly selected.
The newest appropriate security-patched compiler should
be reassessed before subsequent releases.

The Go 1.22 module declaration also retains certain
older standard-library compatibility defaults under
newer compilers. Changing those defaults requires
separate regression qualification.

### Regression and coverage

- Standard project regression: PASS.
- Five shuffled project regression runs: PASS.
- Three project-wide race detection runs: PASS.
- Supported compiler regression: PASS.
- Supported compiler race detection: PASS.
- Static analysis: PASS.
- Registered UCM test functions: 105.
- Registered fuzz targets: 12.
- UCM production statements: 953.
- Covered UCM statements: 887.
- Uncovered UCM statements: 66.
- UCM statement coverage: 93.07 percent.
- Go 1.27.5 UCM statement coverage: 93.0 percent.
- Combined project statement coverage: 73.0 percent.

These are statement coverage measurements, not proof
of complete branch or security coverage.

### Fuzz qualification

| Campaign | Executions |
|---|---:|
| Initial parser qualification | 18352182 |
| Unicode integrity | 2821694 |
| ASN.1 integrity | 2512703 |
| Extended valid corpus | 9840869 |
| Total | 33527448 |

Reported fuzz failures: zero.

The final extended campaigns used four workers and
60 seconds per target.

Intermittent periods of zero reported execution
throughput occurred during inventory JSON fuzzing.
The campaign completed successfully. The cause of
these intervals was not independently established.

Fuzz execution counts are not counts of unique inputs.

### Vulnerability assessment

- Scanner: govulncheck v1.11.0.
- Compiler: Go 1.27.5.
- Vulnerability database timestamp:
  2026-12-11 21:51:05 UTC.
- Original module source scan: PASS.
- Alternate analysis module source scan: PASS.
- Application binary scan: PASS.
- Provider test binary scan: PASS.
- Known vulnerabilities detected: zero.

The initial scanner package-loading failure was
resolved by explicit compiler selection.

No permanent change to go.mod was required.

The scanner is a laboratory tool and is not an
application runtime dependency.

These results apply to the scanned artifacts,
source configuration and database available at
qualification time.

### Live UCM qualification

Both compilers produced identical results.

| Property | Result |
|---|---:|
| Certificate fixtures | 13 |
| Assessed properties | 195 |
| Matched properties | 162 |
| Mismatched properties | 0 |
| Unavailable properties | 20 |
| Non-applicable properties | 13 |
| Applicable property match coverage | 89.01% |
| Native public key support | 12 |
| Identified algorithms | 13 |
| DER-backed health assessments | 13 |
| Stored key classification | 10 |
| Inconsistent key metadata | 3 |
| Provider key candidates | 9 |

The applicable property coverage calculation is
162 divided by 182 applicable properties.

The comparison match rate among properties actually
compared is 100 percent for these fixtures.

UCM returned null for the Microsoft UPN SAN property.
HomePKI independently extracted the UPN from DER
and correctly classified the comparison as unavailable.

HTTPS and SPIFFE URI comparisons passed.

## 12. Laboratory isolation

Qualification was performed using the isolated UCM
development laboratory.

The live inventory qualification used a read-only
API credential and certificate-authenticated HTTPS.

Production infrastructure was not modified during
this qualification.

Laboratory credentials, private keys and unredacted
configuration files are excluded from this document.

## 13. Release boundaries

This qualification applies to the read-only UCM
provider and the tested application regression scope.

It does not certify the complete HomePKI Manager
application or Zoraxy integration.

Issuance, renewal, revocation, deployment, rollback
and production authorization remain separate
integration and security qualification concerns.

New UCM releases, compiler changes, transport changes
and cryptographic behavior changes require review
and appropriate requalification.

See COMPATIBILITY.md for the provider compatibility
contract and upstream integration details.
