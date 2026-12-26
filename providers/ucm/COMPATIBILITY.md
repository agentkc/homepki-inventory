# UCM Provider Compatibility

HomePKI Manager v0.8.0
Qualification phase: F8
Qualification date: 2026-12-15
Tested UCM version: 3.9
Go compatibility target: 1.22

## Scope

The UCM provider implements read-only certificate inventory
retrieval, metadata normalization, independent X.509 inspection
and certificate health assessment.

Qualification was performed against an isolated laboratory.
No production infrastructure was modified.

## Qualified capabilities

| Capability | Status |
|---|---|
| HTTPS API inventory retrieval | Qualified |
| API key authentication | Qualified |
| Paginated inventory | Tested |
| Timestamp normalization | Qualified |
| DER-backed validity assessment | Qualified |
| Configurable health thresholds | Qualified |
| Reported revocation classification | Qualified |
| SHA-256 fingerprint consistency | Qualified |
| RSA public key inspection | Qualified |
| ECDSA public key inspection | Qualified |
| ML-DSA-65 structural identification | Qualified |
| DNS SAN extraction | Qualified |
| IPv4 SAN extraction | Qualified |
| IPv6 SAN extraction | Qualified |
| Email SAN extraction | Qualified |
| URI SAN extraction | Qualified |
| Microsoft UPN DER extraction | Qualified |
| Restricted subject DN comparison | Qualified |
| Restricted issuer DN comparison | Qualified |
| Private key metadata normalization | Qualified |
| Metadata discrepancy detection | Qualified |
| Property applicability classification | Qualified |

## Laboratory fixture inventory

| ID | Common name | Purpose |
|---:|---|---|
| 1 | server01.lab.example | Standard RSA server |
| 2 | server02.lab.example | Expiring certificate |
| 3 | server03.lab.example | Expired certificate |
| 4 | server04.lab.example | Revoked certificate |
| 5 | *.lab.example | Wildcard RSA 4096 |
| 6 | multi.lab.example | Multiple DNS, IPv4 and IPv6 SANs |
| 7 | urgent.lab.example | Critical expiration threshold |
| 8 | ecc.lab.example | ECDSA P-256 |
| 9 | client01.lab.example | Client authentication and email |
| 10 | pqc.lab.example | ML-DSA-65 public key |
| 11 | csr.lab.example | Externally generated CSR |
| 12 | uri.lab.example | HTTPS and SPIFFE URI SANs |
| 13 | upn.lab.example | Email and Microsoft UPN SAN |

## Verified comparison accounting

Certificates: 13

Total comparison properties: 195

Matched: 162

Mismatched: 0

Unavailable: 20

Not applicable: 13

Applicable comparison coverage: 89.01 percent.

Agreement among compared properties: 100 percent.

These figures describe the qualified fixture inventory.
They are not universal guarantees for every UCM installation.

## Known UCM reporting limitations

### 1. Microsoft UPN metadata

UCM recognizes and preserves Microsoft UPN SANs during
CSR signing.

However, the tested inventory API returned null for
san_upn even when the issued certificate contained a UPN.

HomePKI preserves the original API value and independently
extracts the UPN from the certificate DER.

The metadata comparison remains unavailable.

No synthetic API value is generated.

### 2. Contradictory external CSR private key metadata

All three externally generated CSR fixtures reported:

    has_private_key: false
    private_key_location: stored

HomePKI classifies this combination as inconsistent.

Affected certificates are excluded from provider key
candidacy.

The storage field does not establish actual possession
of the corresponding private key.

### 3. Null versus empty SAN metadata

UCM may return JSON-encoded arrays, empty arrays or null
for SAN properties.

An explicitly empty array can be compared with the
certificate contents.

A null or missing field remains unavailable.

Missing upstream metadata is not treated as proof that
a certificate lacks the corresponding extension.

### 4. Distinguished name formatting

UCM-generated and externally generated certificates may
use different textual distinguished name ordering.

HomePKI compares supported, unique attribute values
against the raw ASN.1 distinguished name.

This restricted comparison does not establish full
X.500 distinguished name equivalence.

Complex names, repeated attributes, multi-valued RDNs
and unsupported encodings may remain unavailable.

### 5. Certificate timestamp precision

UCM may report fractional-second validity timestamps
while the certificate encodes second-resolution values.

Metadata comparison accounts for this precision difference.

Health assessment prefers inspected DER validity.
Original API timestamps remain preserved.

### 6. Post-quantum algorithms

ML-DSA-65 public key identification was qualified against
a live certificate.

Structural algorithm identification does not establish
native algorithm support, signature validity or the
ability to perform private key operations.

## Security boundaries

The provider does not currently establish:

- Certificate signature validity.
- Certificate path or chain trust.
- Independent CRL or OCSP revocation verification.
- Private key possession.
- Private key exportability.
- Renewal eligibility.
- Authorization to issue or renew certificates.
- Deployment authorization.
- Cryptographic operation support for every identified algorithm.

A matching certificate fingerprint establishes consistency
with the upstream fingerprint claim, not independent trust.

Certificate health describes lifecycle status and
reported revocation using the selected validity source.

Provider key candidacy is preliminary metadata classification.
It must not be interpreted as authorization for renewal,
export or deployment.

## Laboratory test modes

The live test is disabled by default.

Enable using:

    UCM_LAB_TEST=1

Select the fixture inventory with:

    UCM_LAB_FIXTURE_MODE=baseline

    UCM_LAB_FIXTURE_MODE=uri

    UCM_LAB_FIXTURE_MODE=extended

Expected inventory sizes:

- baseline: 11 certificates
- uri: 12 certificates
- extended: 13 certificates

The original 11-certificate baseline remains independently
qualified in each mode.

The current laboratory inventory uses extended mode.

Credentials and the laboratory TLS trust certificate must
be supplied separately through the designated environment
variables.

No credentials or private key material belong in this
repository.

## Remaining qualification

F9 will address provider security hardening, concurrency,
fuzz testing, resource consumption and credential exposure.

Application integration and production deployment remain
separate development phases.
