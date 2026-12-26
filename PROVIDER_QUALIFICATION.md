# HomePKI Manager — Provider Qualification

Milestone: v0.8.0-F10
Qualification date: 2026-12-15
Parent checkpoint: 2d937ebd72d84755a733d094c3eaa8de20831df5

## 1. Scope

Qualification covers:

- Provider-neutral contracts.
- Canonical certificate records and assessments.
- Read-only provider capability declarations.
- UCM adapter translation.
- Immutable provider registration.
- Guarded inventory retrieval.
- Evidence integrity.
- Resource accounting.
- Adversarial validation.
- Concurrent execution.
- Fuzz testing.
- Live UCM interoperability.
- Go vulnerability analysis.

It does not constitute production deployment approval.

## 2. Environment

Operating system architecture: Linux amd64.

Qualified compiler versions:

- Go 1.22.2
- Go 1.27.5

Original module compatibility: Go 1.22.

Vulnerability scanner: govulncheck v1.11.0.

External Go module dependencies: none.

Laboratory provider: UCM 3.9.

Laboratory HTTPS origin: localhost, port 8443.

The laboratory HTTPS origin must be reached through the
existing isolated laboratory connection.

No production endpoint is required for qualification.

## 3. Statement coverage

Final provider coverage:

| Package | Coverage |
|---|---:|
| providers | 93.2% |
| providers/ucm | 93.0% |
| providers/ucmadapter | 90.7% |
| Combined provider packages | 92.7% |

Coverage measures executed statements.

It does not establish exhaustive branch coverage or
the absence of security defects.

## 4. F10 fuzz qualification

| Target | Reported executions |
|---|---:|
| FuzzCanonicalRecord | 6663660 |
| FuzzCanonicalComparison | 4557711 |
| FuzzCanonicalIdentity | 1333579 |
| FuzzCanonicalResourceBudget | 100805 |
| FuzzAdapterCertificate | 384652 |
| FuzzAdapterPrivateKey | 1693385 |
| Total | 14733792 |

All six targets passed.

Initial resource-budget fuzzing reported unusually low
execution throughput.

A supplemental fixed-count run disabled fuzz minimization
and completed 100000 additional executions successfully.

Supplemental resource qualification:

- Execution rate: 49651 per second.
- Test duration: 2.017 seconds.
- Maximum reported resident memory: 110056 KiB.
- No swaps.
- Successful exit status.
- Source manifest unchanged.

This supports qualification of the resource validator but
does not conclusively identify the cause of the earlier
fuzz-worker slowdown.

Fuzz execution counts are not counts of unique inputs.

## 5. Concurrent execution

Registry qualification:

- 32 concurrent discovery workers.
- 3200 discovery iterations.
- Independent descriptor ownership.

Inventory service qualification:

- Eight independent simulated providers.
- 32 completed inventory requests.
- Peak global concurrency of four.
- Per-provider concurrency limit of one.

Extended race qualification:

- Twenty shuffled canonical and adapter regression runs.

Final live race qualification:

- Five canonical live runs.
- Five registered inventory live runs.

All reported successful completion without race detector
findings.

## 6. Live inventory results

| Metric | Result |
|---|---:|
| Certificate fixtures | 13 |
| Logical registered providers | 2 |
| Unique canonical identities | 26 |
| Comparison properties | 195 |
| Matched | 162 |
| Mismatched | 0 |
| Unavailable | 20 |
| Not applicable | 13 |
| Applicable match coverage | 89.01% |
| DER-backed validity | 13 |
| Identified algorithms | 13 |
| Native key support | 12 |
| Stored key classifications | 10 |
| Inconsistent key classifications | 3 |
| Preliminary key candidates | 9 |
| Reported revoked certificates | 1 |
| Trusted endpoints | 0 |
| DER UPN missing from API | 1 |

The UCM laboratory includes RSA, ECC, ML-DSA, wildcard,
multiple DNS, IPv4, IPv6, email, URI and UPN fixtures.

The ML-DSA fixture is identified without claiming native
cryptographic support.

The unavailable API UPN value is not promoted to a
successful metadata match.

Both compiler versions passed live qualification.

## 7. Canonical serialization

The final live canonical inventory was 50236 bytes.

Combined two-provider inventory sizes observed during the
dual-compiler qualification were 100601 and 100549 bytes.

Serialized sizes can vary with timestamp representation.

Record equivalence and JSON round-trip validation passed.

The two logical providers share the same isolated UCM client.

This verifies provider-scoped identity and independent
record ownership, not isolation between physical CA servers.

## 8. Vulnerability qualification

Scanner: govulncheck v1.11.0.

Compiler: Go 1.27.5.

Database updated: 2026-12-11 21:51:05 UTC.

| Scan | Exit status | Reported findings |
|---|---:|---:|
| Original source module | 0 | 0 |
| Modern analysis module | 0 | 0 |
| Application binary | 0 | 0 |
| Canonical provider test binary | 0 | 0 |
| UCM provider test binary | 0 | 0 |
| UCM adapter test binary | 0 | 0 |

All six scans reported no vulnerabilities.

The modern analysis module was external to the repository.

The original go.mod was preserved.

These findings are specific to the scanner database,
analysis scope and build environment at qualification time.

## 9. Qualification report reference

Reports are stored outside the repository under:

    Private development qualification archive (not distributed)

Principal evidence directories:

| Phase | Report directory |
|---|---|
| F10G-2A | F10G-2A-20261215-170800 |
| F10G-2B | F10G-2B-20261215-171036 |
| F10G-3A | F10G-3A-20261215-171335 |
| F10G-3A-R1 | F10G-3A-R1-20261215-172312 |
| F10G-3B | F10G-3B-20261215-173107 |
| F10G-4 | F10G-4-20261215-173352 |

The F10G-3A development source manifest identifies the
50 qualified development files.

F10G-3B and F10G-4 verified that source manifest.

F10G-3B retained checksums for eleven report artifacts.

F10G-4 retained checksums for twenty report and binary
artifacts.

Reports and test binaries are development evidence and
must not be confused with production release artifacts.

## 10. Reproducing offline qualification

Run from the development repository.

Disable all live qualification flags:

    export UCM_LAB_TEST=0
    export UCM_CANONICAL_LAB_TEST=0

Baseline compiler regression:

    GOTOOLCHAIN=local /usr/bin/go test ./... \
        -mod=readonly -count=1

Modern compiler regression:

    GOTOOLCHAIN=go1.27.5 /usr/bin/go test ./... \
        -mod=readonly -count=1

Extended race qualification:

    GOTOOLCHAIN=go1.27.5 /usr/bin/go test -race \
        ./providers ./providers/ucmadapter \
        -count=20 -shuffle=on -timeout=180s

Static analysis:

    GOTOOLCHAIN=go1.27.5 /usr/bin/go vet ./...

## 11. Reproducing fuzz qualification

Example:

    GOTOOLCHAIN=go1.27.5 GOMAXPROCS=2 \
        /usr/bin/go test ./providers \
        -run '^$' \
        -fuzz '^FuzzCanonicalRecord$' \
        -fuzztime=60s \
        -parallel=2 \
        -timeout=180s \
        -count=1

Each fuzz target must be run independently.

Resource-budget supplemental qualification:

    GOTOOLCHAIN=go1.27.5 GOMAXPROCS=2 \
        /usr/bin/go test ./providers \
        -run '^$' \
        -fuzz '^FuzzCanonicalResourceBudget$' \
        -fuzztime=100000x \
        -fuzzminimizetime=0 \
        -parallel=2 \
        -timeout=300s \
        -count=1

Preserve failing corpus inputs for regression testing.

## 12. Reproducing live qualification

Prerequisites:

- Isolated UCM laboratory running.
- Existing laboratory HTTPS tunnel available.
- Trusted laboratory TLS certificate.
- Valid read-only laboratory API credential.
- Original thirteen-certificate fixture inventory.

Live qualification must not target production infrastructure.

Supply the laboratory credential and trust certificate using
the existing opt-in test environment.

Original engine test:

    UCM_LAB_TEST=1
    UCM_CANONICAL_LAB_TEST=0
    UCM_LAB_FIXTURE_MODE=extended

    TestLiveUCMLab

Canonical adapter tests:

    UCM_LAB_TEST=0
    UCM_CANONICAL_LAB_TEST=1

    TestLiveCanonicalUCM
    TestLiveRegisteredUCM

Live credentials must not be committed or written into
qualification documentation.

Certificate health classifications are time-dependent.

The historical fixture expectations may require controlled
fixture recreation if certificates age beyond their
original qualification windows.

## 13. Checkpoint qualification criteria

Before creating the F10 Git checkpoint:

- Verify the original development source manifest.
- Verify the final security qualification reports.
- Preserve the existing tracked source.
- Complete the documentation review.
- Repeat offline regression with both compilers.
- Verify static analysis.
- Stage only intended development files and documentation.
- Review staged changes.
- Create a local Git checkpoint.
- Create and verify a recovery bundle.
- Perform a separate restoration test.

The F10 checkpoint remains a development milestone.

Production installation and lifecycle functionality remain
outside its scope.
