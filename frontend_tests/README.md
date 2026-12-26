# HomePKI Manager frontend qualification

The frontend uses dependency-free JavaScript.

## Contract tests

Run from the repository root:

    node --test frontend_tests/provider_inventory.test.cjs

These tests use a simulated DOM and synthetic API responses.

## Real-browser qualification

Requirements:

- Bash
- Node.js with built-in fetch and WebSocket
- Google Chrome
- OpenSSL
- GNU timeout and checksum utilities

Run as an ordinary non-root user:

    mkdir -p "$HOME/homepki-browser-reports"

    frontend_tests/run-provider-browser-qualification.sh \
        "$HOME/homepki-browser-reports/run-$(date -u +%Y%m%d-%H%M%S)"

The report directory must not already exist.

No npm packages or browser drivers are required.

## Test coverage

- Operator authorization and inventory locking
- HTTPS-only operator credential transmission
- Same-origin API requests
- Legacy inventory credential isolation
- Literal rendering of untrusted certificate metadata
- Provider record isolation
- Missing metadata and verification distinctions
- Local search and combined filters
- Post-quantum tri-state filtering
- Synchronized pagination
- Keyboard focus management
- Responsive desktop, tablet and mobile layouts
- Expandable certificate evidence

## Isolation and limitations

The browser harness uses synthetic provider responses,
loopback servers and a disposable Chrome profile.

An ephemeral self-signed certificate is used with a
public-key-specific Chrome certificate error exception.

Permanent browser and system trust stores are not changed.

These tests do not establish production certificate-chain
trust or actual Zoraxy reverse-proxy interoperability.

Never substitute genuine production or UCM credentials.

The temporary browser profile and certificate private key
are removed during normal cleanup. Abrupt process or
system termination may require manual cleanup.

## Report artifacts

- Browser test results
- Synthetic request audit
- Twelve desktop, tablet and mobile screenshots
- Browser diagnostic log
- SHA-256 report manifest

Keep report directories outside the repository.

## Qualification provenance

The permanent harness preserves the qualified F13A-3D
browser qualification source.

The historical F13A-2B success marker is retained to
preserve the qualified browser harness unchanged.


## Integrated application and live UCM qualification

The v0.8.0 development preview provides read-only certificate
inventory. Issuance, renewal, deployment, private-key exports
and DNS changes are outside this qualified frontend scope.

### Qualification layers

- Dependency-free JavaScript contract tests.
- Real Chrome qualification using synthetic loopback HTTPS.
- Integrated Go application qualification using its embedded
  frontend router, actual HTTP authorization and canonical
  provider inventory.
- Explicitly enabled live laboratory qualification using
  actual UCM certificate records and protected credentials.

The integrated synthetic application test is disabled during
ordinary Go regression runs.

Enable it explicitly with:

    HOMEPKI_PROVIDER_APP_BROWSER_TEST=1
    HOMEPKI_PROVIDER_APP_BROWSER_REPORT=/absolute/report/directory

Run TestIntegratedProviderApplicationBrowser with go test.
The report directory must be prepared before execution.

### Live laboratory execution

TestLiveProviderApplicationBrowser is disabled by default.

The live test requires explicit opt-in through:

    HOMEPKI_PROVIDER_APP_BROWSER_LIVE_TEST=1

It also requires the validated laboratory fixture path and
explicit non-root browser execution parameters.

The protected fixture must use a root-owned private directory
with protected configuration, transport CA, credential and
authorization files.

The browser process must run without root credentials.
Chrome's sandbox must not be disabled.

Use a short private temporary browser working directory.
Long report-directory paths can exceed Chrome's internal
Unix socket pathname limits.

The upstream UCM API credential is never supplied to the
browser. A separate temporary operator credential is used
for downstream application authorization.

The HTTPS test frontend uses an ephemeral certificate
and a scoped browser SPKI exception inside a disposable
Chrome profile. Permanent browser trust is not modified.

The qualification harness must remove temporary credentials,
test binaries and browser profiles after execution.

Use only the dedicated read-only laboratory UCM credential.
Never substitute an administrative or production API key.

### Evidence interpretation

Provider-reported metadata and independently inspected
certificate metadata remain separate.

Structural identification of a public-key algorithm does
not imply native cryptographic support.

A missing independent post-quantum classification remains
unknown. Provider-reported classification may be displayed
as explicitly attributed context, but does not replace the
independent assessment.

A certificate containing an ML-DSA public key does not imply
that its issuer signature or certificate chain is post-quantum.

The post-quantum filter uses the classification from the
displayed evidence source.

Certificate-derived UPN values remain distinct from email
addresses and provider-reported SAN metadata.

Certificate lifecycle status does not establish certificate
chain verification or hostname verification.

### Qualification record

The isolated UCM laboratory qualification was completed
on 2026-12-16 using Go 1.22.2 and Go 1.27.5.

Both toolchains successfully rendered all 13 genuine
laboratory certificate records in Chrome.

The qualification verified:

- Embedded application rendering.
- Independent operator authorization.
- Protected upstream credential loading.
- Verified laboratory TLS transport.
- Certificate evidence and provenance presentation.
- Post-quantum algorithm identification boundaries.
- Independent UPN SAN presentation.
- Local certificate searches and filtering.
- Responsive mobile rendering.
- Inventory clearing on lock.
- Rejection of incorrect operator credentials.
- Temporary browser and credential cleanup.
- Preservation of all 15 managed certificate file checksums.

Qualification reports:

- F13B-3C-20261216-130938
- F13B-3D-20261216-131320

The full live application qualification uses an HTTPS
test server with the real embedded application router.

Actual Zoraxy SDK startup, plugin registration and
reverse-proxy integration require separate qualification.

Frontend feature freeze applies to the current v0.8.0
read-only development scope.
