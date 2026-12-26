"use strict";

(() => {
    const PAGE_SIZE = 25;
    const MAX_RECORDS = 10000;
    const MAX_PROVIDERS = 512;
    const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
    const REQUEST_TIMEOUT_MS = 25000;

    const el = id => document.getElementById(id);

    let operatorToken = "";
    let providerList = [];
    let records = [];
    let visibleRecords = [];

    const lifecycleStatuses = new Set([
        "valid",
        "expiring",
        "critical",
        "expired",
        "revoked",
        "not_yet_valid",
        "unknown"
    ]);

    const filterIDs = [
        "provider-search",
        "provider-health-filter",
        "provider-algorithm-filter",
        "provider-pqc-filter",
        "provider-filter-reset"
    ];
    let page = 0;
    let active = null;

    const statuses = {
        valid: "Valid",
        expiring: "Expiring",
        critical: "Critical",
        expired: "Expired",
        revoked: "Revoked",
        not_yet_valid: "Not yet valid",
        unknown: "Unknown",
        passed: "Passed",
        failed: "Failed",
        not_evaluated: "Not evaluated",
        metadata_only: "Metadata only",
        fingerprint_verified: "Fingerprint verified",
        x509_parsed: "X.509 parsed",
        metadata_verified: "Metadata verified",
        algorithm_unsupported: "Algorithm unsupported",
        metadata_mismatch: "Metadata mismatch",
        invalid: "Invalid",
        not_applicable: "Not applicable",
        ca_inventory: "CA inventory",
        tls_endpoint: "TLS endpoint",
        provider_api: "Provider-reported",
        certificate_der: "Certificate-derived (DER)",
        hardware_backed: "Hardware-backed",
        healthy: "Healthy",
        warning: "Warning",
        available: "Available",
        unavailable: "Unavailable",
        stored: "Stored",
        external: "External",
        consistent: "Consistent",
        inconsistent: "Inconsistent",
        indeterminate: "Indeterminate",
        match: "Match",
        mismatch: "Mismatch",
        unrecognized: "Unrecognized"
    };

    function object(value) {
        return value &&
            typeof value === "object" &&
            !Array.isArray(value) ? value : null;
    }

    function display(value) {
        if (value === null ||
            value === undefined ||
            value === "") {
            return "Unavailable";
        }

        if (typeof value === "boolean") {
            return value ? "Yes" : "No";
        }

        if (typeof value === "number") {
            return Number.isFinite(value) ?
                String(value) : "Unavailable";
        }

        if (typeof value === "string") {
            return value;
        }

        if (Array.isArray(value)) {
            return value.length ?
                value.map(display).join(", ") : "None";
        }

        return "Unavailable";
    }

    function status(value) {
        if (typeof value !== "string") {
            return "Unavailable";
        }

        return Object.hasOwn(statuses, value) ?
            statuses[value] : display(value);
    }

    // Every certificate-derived value is rendered
    // through textContent, never HTML interpretation.
    function node(tag, value, cls) {
        const n = document.createElement(tag);

        if (value !== undefined) {
            n.textContent = display(value);
        }

        if (cls) {
            n.className = cls;
        }

        return n;
    }

    function fields(parent, values) {
        const dl = node("dl");

        for (const [label, value] of Object.entries(values)) {
            dl.append(
                node("dt", label),
                node("dd", display(value))
            );
        }

        parent.append(dl);
    }

    function section(parent, title, values) {
        parent.append(node("h4", title));

        fields(parent, values);
    }

    function evidence(parent, title, metadata) {
        if (!object(metadata)) return;

        const san = object(metadata.sans) || {};
        const crypto = object(metadata.cryptography) || {};

        section(parent, title, {
            "Evidence": status(metadata.evidence),
            "Common name": metadata.common_name,
            "Subject": metadata.subject,
            "Issuer": metadata.issuer,
            "Serial number": metadata.serial_number,
            "SHA-256 fingerprint": metadata.fingerprint_sha256,
            "DNS names": san.dns_names,
            "IP addresses": san.ip_addresses,
            "Email addresses": san.email_addresses,
            "URIs": san.uris,
            "UPNs": san.upns,
            "Algorithm family": crypto.family,
            "Public-key algorithm": crypto.algorithm,
            "Public-key size (bits)": crypto.public_key_bits,
            "Encoded key size (bits)": crypto.encoded_key_bits,
            "Curve": crypto.curve,
            "Public-key OID": crypto.public_key_oid,
            "Signature algorithm": crypto.signature_algorithm,
            "Post-quantum": crypto.post_quantum,
            "Security category": crypto.security_category,
            "Hybrid role": crypto.hybrid_role,
            "Algorithm identified": crypto.algorithm_identified,
            "Native key supported": crypto.native_key_supported,
            "Cryptographic conflicts": crypto.conflicts,
            "Cryptographic warnings": crypto.warnings
        });
    }

    function healthClass(health) {
        const h = object(health) || {};

        if (h.status === "valid" &&
            h.severity === "healthy") {
            return "healthy";
        }

        if (h.severity === "warning") {
            return "warning";
        }

        if (h.severity === "critical") {
            return "critical";
        }

        return "unknown";
    }

    // Preserve the displayed evidence classification.
    // Reported claims may provide context, but must not
    // replace an absent independent assessment.
    function postQuantumSummary(crypto, reported) {
        if (typeof crypto.post_quantum === "boolean") {
            return crypto.post_quantum;
        }

        const reportedMetadata = object(reported) || {};
        const reportedCrypto =
            object(reportedMetadata.cryptography) || {};

        if (typeof reportedCrypto.post_quantum === "boolean") {
            return "Unknown (provider-reported: " +
                (reportedCrypto.post_quantum ? "Yes" : "No") +
                ")";
        }

        return "Unknown";
    }

    function renderCertificate(record) {
        const d = object(record.details) || {};

        const metadata =
            object(d.inspected) ||
            object(d.observed) ||
            object(d.reported) ||
            {};

        const health = object(d.health) || {};
        const trust = object(d.trust) || {};
        const validity = object(d.validity) || {};
        const crypto = object(metadata.cryptography) || {};
        const inspection = object(d.inspection) || {};
        const key = object(d.private_key) || {};
        const comparison = object(d.comparison) || {};
        const revocation = object(health.revocation) || {};

        const card = node("article", undefined, "provider-card");

        const head = node("header");
        const title = node("div");

        title.append(
            node(
                "h3",
                metadata.common_name ||
                metadata.subject ||
                record.identity.record_id
            ),
            node(
                "p",
                `${record.identity.provider_id} · Record ${record.identity.record_id}`
            )
        );

        head.append(
            title,
            node(
                "span",
                "Lifecycle: " + status(health.status),
                "badge " + healthClass(health)
            )
        );

        card.append(head);

        fields(card, {
            "Issuer": metadata.issuer,
            "Expires": validity.not_after,
            "Days remaining": health.days_remaining,
            "Public-key algorithm":
                crypto.algorithm || crypto.family || "Unknown",
            "Public-key size (bits)": crypto.public_key_bits,
            "Post-quantum": postQuantumSummary(crypto, d.reported),
            "Chain verification": status(trust.chain),
            "Inspection": status(inspection.status),
            "Displayed evidence": status(metadata.evidence),
            "Metadata mismatches":
                object(d.comparison)
                    ? comparison.mismatched
                    : "Not evaluated"
        });

        const more = node("details");

        more.append(node("summary", "Certificate evidence and assessments"));

        section(more, "Record and display provenance", {
            "Certificate source": status(record.source),
            "Displayed evidence": status(metadata.evidence),
            "Expiration evidence": status(validity.evidence)
        });

        evidence(more, "Provider-reported metadata", d.reported);

        evidence(more, "Independently inspected metadata", d.inspected);

        evidence(more, "Observed endpoint metadata", d.observed);

        section(more, "Validity and health", {
            "Validity evidence": status(validity.evidence),
            "Not before": validity.not_before,
            "Not after": validity.not_after,
            "Health status": status(health.status),
            "Severity": status(health.severity),
            "Evaluated at": health.evaluated_at,
            "Validity consistency": status(health.validity_consistency),
            "Upstream status": health.upstream_status,
            "Archived": health.archived,
            "Revocation evidence": status(revocation.evidence),
            "Revoked": revocation.revoked,
            "Revocation reason": revocation.reported_reason,
            "Health warnings": health.warnings
        });

        section(more, "Trust and inspection", {
            "Trust evidence": status(trust.evidence),
            "Chain verification": status(trust.chain),
            "Hostname verification": status(trust.hostname),
            "Reference hostname": trust.reference_hostname,
            "Trust evaluated at": trust.evaluated_at,
            "Inspection status": status(inspection.status),
            "Fingerprint verified": inspection.fingerprint_verified,
            "X.509 parsed": inspection.x509_parsed,
            "DER size (bytes)": inspection.der_size,
            "Inspection warnings": inspection.warnings
        });

        section(more, "Private-key metadata assessments", {
            "Evidence": status(key.evidence),
            "Status": status(key.status),
            "Availability": status(key.availability),
            "Storage": status(key.storage),
            "Consistency": status(key.consistency),
            "Reported private key availability": key.reported_has_private_key,
            "Provider key candidate": key.provider_key_candidate,
            "Possession verification": status(key.possession),
            "Renewal eligibility assessment": status(key.renewal_eligibility),
            "Warnings": key.warnings
        });

        section(more, "Metadata comparison", {
            "Compared": comparison.compared,
            "Matched": comparison.matched,
            "Mismatched": comparison.mismatched,
            "Unavailable": comparison.unavailable,
            "Not applicable": comparison.not_applicable
        });

        if (Array.isArray(comparison.properties)) {
            const dl = node("dl");

            for (const property of comparison.properties) {
                if (!object(property)) continue;

                dl.append(
                    node("dt", property.property),
                    node("dd", status(property.status))
                );
            }

            more.append(dl);
        }

        card.append(more);

        return card;
    }

    function filterValue(id, fallback = "") {
        const control = el(id);

        return control &&
            typeof control.value === "string" &&
            control.value !== ""
                ? control.value
                : fallback;
    }

    function normalizedQuery(value, limit) {
        return typeof value === "string"
            ? value.slice(0, limit).trim().toLowerCase()
            : "";
    }

    function stringMatches(value, query) {
        if (typeof value === "string") {
            return value.toLowerCase().includes(query);
        }

        if (Array.isArray(value)) {
            return value.some(
                item =>
                    typeof item === "string" &&
                    item.toLowerCase().includes(query)
            );
        }

        return false;
    }

    function selectedMetadata(record) {
        const d = object(record.details) || {};

        return object(d.inspected) ||
            object(d.observed) ||
            object(d.reported) ||
            {};
    }

    function recordMatches(record, criteria) {
        const d = object(record.details) || {};
        const health = object(d.health) || {};
        const metadata = selectedMetadata(record);
        const crypto = object(metadata.cryptography) || {};

        const lifecycle = lifecycleStatuses.has(health.status)
            ? health.status
            : "unknown";

        if (criteria.health !== "all" &&
            lifecycle !== criteria.health) {
            return false;
        }

        const pqc = crypto.post_quantum === true
            ? "yes"
            : crypto.post_quantum === false
                ? "no"
                : "unknown";

        if (criteria.pqc !== "all" &&
            pqc !== criteria.pqc) {
            return false;
        }

        if (criteria.algorithm &&
            !stringMatches(crypto.algorithm, criteria.algorithm) &&
            !stringMatches(crypto.family, criteria.algorithm)) {
            return false;
        }

        if (!criteria.search) {
            return true;
        }

        const san = object(metadata.sans) || {};

        return [
            record.identity.record_id,
            record.identity.provider_id,
            metadata.common_name,
            metadata.subject,
            metadata.issuer,
            metadata.serial_number,
            metadata.fingerprint_sha256,
            san.dns_names,
            san.ip_addresses,
            san.email_addresses,
            san.uris,
            san.upns
        ].some(
            value => stringMatches(
                value,
                criteria.search
            )
        );
    }

    function selectedFilters() {
        return {
            search: normalizedQuery(
                filterValue("provider-search"), 128
            ),
            health: filterValue(
                "provider-health-filter", "all"
            ),
            algorithm: normalizedQuery(
                filterValue("provider-algorithm-filter"), 64
            ),
            pqc: filterValue(
                "provider-pqc-filter", "all"
            )
        };
    }

    function resetFilters() {
        const defaults = {
            "provider-search": "",
            "provider-health-filter": "all",
            "provider-algorithm-filter": "",
            "provider-pqc-filter": "all"
        };

        for (const [id, value] of Object.entries(defaults)) {
            const control = el(id);

            if (control) {
                control.value = value;
            }
        }

        page = 0;
    }

    function filterChanged() {
        if (!operatorToken || active) return;

        page = 0;
        renderPage();
    }

    function controls() {
        const unlocked = operatorToken !== "";
        const busy = active !== null;

        el("provider-unlock-form").hidden = unlocked;
        el("provider-browser").hidden = !unlocked;
        el("provider-lock").hidden = !unlocked;

        el("provider-unlock").disabled = busy;
        el("provider-select").disabled =
            !unlocked || busy || providerList.length === 0;

        el("provider-refresh").disabled =
            !unlocked || busy || providerList.length === 0;

        el("provider-prev").disabled = busy || page === 0;

        el("provider-next").disabled =
            busy || (page + 1) * PAGE_SIZE >= visibleRecords.length;

        const topPrevious = el("provider-prev-top");
        const topNext = el("provider-next-top");

        if (topPrevious) {
            topPrevious.disabled =
                !unlocked || busy || page === 0;
        }

        if (topNext) {
            topNext.disabled =
                !unlocked || busy ||
                (page + 1) * PAGE_SIZE >= visibleRecords.length;
        }

        for (const id of filterIDs) {
            const control = el(id);

            if (control) {
                control.disabled =
                    !unlocked || busy || records.length === 0;
            }
        }
    }

    function renderPage() {
        const fragment = document.createDocumentFragment();
        const criteria = selectedFilters();

        visibleRecords = records.filter(
            record => recordMatches(record, criteria)
        );

        const lastPage = Math.max(
            0,
            Math.ceil(visibleRecords.length / PAGE_SIZE) - 1
        );

        page = Math.min(page, lastPage);

        const offset = page * PAGE_SIZE;

        const end = Math.min(
            offset + PAGE_SIZE,
            visibleRecords.length
        );

        for (const record of visibleRecords.slice(offset, end)) {
            fragment.append(renderCertificate(record));
        }

        el("provider-cards").replaceChildren(fragment);

        el("provider-pagination").hidden =
            visibleRecords.length <= PAGE_SIZE;

        el("provider-page").textContent = visibleRecords.length
            ? `${offset + 1}–${end} of ${visibleRecords.length}`
            : "";

        const topNavigation =
            el("provider-pagination-top");

        const topPage =
            el("provider-page-top");

        if (topNavigation) {
            topNavigation.hidden =
                visibleRecords.length <= PAGE_SIZE;
        }

        if (topPage) {
            topPage.textContent =
                el("provider-page").textContent;
        }

        const counter = el("provider-filter-count");

        if (counter) {
            counter.textContent = records.length
                ? visibleRecords.length
                    ? `${visibleRecords.length} of ${records.length} certificates`
                    : `0 of ${records.length} certificates — no matches`
                : "";
        }

        controls();
    }

    function clearInventory() {
        records = [];
        visibleRecords = [];

        resetFilters();

        for (const id of [
            "provider-total",
            "provider-healthy",
            "provider-attention",
            "provider-unknown"
        ]) {
            el(id).textContent = "—";
        }

        renderPage();
    }

    function updateInventory() {
        const totals = {
            healthy: 0,
            attention: 0,
            unknown: 0
        };

        for (const record of records) {
            const d = object(record.details) || {};
            const cls = healthClass(d.health);

            if (cls === "healthy") {
                totals.healthy++;
            } else if (cls === "warning" || cls === "critical") {
                totals.attention++;
            } else {
                totals.unknown++;
            }
        }

        el("provider-total").textContent = String(records.length);
        el("provider-healthy").textContent = String(totals.healthy);
        el("provider-attention").textContent = String(totals.attention);
        el("provider-unknown").textContent = String(totals.unknown);

        page = 0;

        renderPage();
    }

    function lock(message = "Provider inventory is locked.") {
        if (active) {
            active.controller.abort();
        }

        active = null;
        operatorToken = "";
        providerList = [];

        el("provider-token").value = "";
        el("provider-select").replaceChildren();
        el("provider-select").value = "";

        clearInventory();

        el("provider-message").textContent = message;

        controls();
    }

    class APIError extends Error {
        constructor(code) {
            super("Provider request rejected");
            this.code = code;
        }
    }

    function current(run) {
        return active === run && operatorToken !== "";
    }

    async function readJSON(response) {
        const declared = response.headers.get("Content-Length");

        if (declared !== null &&
            Number(declared) > MAX_RESPONSE_BYTES) {
            throw new Error("Response limit exceeded");
        }

        if (!response.body) {
            throw new Error("Missing response");
        }

        const reader = response.body.getReader();

        const decoder = new TextDecoder("utf-8", {
            fatal: true
        });

        let length = 0;
        let text = "";

        try {
            while (true) {
                const chunk = await reader.read();

                if (chunk.done) break;

                length += chunk.value.byteLength;

                if (length > MAX_RESPONSE_BYTES) {
                    throw new Error("Response limit exceeded");
                }

                text += decoder.decode(chunk.value, {
                    stream: true
                });
            }

            text += decoder.decode();

            return JSON.parse(text);

        } finally {
            try {
                await reader.cancel();
            } catch (_) {
                // No response details are logged.
            }

            reader.releaseLock();
        }
    }

    async function request(run, path, providerID) {
        if (!current(run)) {
            throw new Error("Inactive request");
        }

        const endpoint = new URL(path, window.location.href);

        if (endpoint.origin !== window.location.origin ||
            endpoint.protocol !== "https:") {
            throw new Error("HTTPS origin required");
        }

        if (providerID !== undefined) {
            endpoint.searchParams.set("provider_id", providerID);
        }

        const timer = setTimeout(() => {
            run.controller.abort();
        }, REQUEST_TIMEOUT_MS);

        try {
            const response = await fetch(endpoint, {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                redirect: "error",
                referrerPolicy: "no-referrer",
                signal: run.controller.signal,
                headers: {
                    Accept: "application/json",
                    Authorization: "Bearer " + operatorToken
                }
            });

            if (!current(run)) {
                throw new Error("Inactive request");
            }

            if (!response.ok) {
                throw new APIError(response.status);
            }

            const contentType =
                response.headers.get("Content-Type") || "";

            if (contentType.split(";")[0].trim().toLowerCase() !==
                "application/json") {
                throw new Error("Unexpected response type");
            }

            const result = await readJSON(response);

            if (!current(run)) {
                throw new Error("Inactive request");
            }

            return result;

        } finally {
            clearTimeout(timer);
        }
    }

    function validID(value) {
        return typeof value === "string" &&
            /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
    }

    function validateDiscovery(data) {
        if (!object(data) ||
            data.ok !== true ||
            !Array.isArray(data.providers) ||
            data.providers.length > MAX_PROVIDERS ||
            data.total !== data.providers.length) {
            throw new Error("Invalid provider discovery");
        }

        const seen = new Set();

        for (const entry of data.providers) {
            const identity = object(entry) &&
                object(entry.identity);

            if (!identity ||
                !validID(identity.instance_id) ||
                !validID(identity.kind) ||
                seen.has(identity.instance_id) ||
                !Array.isArray(entry.capabilities) ||
                !entry.capabilities.includes("inventory")) {
                throw new Error("Invalid provider descriptor");
            }

            seen.add(identity.instance_id);
        }

        return data.providers;
    }

    function validateInventory(data, providerID) {
        if (!object(data) ||
            data.ok !== true ||
            data.complete !== true ||
            data.provider_id !== providerID ||
            !Array.isArray(data.certificates) ||
            data.certificates.length > MAX_RECORDS ||
            data.total !== data.certificates.length) {
            throw new Error("Invalid provider inventory");
        }

        const seen = new Set();

        for (const record of data.certificates) {
            const identity = object(record) &&
                object(record.identity);

            if (!identity ||
                identity.provider_id !== providerID ||
                typeof identity.record_id !== "string" ||
                identity.record_id.length === 0 ||
                seen.has(identity.record_id) ||
                !["ca_inventory", "tls_endpoint"].includes(
                    record.source
                )) {
                throw new Error("Invalid certificate identity");
            }

            seen.add(identity.record_id);
        }

        return data.certificates;
    }

    async function loadInventory(run, id) {
        clearInventory();

        el("provider-message").textContent =
            "Retrieving provider certificates…";

        const data = await request(
            run,
            "api/providers/inventory",
            id
        );

        records = validateInventory(data, id);

        updateInventory();

        el("provider-message").textContent =
            records.length ?
                "Provider inventory refreshed." :
                "This provider has no certificate records.";
    }

    async function runAction(action) {
        if (active || !operatorToken) return;

        const run = {
            controller: new AbortController()
        };

        active = run;

        controls();

        try {
            await action(run);

        } catch (error) {
            if (active !== run) return;

            clearInventory();

            if (error instanceof APIError &&
                error.code === 403) {
                lock("Operator access denied. Unlock inventory to retry.");
                return;
            }

            if (error instanceof APIError &&
                error.code === 429) {
                el("provider-message").textContent =
                    "Provider inventory is busy. Retry shortly.";

            } else if (error instanceof APIError &&
                error.code === 504) {
                el("provider-message").textContent =
                    "Provider inventory timed out. Retry shortly.";

            } else if (error instanceof APIError &&
                error.code === 404) {
                el("provider-message").textContent =
                    "Provider inventory is unavailable or not enabled.";

            } else {
                el("provider-message").textContent =
                    "Provider request failed. No inventory is displayed.";
            }

        } finally {
            if (active === run) {
                active = null;
                controls();
            }
        }
    }

    async function unlock(event) {
        event.preventDefault();

        if (active || operatorToken) return;

        const entered = el("provider-token").value;

        el("provider-token").value = "";

        if (window.location.protocol !== "https:") {
            lock("HTTPS is required for provider authorization.");
            return;
        }

        if (!/^[0-9a-f]{64}$/.test(entered)) {
            lock("Enter a valid 64-character operator token.");
            return;
        }

        operatorToken = entered;

        el("provider-message").textContent =
            "Discovering authorized providers…";

        await runAction(async run => {
            const data = await request(run, "api/providers");

            providerList = validateDiscovery(data);

            const select = el("provider-select");

            select.replaceChildren();

            for (const provider of providerList) {
                const id = provider.identity.instance_id;

                const option = node(
                    "option",
                    `${id} (${provider.identity.kind})`
                );

                option.value = id;

                select.append(option);
            }

            if (providerList.length === 0) {
                el("provider-message").textContent =
                    "No certificate providers are configured.";
                return;
            }

            select.value = providerList[0].identity.instance_id;

            await loadInventory(run, select.value);
        });
    }

    function refresh() {
        const id = el("provider-select").value;

        if (!providerList.some(
            p => p.identity.instance_id === id
        )) {
            return;
        }

        return runAction(run => loadInventory(run, id));
    }

    el("provider-unlock-form").addEventListener("submit", unlock);

    el("provider-lock").addEventListener("click", () => lock());

    el("provider-refresh").addEventListener("click", refresh);

    el("provider-select").addEventListener("change", refresh);

    function changePage(delta, fromBottom = false) {
        if (!operatorToken || active) return;

        const next = page + delta;

        const lastPage = Math.max(
            0,
            Math.ceil(visibleRecords.length / PAGE_SIZE) - 1
        );

        if (next < 0 || next > lastPage) {
            return;
        }

        page = next;

        renderPage();

        if (fromBottom) {
            const navigation =
                el("provider-pagination-top");

            if (navigation && !navigation.hidden) {
                if (typeof navigation.focus === "function") {
                    navigation.focus({ preventScroll: true });
                }

                if (
                    typeof navigation.scrollIntoView === "function"
                ) {
                    navigation.scrollIntoView({
                        block: "start",
                        behavior: "instant"
                    });
                }
            }
        }
    }

    el("provider-prev").addEventListener(
        "click", () => changePage(-1, true)
    );

    el("provider-next").addEventListener(
        "click", () => changePage(1, true)
    );

    const topPrevious = el("provider-prev-top");
    const topNext = el("provider-next-top");

    if (topPrevious) {
        topPrevious.addEventListener(
            "click", () => changePage(-1)
        );
    }

    if (topNext) {
        topNext.addEventListener(
            "click", () => changePage(1)
        );
    }

    for (const id of [
        "provider-search",
        "provider-algorithm-filter"
    ]) {
        const control = el(id);

        if (control) {
            control.addEventListener("input", filterChanged);
        }
    }

    for (const id of [
        "provider-health-filter",
        "provider-pqc-filter"
    ]) {
        const control = el(id);

        if (control) {
            control.addEventListener("change", filterChanged);
        }
    }

    const filterReset = el("provider-filter-reset");

    if (filterReset) {
        filterReset.addEventListener("click", () => {
            if (!operatorToken || active) return;

            resetFilters();
            renderPage();
        });
    }

    window.addEventListener("pagehide", () => lock());

    lock();
})();
