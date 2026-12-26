"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const https = require("node:https");
const { spawn } = require("node:child_process");
const { once } = require("node:events");

const [
    repo,
    report,
    work,
    chromePath,
    pin
] = process.argv.slice(2);

const token = "12ab".repeat(16);

const injection =
    '<img src=x onerror="window.__homepkiInjection=1">';

const prefix = "/plugin/homepki/";

const requests = [];

let rejectAuthorization = false;

let browser;
let socket;
let secureServer;
let insecureServer;

const pending = new Map();

let sequence = 0;

const runtimeErrors = [];

const sleep = ms =>
    new Promise(resolve => setTimeout(resolve, ms));

function pass(message) {
    console.log(message + ": PASS");
}

function descriptor(id) {
    return {
        identity: {
            instance_id: id,
            kind: "ucm"
        },
        capabilities: [
            "inventory",
            "health_assessment",
            "cryptographic_metadata"
        ]
    };
}

function record(id, index) {
    const name =
        id === "lab-one" && index === 1
            ? injection
            : `${id}-${index}.example.test`;

    const status =
        index % 3 === 0
            ? "unknown"
            : index % 3 === 1
                ? "valid"
                : "expiring";

    const severity =
        status === "unknown"
            ? "unknown"
            : status === "valid"
                ? "healthy"
                : "warning";

    return {
        identity: {
            provider_id: id,
            record_id: String(index)
        },
        source: "ca_inventory",
        details: {
            reported: {
                evidence: "provider_api",
                common_name: name,
                subject: `CN=${name}`,
                issuer: "CN=Synthetic Laboratory CA",
                serial_number: String(index),
                sans: {
                    dns_names: [name],
                    ip_addresses: [],
                    email_addresses: [],
                    uris: [],
                    upns: []
                }
            },
            health: {
                status,
                severity,
                days_remaining:
                    status === "unknown" ? null : 45
            },
            inspection: {
                status: "metadata_only",
                fingerprint_verified: false,
                x509_parsed: false
            },
            trust: {
                chain: "not_evaluated",
                hostname: "not_evaluated"
            }
        }
    };
}

function inventory(id) {
    const count = id === "lab-one" ? 31 : 2;

    return {
        ok: true,
        provider_id: id,
        total: count,
        complete: true,
        certificates: Array.from(
            { length: count },
            (_, i) => {
                const r = record(id, i + 1);

                if (i === 1) {
                    r.details.reported.cryptography = {
                        family: "rsa",
                        algorithm: "RSA",
                        public_key_bits: 2048,
                        post_quantum: false
                    };

                    r.details.comparison = {
                        compared: 1,
                        matched: 1,
                        mismatched: 0,
                        unavailable: 0,
                        not_applicable: 0,
                        properties: []
                    };
                }

                if (i === 2) {
                    r.details.reported.cryptography = {
                        family: "ml_dsa",
                        algorithm: "ML-DSA-65",
                        post_quantum: true
                    };
                }

                return r;
            }
        )
    };
}

const assets = new Map([
    ["", ["index.html", "text/html; charset=utf-8"]],
    ["index.html", ["index.html", "text/html; charset=utf-8"]],
    ["style.css", ["style.css", "text/css; charset=utf-8"]],
    ["inventory.js", ["inventory.js", "text/javascript; charset=utf-8"]],
    ["provider_inventory.js", [
        "provider_inventory.js",
        "text/javascript; charset=utf-8"
    ]]
]);

function json(res, status, value) {
    res.writeHead(status, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
    });

    res.end(JSON.stringify(value));
}

function handler(transport) {
    return (req, res) => {
        const url = new URL(
            req.url,
            "https://localhost"
        );

        const authorized =
            req.headers.authorization ===
            `Bearer ${token}`;

        requests.push({
            transport,
            method: req.method,
            pathname: url.pathname,
            provider: url.searchParams.get("provider_id"),
            authorizationPresent:
                Boolean(req.headers.authorization),
            authorized
        });

        if (req.method !== "GET") {
            return json(res, 405, { ok: false });
        }

        if (!url.pathname.startsWith(prefix)) {
            return json(res, 404, { ok: false });
        }

        const relative =
            url.pathname.slice(prefix.length);

        if (assets.has(relative)) {
            const [filename, type] = assets.get(relative);

            res.writeHead(200, {
                "Content-Type": type,
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff"
            });

            return res.end(
                fs.readFileSync(
                    path.join(repo, "www", filename)
                )
            );
        }

        if (relative === "api/certificates") {
            return json(res, 200, {
                ok: true,
                complete: true,
                total: 0,
                certificates: []
            });
        }

        if (
            relative === "api/providers" ||
            relative === "api/providers/inventory"
        ) {
            if (!authorized || rejectAuthorization) {
                return json(res, 403, { ok: false });
            }

            if (relative === "api/providers") {
                return json(res, 200, {
                    ok: true,
                    total: 2,
                    providers: [
                        descriptor("lab-one"),
                        descriptor("lab-two")
                    ]
                });
            }

            const id =
                url.searchParams.get("provider_id");

            if (!["lab-one", "lab-two"].includes(id)) {
                return json(res, 404, { ok: false });
            }

            return json(res, 200, inventory(id));
        }

        return json(res, 404, { ok: false });
    };
}

async function listen(server) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");

    return server.address().port;
}

async function waitFor(
    predicate,
    label,
    timeout = 15000
) {
    const deadline = Date.now() + timeout;

    while (Date.now() < deadline) {
        if (await predicate()) {
            return;
        }

        await sleep(100);
    }

    throw new Error("Timeout: " + label);
}

function cdp(method, params = {}) {
    return new Promise((resolve, reject) => {
        const id = ++sequence;

        const timer = setTimeout(() => {
            pending.delete(id);
            reject(new Error("CDP timeout: " + method));
        }, 20000);

        pending.set(id, {
            resolve,
            reject,
            timer
        });

        socket.send(
            JSON.stringify({ id, method, params })
        );
    });
}

async function evaluate(expression) {
    const response = await cdp("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true
    });

    if (response.exceptionDetails) {
        throw new Error(
            "Browser evaluation failed: " + expression
        );
    }

    return response.result.value;
}

async function pageWait(expression, name) {
    await waitFor(
        async () => {
            try {
                return Boolean(
                    await evaluate(expression)
                );
            } catch (_) {
                return false;
            }
        },
        name
    );
}

async function screenshot(name) {
    const capture = await cdp(
        "Page.captureScreenshot",
        { format: "png" }
    );

    fs.writeFileSync(
        path.join(report, name),
        Buffer.from(capture.data, "base64")
    );

    pass("Screenshot " + name);
}

async function submitToken(value) {
    await evaluate(`
        (() => {
            const input =
                document.getElementById("provider-token");

            input.value = ${JSON.stringify(value)};

            input.dispatchEvent(new Event("input", {
                bubbles: true
            }));

            document.getElementById(
                "provider-unlock-form"
            ).requestSubmit();

            return true;
        })()
    `);
}

function providerRequests() {
    return requests.filter(
        r => r.pathname.startsWith(
            prefix + "api/providers"
        )
    );
}

async function navigate(url) {
    await cdp("Page.navigate", { url });

    await pageWait(`
        location.href === ${JSON.stringify(url)}
        && document.readyState === "complete"
        && !!document.getElementById("provider-token")
    `, "application page loaded");
}

async function run() {
    secureServer = https.createServer({
        cert: fs.readFileSync(
            path.join(work, "server.crt")
        ),
        key: fs.readFileSync(
            path.join(work, "server.key")
        )
    }, handler("https"));

    insecureServer =
        http.createServer(handler("http"));

    const securePort = await listen(secureServer);
    const insecurePort = await listen(insecureServer);

    const secureURL =
        `https://127.0.0.1:${securePort}${prefix}`;

    const insecureURL =
        `http://127.0.0.1:${insecurePort}${prefix}`;

    const profile = path.join(work, "profile");

    const log = fs.openSync(
        path.join(report, "chrome.log"),
        "w"
    );

    browser = spawn(chromePath, [
        "--headless=new",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=0",
        `--user-data-dir=${profile}`,
        `--ignore-certificate-errors-spki-list=${pin}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--disable-component-update",
        "--window-size=1440,1100",
        "about:blank"
    ], {
        stdio: ["ignore", log, log]
    });

    fs.closeSync(log);

    const portFile =
        path.join(profile, "DevToolsActivePort");

    await waitFor(
        () => {
            if (browser.exitCode !== null) {
                throw new Error(
                    "Chrome exited before initialization"
                );
            }

            return fs.existsSync(portFile);
        },
        "Chrome debugging endpoint"
    );

    const debugPort = Number(
        fs.readFileSync(portFile, "utf8")
            .split("\n")[0]
    );

    assert.ok(debugPort > 0 && debugPort < 65536);

    const tabs = await fetch(
        `http://127.0.0.1:${debugPort}/json/list`
    ).then(r => r.json());

    const tab = tabs.find(t => t.type === "page");

    assert.ok(tab);

    const debugURL =
        new URL(tab.webSocketDebuggerUrl);

    assert.equal(
        debugURL.hostname,
        "127.0.0.1"
    );

    assert.equal(
        Number(debugURL.port),
        debugPort
    );

    socket = new WebSocket(debugURL);

    await once(socket, "open");

    socket.addEventListener("message", event => {
        const message = JSON.parse(event.data);

        if (
            message.method ===
                "Runtime.exceptionThrown"
        ) {
            runtimeErrors.push(
                message.params.exceptionDetails.text
            );
        }

        if (!pending.has(message.id)) {
            return;
        }

        const request = pending.get(message.id);

        pending.delete(message.id);

        clearTimeout(request.timer);

        if (message.error) {
            request.reject(
                new Error(JSON.stringify(message.error))
            );
        } else {
            request.resolve(message.result);
        }
    });

    await cdp("Page.enable");
    await cdp("Runtime.enable");

    pass("Isolated Chrome initialized");

    await cdp("Emulation.setDeviceMetricsOverride", {
        width: 1440,
        height: 1100,
        deviceScaleFactor: 1,
        mobile: false
    });

    await navigate(secureURL);

    assert.equal(
        await evaluate("location.protocol"),
        "https:"
    );

    await waitFor(
        () => requests.some(
            r => r.pathname ===
                prefix + "api/certificates"
        ),
        "legacy inventory request"
    );

    await sleep(300);

    assert.equal(providerRequests().length, 0);

    pass("Locked page sends no provider requests");

    assert.equal(
        await evaluate(`
            !!document.getElementById("cards")
            && !!document.getElementById("refresh")
        `),
        true
    );

    pass("Legacy TLS inventory interface preserved");

    await screenshot("desktop-locked.png");

    await submitToken("invalid-token");

    await sleep(300);

    assert.equal(providerRequests().length, 0);

    pass("Invalid operator token not transmitted");

    await submitToken(token);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).textContent.includes("lab-one-2.example.test")
    `, "authenticated inventory rendering");

    assert.ok(
        providerRequests().some(
            r => r.pathname ===
                prefix + "api/providers"
                && r.authorized
        )
    );

    assert.ok(
        providerRequests().some(
            r => r.provider === "lab-one"
                && r.authorized
        )
    );

    pass("Authenticated same-origin provider discovery");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        25
    );

    pass("Desktop inventory pagination boundary");

    const presentation = await evaluate(`
        (() => {
            const cards = document.querySelectorAll(
                "#provider-cards article"
            );

            function field(card, name) {
                const label = Array.from(
                    card.querySelectorAll(":scope > dl > dt")
                ).find(n => n.textContent === name);

                return label
                    ? label.nextElementSibling.textContent
                    : null;
            }

            return {
                unknownAlgorithm:
                    field(cards[0], "Public-key algorithm"),
                unavailableSize:
                    field(cards[0], "Public-key size (bits)"),
                unavailableExpiration:
                    field(cards[0], "Expires"),
                unknownPQC:
                    field(cards[0], "Post-quantum"),
                absentComparison:
                    field(cards[0], "Metadata mismatches"),
                explicitFalse:
                    field(cards[1], "Post-quantum"),
                explicitZero:
                    field(cards[1], "Metadata mismatches"),
                displayedEvidence:
                    field(cards[0], "Displayed evidence"),
                blankFields: Array.from(
                    document.querySelectorAll(
                        "#provider-cards dd"
                    )
                ).filter(n => !n.textContent.trim()).length
            };
        })()
    `);

    assert.deepEqual(presentation, {
        unknownAlgorithm: "Unknown",
        unavailableSize: "Unavailable",
        unavailableExpiration: "Unavailable",
        unknownPQC: "Unknown",
        absentComparison: "Not evaluated",
        explicitFalse: "No",
        explicitZero: "0",
        displayedEvidence: "Provider-reported",
        blankFields: 0
    });

    pass("Explicit unknown and unavailable metadata");
    pass("Absent comparison distinct from zero mismatches");
    pass("Negative boolean distinct from unknown");
    pass("No blank certificate assessment values");

    await evaluate(`
        document.getElementById(
            "provider-browser"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("desktop-overview.png");


    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-cards"
            ).textContent.includes(
                ${JSON.stringify(injection)}
            )
        `),
        true
    );

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards img"
            ).length
        `),
        0
    );

    assert.equal(
        await evaluate(`
            window.__homepkiInjection === undefined
        `),
        true
    );

    pass("Untrusted certificate HTML remains literal text");

    assert.equal(
        await evaluate(`
            (() => {
                const token = ${JSON.stringify(token)};

                const stored = [
                    document.cookie,
                    JSON.stringify(localStorage),
                    JSON.stringify(sessionStorage),
                    location.href,
                    document.documentElement.outerHTML
                ];

                return stored.every(
                    value => !value.includes(token)
                );
            })()
        `),
        true
    );

    pass("Operator token absent from persistent browser storage and markup");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-token"
            ).value
        `),
        ""
    );

    pass("Operator token cleared from input");

    await evaluate(`
        document.getElementById(
            "provider-cards"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("desktop-unlocked.png");

    assert.equal(
        await evaluate(`
            document.documentElement.scrollWidth
            <= window.innerWidth + 1
        `),
        true
    );

    pass("Desktop layout has no horizontal overflow");

    await evaluate(`
        document.getElementById(
            "provider-next"
        ).click()
    `);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).textContent.includes(
            "lab-one-31.example.test"
        )
    `, "second inventory page");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        6
    );

    pass("Second page contains remaining six records");

    async function navigationState() {
        return evaluate(`
            (() => {
                const get = id => document.getElementById(id);

                return {
                    top: get("provider-page-top").textContent,
                    bottom: get("provider-page").textContent,
                    topPrevious: get("provider-prev-top").disabled,
                    bottomPrevious: get("provider-prev").disabled,
                    topNext: get("provider-next-top").disabled,
                    bottomNext: get("provider-next").disabled,
                    topHidden: get(
                        "provider-pagination-top"
                    ).hidden,
                    bottomHidden: get(
                        "provider-pagination"
                    ).hidden
                };
            })()
        `);
    }

    let navigation = await navigationState();

    assert.equal(navigation.top, "26–31 of 31");
    assert.equal(navigation.top, navigation.bottom);
    assert.equal(navigation.topPrevious, false);
    assert.equal(navigation.bottomPrevious, false);
    assert.equal(navigation.topNext, true);
    assert.equal(navigation.bottomNext, true);
    assert.equal(navigation.topHidden, false);
    assert.equal(navigation.bottomHidden, false);

    assert.equal(
        await evaluate(`
            document.activeElement.id
        `),
        "provider-pagination-top"
    );

    pass("Bottom pagination transfers focus to upper navigation");
    pass("Last-page boundaries synchronized");

    await evaluate(`
        document.getElementById(
            "provider-prev-top"
        ).click()
    `);

    navigation = await navigationState();

    assert.equal(navigation.top, "1–25 of 31");
    assert.equal(navigation.top, navigation.bottom);
    assert.equal(navigation.topPrevious, true);
    assert.equal(navigation.bottomPrevious, true);
    assert.equal(navigation.topNext, false);
    assert.equal(navigation.bottomNext, false);

    pass("Upper navigation returns to first page");

    await evaluate(`
        document.getElementById(
            "provider-pagination-top"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("desktop-page-navigation.png");

    for (const width of [320, 390, 768, 1024, 1440]) {
        await cdp("Emulation.setDeviceMetricsOverride", {
            width,
            height: width < 600 ? 844 : 1100,
            deviceScaleFactor: 1,
            mobile: width < 600
        });

        await sleep(200);

        const layout = await evaluate(`
            ({
                viewport: window.innerWidth,
                documentWidth:
                    document.documentElement.scrollWidth,
                navigationWidth:
                    document.getElementById(
                        "provider-pagination-top"
                    ).getBoundingClientRect().width
            })
        `);

        assert.equal(layout.viewport, width);

        assert.ok(
            layout.documentWidth <= layout.viewport + 1,
            "Horizontal overflow at " + width + " pixels"
        );

        assert.ok(
            layout.navigationWidth <= layout.viewport,
            "Navigation overflow at " + width + " pixels"
        );

        pass("Responsive layout at " + width + " pixels");

        if (width === 390) {
            await evaluate(`
                document.getElementById(
                    "provider-pagination-top"
                ).scrollIntoView({block:"start"})
            `);

            await screenshot("mobile-page-navigation.png");
        }

        if (width === 768) {
            await evaluate(`
                document.getElementById(
                    "provider-pagination-top"
                ).scrollIntoView({block:"start"})
            `);

            await screenshot("tablet-page-navigation.png");
        }
    }

    await evaluate(`
        document.getElementById(
            "provider-next-top"
        ).click()
    `);

    navigation = await navigationState();

    assert.equal(navigation.top, "26–31 of 31");
    assert.equal(navigation.top, navigation.bottom);

    pass("Upper and lower pagination remain synchronized");


    const filterRequestCount = providerRequests().length;

    async function setFilter(id, value) {
        await evaluate(`
            (() => {
                const control = document.getElementById(
                    ${JSON.stringify(id)}
                );

                control.value = ${JSON.stringify(value)};

                control.dispatchEvent(new Event(
                    control.tagName === "SELECT"
                        ? "change"
                        : "input",
                    { bubbles: true }
                ));
            })()
        `);
    }

    async function cardCount() {
        return evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `);
    }

    async function resultCount() {
        return evaluate(`
            document.getElementById(
                "provider-filter-count"
            ).textContent
        `);
    }

    async function resetAll() {
        await evaluate(`
            document.getElementById(
                "provider-filter-reset"
            ).click()
        `);
    }

    await setFilter(
        "provider-search",
        "LAB-ONE-2.EXAMPLE.TEST"
    );

    assert.equal(await cardCount(), 1);

    assert.equal(
        await resultCount(),
        "1 of 31 certificates"
    );

    pass("Case-insensitive certificate search");
    pass("Search resets pagination");

    const hiddenNavigation = await navigationState();

    assert.equal(hiddenNavigation.topHidden, true);
    assert.equal(hiddenNavigation.bottomHidden, true);
    assert.equal(hiddenNavigation.top, "1–1 of 1");
    assert.equal(hiddenNavigation.top, hiddenNavigation.bottom);

    pass("Both navigation controls hide for single-page results");


    await setFilter(
        "provider-health-filter",
        "valid"
    );

    assert.equal(await cardCount(), 0);

    assert.equal(
        await resultCount(),
        "0 of 31 certificates — no matches"
    );

    pass("Combined search and lifecycle filtering");

    await setFilter(
        "provider-health-filter",
        "expiring"
    );

    assert.equal(await cardCount(), 1);

    pass("Matching combined filters");

    await resetAll();

    assert.equal(await cardCount(), 25);

    assert.equal(
        await resultCount(),
        "31 of 31 certificates"
    );

    pass("Reset restores full inventory");

    await setFilter(
        "provider-health-filter",
        "unknown"
    );

    assert.equal(await cardCount(), 10);

    pass("Unknown lifecycle classification");

    await resetAll();

    await setFilter(
        "provider-algorithm-filter",
        "rsa"
    );

    assert.equal(await cardCount(), 1);

    pass("Classical algorithm filtering");

    await setFilter(
        "provider-algorithm-filter",
        "ML-DSA"
    );

    assert.equal(await cardCount(), 1);

    pass("Post-quantum algorithm filtering");

    await resetAll();

    await setFilter(
        "provider-pqc-filter",
        "yes"
    );

    assert.equal(await cardCount(), 1);

    assert.equal(
        await resultCount(),
        "1 of 31 certificates"
    );

    pass("Explicit post-quantum true filtering");

    await setFilter(
        "provider-pqc-filter",
        "no"
    );

    assert.equal(await cardCount(), 1);

    pass("Explicit post-quantum false filtering");

    await setFilter(
        "provider-pqc-filter",
        "unknown"
    );

    assert.equal(
        await resultCount(),
        "29 of 31 certificates"
    );

    assert.equal(await cardCount(), 25);

    await evaluate(`
        document.getElementById(
            "provider-next"
        ).click()
    `);

    assert.equal(await cardCount(), 4);

    pass("Unknown post-quantum metadata remains distinct");
    pass("Filtered pagination respects result count");

    const filteredNavigation = await navigationState();

    assert.equal(
        filteredNavigation.top,
        "26–29 of 29"
    );

    assert.equal(
        filteredNavigation.top,
        filteredNavigation.bottom
    );

    assert.equal(filteredNavigation.topNext, true);
    assert.equal(filteredNavigation.bottomNext, true);

    pass("Filtered navigation counters remain synchronized");


    await resetAll();

    await setFilter(
        "provider-search",
        "<img src=x"
    );

    assert.equal(await cardCount(), 1);

    assert.equal(
        await evaluate(`
            window.__homepkiInjection === undefined &&
            document.querySelectorAll(
                "#provider-cards img"
            ).length === 0
        `),
        true
    );

    pass("Literal search does not execute certificate HTML");

    await resetAll();

    await setFilter(
        "provider-search",
        "Synthetic Laboratory CA"
    );

    assert.equal(
        await resultCount(),
        "31 of 31 certificates"
    );

    pass("Issuer search");

    await setFilter(
        "provider-search",
        "lab-one-31.example.test"
    );

    assert.equal(await cardCount(), 1);

    await evaluate(`
        document.getElementById(
            "provider-filters"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("desktop-filtered.png");

    assert.equal(
        providerRequests().length,
        filterRequestCount
    );

    pass("Filtering makes no additional API requests");


    await evaluate(`
        (() => {
            const select =
                document.getElementById("provider-select");

            select.value = "lab-two";

            select.dispatchEvent(
                new Event("change", { bubbles: true })
            );
        })()
    `);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).textContent.includes(
            "lab-two-1.example.test"
        )
    `, "provider selection");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        2
    );

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-cards"
            ).textContent.includes("lab-one-")
        `),
        false
    );

    pass("Cross-provider display isolation");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-search"
            ).value
        `),
        ""
    );

    assert.equal(
        await resultCount(),
        "2 of 2 certificates"
    );

    pass("Provider switch resets prior search criteria");


    const detailResult = await evaluate(`
        (() => {
            const card = document.querySelector(
                "#provider-cards article"
            );

            const details = card.querySelector("details");

            details.open = true;

            return {
                provenance:
                    details.textContent.includes(
                        "Record and display provenance"
                    ),
                trust:
                    details.textContent.includes(
                        "Trust and inspection"
                    ),
                privateKey:
                    details.textContent.includes(
                        "Private-key metadata assessments"
                    ),
                comparison:
                    details.textContent.includes(
                        "Metadata comparison"
                    ),
                emptyValues: Array.from(
                    details.querySelectorAll("dd")
                ).filter(n => !n.textContent.trim()).length
            };
        })()
    `);

    assert.deepEqual(detailResult, {
        provenance: true,
        trust: true,
        privateKey: true,
        comparison: true,
        emptyValues: 0
    });

    pass("Expanded assessment and provenance preservation");

    await evaluate(`
        document.querySelector(
            "#provider-cards article"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("desktop-expanded-evidence.png");

    await evaluate(`
        document.querySelector(
            "#provider-cards article details"
        ).open = false
    `);


    await screenshot("desktop-second-provider.png");

    await cdp("Emulation.setDeviceMetricsOverride", {
        width: 390,
        height: 844,
        deviceScaleFactor: 1,
        mobile: true
    });

    await sleep(300);

    await evaluate(`
        document.getElementById(
            "provider-cards"
        ).scrollIntoView({block:"start"})
    `);

    assert.equal(
        await evaluate(`
            document.documentElement.scrollWidth
            <= window.innerWidth + 1
        `),
        true
    );

    await screenshot("mobile-unlocked.png");

    pass("Mobile layout has no horizontal overflow");

    await evaluate(`
        document.getElementById(
            "provider-filters"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("mobile-filters.png");

    await setFilter(
        "provider-search",
        "lab-two-1.example.test"
    );

    assert.equal(await cardCount(), 1);


    await evaluate(`
        document.getElementById(
            "provider-browser"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("mobile-overview.png");


    await evaluate(`
        document.getElementById(
            "provider-lock"
        ).click()
    `);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).children.length === 0
    `, "locked inventory cleared");

    pass("Lock clears displayed inventory");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-search"
            ).value === "" &&
            document.getElementById(
                "provider-filter-count"
            ).textContent === "" &&
            document.getElementById(
                "provider-search"
            ).disabled
        `),
        true
    );

    pass("Lock clears and disables search controls");

    const lockedNavigation = await navigationState();

    assert.equal(lockedNavigation.topHidden, true);
    assert.equal(lockedNavigation.bottomHidden, true);
    assert.equal(lockedNavigation.top, "");
    assert.equal(lockedNavigation.bottom, "");
    assert.equal(lockedNavigation.topPrevious, true);
    assert.equal(lockedNavigation.topNext, true);

    pass("Inventory lock clears both pagination controls");



    await submitToken(token);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).children.length > 0
    `, "inventory unlocked again");

    rejectAuthorization = true;

    await evaluate(`
        document.getElementById(
            "provider-refresh"
        ).click()
    `);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).children.length === 0
    `, "authorization rejection");

    pass("Authorization rejection clears inventory");

    rejectAuthorization = false;

    await navigate(insecureURL);

    const insecureBefore =
        providerRequests().filter(
            r => r.transport === "http"
        ).length;

    await submitToken(token);

    await sleep(500);

    const insecureAfter =
        providerRequests().filter(
            r => r.transport === "http"
        ).length;

    assert.equal(insecureBefore, 0);
    assert.equal(insecureAfter, 0);

    assert.equal(
        requests.some(
            r => r.transport === "http"
                && r.authorizationPresent
        ),
        false
    );

    pass("HTTP page cannot transmit operator credentials");

    const credentialRequests =
        requests.filter(
            r => r.authorizationPresent
        );

    assert.ok(credentialRequests.length > 0);

    assert.ok(
        credentialRequests.every(
            r =>
                r.transport === "https" &&
                r.authorized &&
                r.method === "GET" &&
                r.pathname.startsWith(
                    prefix + "api/providers"
                )
        )
    );

    pass("Authorization isolated to HTTPS provider API");

    assert.equal(
        requests.some(
            r => r.pathname ===
                prefix + "api/certificates"
                && r.authorizationPresent
        ),
        false
    );

    pass("Legacy API never receives operator credentials");

    assert.deepEqual(runtimeErrors, []);

    pass("No uncaught browser JavaScript exceptions");

    console.log(
        "\nF13A-2B REAL-BROWSER TESTS: PASS"
    );
}

async function cleanup() {
    fs.writeFileSync(
        path.join(report, "synthetic-request-audit.json"),
        JSON.stringify(requests, null, 2) + "\n"
    );

    if (socket) {
        socket.close();
    }

    for (const request of pending.values()) {
        clearTimeout(request.timer);
    }

    if (browser && browser.exitCode === null) {
        browser.kill("SIGTERM");

        await Promise.race([
            once(browser, "exit"),
            sleep(5000)
        ]);

        if (browser.exitCode === null) {
            browser.kill("SIGKILL");
        }
    }

    for (const server of [
        secureServer,
        insecureServer
    ]) {
        if (server) {
            server.closeAllConnections();
            server.close();
        }
    }
}

(async () => {
    try {
        await run();
    } catch (error) {
        console.error(error.stack || error.message);
        process.exitCode = 1;
    } finally {
        await cleanup();
    }
})();
