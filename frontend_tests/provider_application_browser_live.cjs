"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { once } = require("node:events");

const [
    url,
    report,
    work,
    chromePath,
    pin
] = process.argv.slice(2);

assert.notEqual(process.getuid(), 0);

const token = JSON.parse(
    fs.readFileSync(0, "utf8")
).operator_token;

assert.match(token, /^[0-9a-f]{64}$/);

console.log("Browser process is non-root: PASS");

assert.equal(new URL(url).protocol, "https:");
assert.equal(new URL(url).hostname, "127.0.0.1");

let browser;
let socket;
let sequence = 0;

const pending = new Map();
const runtimeErrors = [];

const sleep = ms =>
    new Promise(resolve => setTimeout(resolve, ms));

function pass(message) {
    console.log(message + ": PASS");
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
            "Browser evaluation failed"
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

async function navigate(url) {
    await cdp("Page.navigate", { url });

    await pageWait(`
        location.href === ${JSON.stringify(url)}
        && document.readyState === "complete"
        && !!document.getElementById("provider-token")
    `, "application page loaded");
}


async function run() {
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

    await navigate(url);

    assert.equal(
        await evaluate("document.title"),
        "HomePKI Inventory"
    );

    assert.equal(
        await evaluate(`
            !!document.getElementById("cards") &&
            !!document.getElementById("provider-token")
        `),
        true
    );

    pass("Real Go embedded application rendered");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-browser"
            ).hidden
        `),
        true
    );

    await screenshot("application-locked.png");

    await submitToken("invalid-token");

    await sleep(300);

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-browser"
            ).hidden
        `),
        true
    );

    pass("Malformed operator token rejected");

    await submitToken(token);

    await pageWait(`
        document.getElementById(
            "provider-total"
        ).textContent === "13" &&
        document.querySelectorAll(
            "#provider-cards article"
        ).length === 13
    `, "genuine UCM certificate inventory");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-select"
            ).value
        `),
        "ucm-lab"
    );

    pass("Genuine UCM provider discovery");
    pass("All 13 live certificate records rendered");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-token"
            ).value
        `),
        ""
    );

    pass("Temporary operator token cleared from input");

    const names = await evaluate(`
        document.getElementById(
            "provider-cards"
        ).textContent
    `);

    for (const expected of [
        "server01.lab.example",
        "server02.lab.example",
        "ecc.lab.example",
        "pqc.lab.example",
        "upn.lab.example",
        "uri.lab.example"
    ]) {
        assert.ok(
            names.includes(expected),
            "Expected laboratory certificate not rendered: " + expected
        );
    }

    pass("Expected genuine laboratory certificates present");

    await evaluate(`
        document.getElementById(
            "provider-browser"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("live-inventory.png");

    async function search(value) {
        await evaluate(`
            (() => {
                const field = document.getElementById(
                    "provider-search"
                );

                field.value = ${JSON.stringify(value)};

                field.dispatchEvent(
                    new Event("input", {bubbles:true})
                );
            })()
        `);
    }

    async function evidenceField(section, label) {
        return evaluate(`
            (() => {
                const card = document.querySelector(
                    "#provider-cards article"
                );

                if (!card) return null;

                let list;

                if (${JSON.stringify(section)} === null) {
                    list = card.querySelector(":scope > dl");
                } else {
                    const heading = Array.from(
                        card.querySelectorAll("h4")
                    ).find(
                        element => element.textContent ===
                            ${JSON.stringify(section)}
                    );

                    list = heading?.nextElementSibling;
                }

                if (!list) return null;

                const field = Array.from(
                    list.querySelectorAll("dt")
                ).find(
                    element => element.textContent ===
                        ${JSON.stringify(label)}
                );

                return field?.nextElementSibling?.textContent
                    ?? null;
            })()
        `);
    }

    async function showEvidenceSection(section) {
        await evaluate(`
            (() => {
                const heading = Array.from(
                    document.querySelectorAll(
                        "#provider-cards article h4"
                    )
                ).find(
                    element => element.textContent ===
                        ${JSON.stringify(section)}
                );

                if (!heading) {
                    throw new Error("Evidence section missing");
                }

                heading.scrollIntoView({block: "start"});
            })()
        `);
    }

    await search("pqc.lab.example");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        1
    );

    pass("Genuine post-quantum certificate located");

    await evaluate(`
        document.querySelector(
            "#provider-cards article details"
        ).open = true
    `);

    const evidence = await evaluate(`
        document.querySelector(
            "#provider-cards article"
        ).textContent
    `);

    assert.ok(
        evidence.includes("Metadata comparison")
    );

    assert.ok(
        evidence.includes("Public-key algorithm")
    );

    assert.ok(
        evidence.includes("Record and display provenance")
    );

    assert.equal(
        await evidenceField(null, "Displayed evidence"),
        "Certificate-derived (DER)"
    );

    assert.equal(
        await evidenceField(null, "Post-quantum"),
        "Unknown (provider-reported: Yes)"
    );

    assert.equal(
        await evidenceField(
            "Provider-reported metadata",
            "Post-quantum"
        ),
        "Yes"
    );

    assert.equal(
        await evidenceField(
            "Provider-reported metadata",
            "Security category"
        ),
        "3"
    );

    assert.equal(
        await evidenceField(
            "Independently inspected metadata",
            "Public-key algorithm"
        ),
        "ML-DSA-65"
    );

    assert.equal(
        await evidenceField(
            "Independently inspected metadata",
            "Algorithm identified"
        ),
        "Yes"
    );

    assert.equal(
        await evidenceField(
            "Independently inspected metadata",
            "Native key supported"
        ),
        "No"
    );

    assert.equal(
        await evidenceField(null, "Chain verification"),
        "Not evaluated"
    );

    pass("PQC provider and independent evidence remain distinct");
    pass("Unsupported native algorithm not promoted");
    pass("Certificate chain verification not overstated");

    pass("Genuine certificate evidence sections rendered");

    await evaluate(`
        document.querySelector(
            "#provider-cards article"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("live-pqc-evidence.png");

    await showEvidenceSection(
        "Independently inspected metadata"
    );

    await screenshot("live-pqc-inspected.png");

    await search("upn.lab.example");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        1
    );

    await evaluate(`
        document.querySelector(
            "#provider-cards article details"
        ).open = true
    `);

    assert.equal(
        await evidenceField(
            "Provider-reported metadata",
            "UPNs"
        ),
        "Unavailable"
    );

    assert.equal(
        await evidenceField(
            "Independently inspected metadata",
            "UPNs"
        ),
        "upn-fixture@lab.example"
    );

    assert.equal(
        await evidenceField(null, "Post-quantum"),
        "Unknown (provider-reported: No)"
    );

    pass("Genuine UPN SAN independently extracted and displayed");
    pass("Unavailable provider UPN metadata not fabricated");

    await screenshot("live-upn-evidence.png");

    await showEvidenceSection(
        "Independently inspected metadata"
    );

    await screenshot("live-upn-inspected.png");

    await search("upn-fixture@lab.example");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        1
    );

    assert.equal(
        await evaluate(`
            document.querySelector(
                "#provider-cards article h3"
            ).textContent
        `),
        "upn.lab.example"
    );

    pass("Genuine UPN fixture value searchable");


    pass("Genuine UPN certificate located");

    await evaluate(`
        document.getElementById(
            "provider-filter-reset"
        ).click()
    `);

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        13
    );

    pass("Reset restores genuine provider inventory");

    await cdp("Emulation.setDeviceMetricsOverride", {
        width: 390,
        height: 844,
        deviceScaleFactor: 1,
        mobile: true
    });

    await sleep(200);

    assert.equal(
        await evaluate(`
            document.documentElement.scrollWidth
            <= window.innerWidth + 1
        `),
        true
    );

    await evaluate(`
        document.getElementById(
            "provider-cards"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("live-mobile.png");

    pass("Genuine inventory mobile rendering");

    const persisted = await evaluate(`
        (() => {
            const secret = ${JSON.stringify(token)};

            return [
                document.cookie,
                JSON.stringify(localStorage),
                JSON.stringify(sessionStorage),
                document.documentElement.outerHTML,
                location.href
            ].some(value => value.includes(secret));
        })()
    `);

    assert.equal(persisted, false);

    pass("Temporary operator credential not persisted");

    await evaluate(`
        document.getElementById(
            "provider-lock"
        ).click()
    `);

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-browser"
            ).hidden &&
            document.getElementById(
                "provider-cards"
            ).children.length === 0
        `),
        true
    );

    pass("Genuine certificate inventory cleared on lock");

    await submitToken("00".repeat(32));

    await pageWait(`
        document.getElementById(
            "provider-message"
        ).textContent.includes("Operator access denied")
    `, "live application authorization rejection");

    pass("Incorrect operator token rejected");

    assert.deepEqual(runtimeErrors, []);

    pass("No uncaught browser JavaScript exceptions");

    console.log("LIVE UCM CHROME APPLICATION DRIVER: PASS");
}

async function cleanup() {
    if (socket) {
        socket.close();
    }

    for (const request of pending.values()) {
        clearTimeout(request.timer);
    }

    pending.clear();

    if (
        browser &&
        browser.exitCode === null &&
        browser.signalCode === null
    ) {
        const exited = once(browser, "exit");

        browser.kill("SIGTERM");

        await Promise.race([
            exited,
            sleep(5000)
        ]);

        if (
            browser.exitCode === null &&
            browser.signalCode === null
        ) {
            browser.kill("SIGKILL");
            await exited;
        }
    }
}

(async () => {
    try {
        await run();
    } catch (error) {
        console.error(
            String(error.stack || error.message)
                .replaceAll(token, "[REDACTED]")
        );
        process.exitCode = 1;
    } finally {
        await cleanup();
    }
})();
