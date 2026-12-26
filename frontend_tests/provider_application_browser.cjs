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

const token = "12ab".repeat(16);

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
            "provider-cards"
        ).textContent.includes(
            "browser-alpha-01.example.test"
        )
    `, "actual Go provider inventory rendered");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-select"
            ).value
        `),
        "browser-alpha"
    );

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        25
    );

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-total"
            ).textContent
        `),
        "31"
    );

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-unknown"
            ).textContent
        `),
        "31"
    );

    pass("Actual Go discovery and canonical inventory consumed");
    pass("Unknown certificate health preserved");

    await evaluate(`
        document.getElementById(
            "provider-browser"
        ).scrollIntoView({block:"start"})
    `);

    await screenshot("application-inventory.png");

    await evaluate(`
        document.getElementById(
            "provider-next-top"
        ).click()
    `);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).textContent.includes(
            "browser-alpha-31.example.test"
        )
    `, "actual canonical inventory second page");

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length
        `),
        6
    );

    pass("Actual canonical inventory pagination");

    await evaluate(`
        (() => {
            const field = document.getElementById(
                "provider-search"
            );

            field.value = "browser-alpha-17.example.test";

            field.dispatchEvent(
                new Event("input", {bubbles:true})
            );
        })()
    `);

    assert.equal(
        await evaluate(`
            document.querySelectorAll(
                "#provider-cards article"
            ).length === 1 &&
            document.getElementById(
                "provider-cards"
            ).textContent.includes(
                "browser-alpha-17.example.test"
            )
        `),
        true
    );

    pass("Client filtering of actual Go inventory");

    await screenshot("application-filtered.png");

    await evaluate(`
        (() => {
            const field = document.getElementById(
                "provider-select"
            );

            field.value = "browser-beta";

            field.dispatchEvent(
                new Event("change", {bubbles:true})
            );
        })()
    `);

    await pageWait(`
        document.getElementById(
            "provider-cards"
        ).textContent.includes(
            "browser-beta-01.example.test"
        )
    `, "actual second provider inventory");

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
            ).textContent.includes("browser-alpha")
        `),
        false
    );

    pass("Actual provider registry isolation");

    await cdp("Emulation.setDeviceMetricsOverride", {
        width: 390,
        height: 844,
        deviceScaleFactor: 1,
        mobile: true
    });

    await sleep(200);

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

    await screenshot("application-mobile.png");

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

    pass("Application inventory lock clears data");

    // Validly formatted but incorrect operator token.
    // The actual Go authorization handler must reject it.

    await submitToken("00".repeat(32));

    await pageWait(`
        document.getElementById(
            "provider-message"
        ).textContent.includes("Operator access denied")
    `, "real Go authorization rejection");

    assert.equal(
        await evaluate(`
            document.getElementById(
                "provider-browser"
            ).hidden
        `),
        true
    );

    pass("Real Go bearer authorization rejects incorrect token");

    const denied = await evaluate(`
        fetch("api/providers", {
            cache:"no-store"
        }).then(response => ({
            status: response.status,
            cache: response.headers.get("Cache-Control"),
            nosniff: response.headers.get(
                "X-Content-Type-Options"
            )
        }))
    `);

    assert.deepEqual(denied, {
        status: 403,
        cache: "no-store",
        nosniff: "nosniff"
    });

    pass("Actual HTTP authorization and security response headers");

    assert.deepEqual(runtimeErrors, []);

    pass("No uncaught integrated browser JavaScript exceptions");

    console.log("INTEGRATED CHROME APPLICATION DRIVER: PASS");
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
        console.error(error.stack || error.message);
        process.exitCode = 1;
    } finally {
        await cleanup();
    }
})();
