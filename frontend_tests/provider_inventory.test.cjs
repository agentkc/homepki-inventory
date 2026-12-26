"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const source = fs.readFileSync(
    path.join(__dirname, "../www/provider_inventory.js"),
    "utf8"
);

const TOKEN = "12ab".repeat(16);

class Element {
    constructor(tag) {
        this.tagName = tag;
        this.children = [];
        this.events = {};
        this.textContent = "";
        this.value = "";
        this.hidden = false;
        this.disabled = false;
        this.className = "";
    }

    set innerHTML(_) {
        throw new Error("Unsafe HTML rendering");
    }

    append(...children) {
        for (const child of children) {
            if (child.tagName === "#fragment") {
                this.children.push(...child.children);
            } else {
                this.children.push(child);
            }
        }
    }

    replaceChildren(...children) {
        this.children = [];
        this.append(...children);
    }

    addEventListener(name, callback) {
        this.events[name] = callback;
    }

    fire(name) {
        assert.equal(typeof this.events[name], "function");

        return this.events[name]({
            preventDefault() {}
        });
    }
}

function text(node) {
    return [
        node.textContent,
        ...node.children.map(text)
    ].join(" ");
}

function response(value, status = 200) {
    return new Response(JSON.stringify(value), {
        status,
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store"
        }
    });
}

function discovery(ids = ["ucm-lab"]) {
    return {
        ok: true,
        total: ids.length,
        providers: ids.map(id => ({
            identity: {
                instance_id: id,
                kind: "ucm"
            },
            capabilities: ["inventory"]
        }))
    };
}

function certificate(id, index, name) {
    return {
        identity: {
            provider_id: id,
            record_id: String(index)
        },
        source: "ca_inventory",
        details: {
            inspected: {
                evidence: "local_der",
                common_name: name || `certificate-${index}.example`,
                cryptography: {
                    algorithm: "ML-DSA-65",
                    post_quantum: true,
                    native_key_supported: false
                }
            },
            health: {
                status: "valid",
                severity: "healthy",
                days_remaining: 0
            },
            trust: {
                chain: "not_evaluated",
                hostname: "not_evaluated"
            },
            comparison: {
                matched: 12,
                mismatched: 0,
                unavailable: 2,
                not_applicable: 1
            },
            private_key: {
                availability: "available",
                possession: "not_evaluated"
            }
        }
    };
}

function inventory(id, certificates) {
    return {
        ok: true,
        complete: true,
        provider_id: id,
        total: certificates.length,
        certificates
    };
}

function harness(fetcher, protocol = "https:") {
    const elements = new Map();
    const events = new Map();
    const calls = [];

    const location = new URL(
        protocol + "//example.invalid/plugin/homepki/"
    );

    const context = vm.createContext({
        document: {
            getElementById(id) {
                if (!elements.has(id)) {
                    elements.set(id, new Element(id));
                }

                return elements.get(id);
            },

            createElement(tag) {
                return new Element(tag);
            },

            createDocumentFragment() {
                return new Element("#fragment");
            }
        },

        window: {
            location,

            addEventListener(name, handler) {
                events.set(name, handler);
            }
        },

        fetch(url, options) {
            calls.push({
                url: String(url),
                options
            });

            return fetcher(url, options);
        },

        URL,
        TextDecoder,
        AbortController,
        setTimeout,
        clearTimeout
    });

    vm.runInContext(source, context);

    return {
        calls,
        events,

        el(id) {
            return elements.get(id);
        },

        async unlock(token = TOKEN) {
            elements.get("provider-token").value = token;

            await elements.get("provider-unlock-form").fire("submit");
        }
    };
}

test("locked state does not request provider inventory", () => {
    const h = harness(() => {
        throw new Error("Unexpected network request");
    });

    assert.equal(h.calls.length, 0);
    assert.equal(h.el("provider-browser").hidden, true);
    assert.equal(h.el("provider-refresh").disabled, true);
});

test("authenticated same-origin discovery and inventory", async () => {
    const h = harness(url => {
        if (url.pathname.endsWith("/api/providers")) {
            return response(discovery());
        }

        return response(
            inventory("ucm-lab", [
                certificate("ucm-lab", 1)
            ])
        );
    });

    await h.unlock();

    assert.equal(h.calls.length, 2);

    for (const call of h.calls) {
        assert.ok(
            call.url.startsWith(
                "https://example.invalid/plugin/homepki/api/"
            )
        );

        assert.equal(call.options.method, "GET");
        assert.equal(call.options.redirect, "error");
        assert.equal(call.options.cache, "no-store");
        assert.equal(call.options.credentials, "same-origin");
        assert.equal(call.options.referrerPolicy, "no-referrer");

        assert.equal(
            call.options.headers.Authorization,
            "Bearer " + TOKEN
        );

        assert.ok(!call.url.includes(TOKEN));
    }

    assert.equal(h.el("provider-token").value, "");
    assert.equal(h.el("provider-total").textContent, "1");
    assert.equal(h.el("provider-healthy").textContent, "1");

    const cards = text(h.el("provider-cards"));

    assert.ok(cards.includes("ML-DSA-65"));
    assert.ok(cards.includes("Not evaluated"));
    assert.ok(!cards.includes(TOKEN));
});

test("HTTP page cannot transmit operator token", async () => {
    const h = harness(() => {
        throw new Error("HTTP authorization dispatched");
    }, "http:");

    await h.unlock();

    assert.equal(h.calls.length, 0);
    assert.equal(h.el("provider-token").value, "");
    assert.equal(h.el("provider-browser").hidden, true);

    assert.match(
        h.el("provider-message").textContent,
        /HTTPS is required/
    );
});

test("invalid operator token is never transmitted", async () => {
    const h = harness(() => {
        throw new Error("Invalid token dispatched");
    });

    await h.unlock("invalid");

    assert.equal(h.calls.length, 0);
    assert.equal(h.el("provider-token").value, "");
});

test("authorization rejection locks inventory", async () => {
    const h = harness(() => response({
        ok: false,
        error: "synthetic-sensitive-detail"
    }, 403));

    await h.unlock();

    assert.equal(h.el("provider-browser").hidden, true);
    assert.equal(h.el("provider-token").value, "");

    assert.match(
        h.el("provider-message").textContent,
        /access denied/
    );

    assert.ok(
        !h.el("provider-message").textContent.includes(
            "synthetic-sensitive-detail"
        )
    );
});

test("lock clears records and prevents further requests", async () => {
    const h = harness(url => {
        if (url.pathname.endsWith("/api/providers")) {
            return response(discovery());
        }

        return response(
            inventory("ucm-lab", [
                certificate("ucm-lab", 1)
            ])
        );
    });

    await h.unlock();

    h.el("provider-lock").fire("click");

    assert.equal(h.el("provider-browser").hidden, true);
    assert.equal(h.el("provider-cards").children.length, 0);

    await h.el("provider-refresh").fire("click");

    assert.equal(h.calls.length, 2);
});

test("locking invalidates an in-flight response", async () => {
    let complete;

    const pending = new Promise(resolve => {
        complete = resolve;
    });

    const h = harness(() => pending);

    const unlocking = h.unlock();

    assert.equal(h.calls.length, 1);

    h.el("provider-lock").fire("click");

    assert.equal(h.calls[0].options.signal.aborted, true);

    complete(response(discovery()));

    await unlocking;

    assert.equal(h.calls.length, 1);
    assert.equal(h.el("provider-cards").children.length, 0);
    assert.equal(h.el("provider-browser").hidden, true);
});

test("pagehide clears authorization and inventory", async () => {
    const h = harness(url => response(
        url.pathname.endsWith("/api/providers") ?
            discovery() :
            inventory("ucm-lab", [
                certificate("ucm-lab", 1)
            ])
    ));

    await h.unlock();

    h.events.get("pagehide")();

    assert.equal(h.el("provider-browser").hidden, true);
    assert.equal(h.el("provider-cards").children.length, 0);
});

test("untrusted certificate values remain literal text", async () => {
    const malicious = '<img src=x onerror="alert(1)">';

    const h = harness(url => response(
        url.pathname.endsWith("/api/providers") ?
            discovery() :
            inventory("ucm-lab", [
                certificate("ucm-lab", 1, malicious)
            ])
    ));

    await h.unlock();

    assert.ok(
        text(h.el("provider-cards")).includes(malicious)
    );

    assert.equal(h.el("provider-total").textContent, "1");
});

test("pagination bounds the rendered certificate cards", async () => {
    const certificates = Array.from(
        {length: 26},
        (_, index) => certificate("ucm-lab", index + 1)
    );

    const h = harness(url => response(
        url.pathname.endsWith("/api/providers") ?
            discovery() :
            inventory("ucm-lab", certificates)
    ));

    await h.unlock();

    assert.equal(h.el("provider-cards").children.length, 25);
    assert.equal(h.el("provider-pagination").hidden, false);

    h.el("provider-next").fire("click");

    assert.equal(h.el("provider-cards").children.length, 1);

    assert.ok(
        text(h.el("provider-cards")).includes(
            "certificate-26.example"
        )
    );

    assert.equal(h.el("provider-next").disabled, true);

    h.el("provider-prev").fire("click");

    assert.equal(h.el("provider-cards").children.length, 25);
});

test("provider selection isolates inventory", async () => {
    const ids = ["ucm-lab", "other-provider"];

    const h = harness(url => {
        if (url.pathname.endsWith("/api/providers")) {
            return response(discovery(ids));
        }

        const id = url.searchParams.get("provider_id");

        return response(inventory(id, [
            certificate(id, 1, id + "-certificate")
        ]));
    });

    await h.unlock();

    h.el("provider-select").value = "other-provider";

    await h.el("provider-select").fire("change");

    const cards = text(h.el("provider-cards"));

    assert.ok(cards.includes("other-provider-certificate"));
    assert.ok(!cards.includes("ucm-lab-certificate"));
});

test("cross-provider and incomplete inventory rejected", async () => {
    const invalid = [
        inventory("other-provider", [
            certificate("other-provider", 1)
        ]),

        {
            ...inventory("ucm-lab", [
                certificate("ucm-lab", 1)
            ]),
            complete: false
        },

        inventory("ucm-lab", [
            certificate("other-provider", 1)
        ])
    ];

    for (const value of invalid) {
        const h = harness(url => response(
            url.pathname.endsWith("/api/providers") ?
                discovery() : value
        ));

        await h.unlock();

        assert.equal(h.el("provider-cards").children.length, 0);
        assert.equal(h.el("provider-total").textContent, "—");
    }
});

test("unknown health is not reported as healthy", async () => {
    const known = certificate("ucm-lab", 1);
    const unknown = certificate("ucm-lab", 2);
    const warning = certificate("ucm-lab", 3);

    unknown.details.health = null;

    warning.details.health = {
        status: "expiring",
        severity: "warning"
    };

    const h = harness(url => response(
        url.pathname.endsWith("/api/providers") ?
            discovery() :
            inventory("ucm-lab", [known, unknown, warning])
    ));

    await h.unlock();

    assert.equal(h.el("provider-total").textContent, "3");
    assert.equal(h.el("provider-healthy").textContent, "1");
    assert.equal(h.el("provider-attention").textContent, "1");
    assert.equal(h.el("provider-unknown").textContent, "1");
});

test("failed refresh clears previously displayed inventory", async () => {
    let failed = false;

    const h = harness(url => {
        if (url.pathname.endsWith("/api/providers")) {
            return response(discovery());
        }

        if (failed) {
            return response({ok: false}, 504);
        }

        return response(
            inventory("ucm-lab", [
                certificate("ucm-lab", 1)
            ])
        );
    });

    await h.unlock();

    failed = true;

    await h.el("provider-refresh").fire("click");

    assert.equal(h.el("provider-cards").children.length, 0);
    assert.equal(h.el("provider-total").textContent, "—");

    assert.match(
        h.el("provider-message").textContent,
        /timed out/
    );
});
