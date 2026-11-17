// HONEYGUARD dashboard. Everything shown comes from the backend API; there
// is no sample data in this file. Text from events is only ever placed with
// textContent, never as HTML, because it is attacker-controlled.
(function () {
    "use strict";

    var cfg = window.HONEYGUARD_CONFIG;
    var $ = function (id) { return document.getElementById(id); };
    var state = { skip: 0, total: 0, timer: null, busy: false, typesKey: "" };
    var TOKEN_KEY = "honeyguard_admin_token";

    function token() {
        try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch (e) { return ""; }
    }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }

    function clear(node) {
        while (node.firstChild) { node.removeChild(node.firstChild); }
    }

    function api(path, options) {
        var headers = {};
        if (token()) { headers.Authorization = "Bearer " + token(); }
        return fetch(cfg.API_BASE + path, {
            method: (options && options.method) || "GET",
            headers: headers,
            body: options && options.method === "POST" ? "" : undefined,
            cache: "no-store"
        }).then(function (response) {
            return response.json().catch(function () { return {}; }).then(function (body) {
                if (!response.ok) {
                    var error = new Error((body.error && body.error.message) ||
                        ("The backend answered " + response.status));
                    error.status = response.status;
                    throw error;
                }
                return body;
            });
        });
    }

    function localTime(text) {
        if (!text) { return "never"; }
        var date = new Date(text);
        if (isNaN(date)) { return text; }
        var pad = function (n) { return String(n).padStart(2, "0"); };
        return date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" +
            pad(date.getDate()) + " " + pad(date.getHours()) + ":" +
            pad(date.getMinutes()) + ":" + pad(date.getSeconds());
    }

    function words(text) { return String(text).replace(/_/g, " "); }

    // ------------------------------------------------------------ banner

    function showBanner(message) {
        $("banner").textContent = message;
        $("banner").hidden = false;
    }

    function hideBanner() { $("banner").hidden = true; }

    // -------------------------------------------------------- hash chain

    function renderSeal(verdict, blocks) {
        var seal = $("seal");
        var failed = {};
        verdict.failures.forEach(function (f) {
            if (f.block_index !== null) { failed[f.block_index] = true; }
        });

        seal.dataset.state = verdict.valid ? "sound" : "breach";
        $("seal-title").textContent = verdict.valid
            ? "Hash chain intact"
            : "Integrity check failed: " + verdict.failures.length +
              (verdict.failures.length === 1 ? " finding" : " findings");
        $("seal-sub").textContent = verdict.total_events + " events sealed in " +
            verdict.total_blocks + " blocks. " +
            (verdict.checkpoints_checked
                ? verdict.checkpoints_checked + " checkpoints checked" +
                  (verdict.checkpoints_signed ? " (signed)." : " (unsigned).")
                : "No checkpoints recorded yet.") +
            " Checked " + localTime(verdict.checked_at) + ".";

        var chain = $("chain");
        clear(chain);
        if (blocks.items.length && blocks.items[0].block_index > 0) {
            chain.appendChild(el("li", "gap", blocks.items[0].block_index + " earlier"));
        }
        blocks.items.forEach(function (block) {
            var cell = el("li", null, block.block_index);
            if (block.block_index === 0) { cell.classList.add("genesis"); }
            if (failed[block.block_index]) { cell.classList.add("failed"); }
            cell.title = (block.block_index === 0 ? "Genesis block" :
                "Block " + block.block_index + ", event " + block.event_id) +
                "\n" + block.block_hash;
            chain.appendChild(cell);
        });

        var table = $("failures");
        var body = table.querySelector("tbody");
        clear(body);
        verdict.failures.forEach(function (f) {
            var row = el("tr");
            row.appendChild(el("td", null, f.code));
            row.appendChild(el("td", null, f.block_index === null ? "" : f.block_index));
            row.appendChild(el("td", null, f.event_id === null ? "" : f.event_id));
            row.appendChild(el("td", null, f.message));
            body.appendChild(row);
        });
        if (verdict.failures_truncated) {
            var more = el("tr");
            var note = el("td", null, "More findings exist; only the first 100 are listed.");
            note.colSpan = 4;
            more.appendChild(note);
            body.appendChild(more);
        }
        table.hidden = verdict.valid;
    }

    // ------------------------------------------------------------ events

    function filterQuery() {
        var form = $("filters");
        var params = new URLSearchParams();
        ["protocol", "severity", "attack_type", "q"].forEach(function (name) {
            var value = form.elements[name].value.trim();
            if (value) { params.set(name, value); }
        });
        var seconds = Number(form.elements.window.value);
        if (seconds) {
            params.set("since", new Date(Date.now() - seconds * 1000).toISOString());
        }
        params.set("limit", cfg.PAGE_SIZE);
        params.set("skip", state.skip);
        return params;
    }

    function hasFilters() {
        var form = $("filters");
        return ["protocol", "severity", "attack_type", "q", "window"].some(function (n) {
            return form.elements[n].value.trim() !== "";
        });
    }

    function renderEvents(page) {
        var body = $("events").querySelector("tbody");
        clear(body);
        state.total = page.total;

        page.items.forEach(function (event) {
            var row = el("tr");
            row.tabIndex = 0;
            row.dataset.id = event.id;
            row.appendChild(el("td", "when", localTime(event.received_at)));
            row.appendChild(el("td", "addr", event.source_ip));
            row.appendChild(el("td", null, event.protocol));
            var type = el("td", null, words(event.attack_type));
            if (event.node_id === "DEMO-SEED") {
                type.appendChild(el("span", "tag", "demo data"));
            }
            row.appendChild(type);
            var severity = el("td");
            severity.appendChild(el("span", "sev " + event.severity,
                event.severity + " " + event.risk_score));
            row.appendChild(severity);
            row.appendChild(el("td", "path", event.endpoint || ""));
            body.appendChild(row);
        });

        var empty = $("events-empty");
        empty.hidden = page.items.length > 0;
        if (!page.items.length) {
            empty.textContent = hasFilters()
                ? "No events match these filters. Clear the filters to see everything."
                : "No events recorded yet. Events appear here when the honeypot " +
                  "reports a connection to its HTTP, Telnet or MQTT port.";
        }

        $("count").textContent = page.total + (page.total === 1 ? " event" : " events") +
            (hasFilters() ? " match" : "");
        var first = page.total ? state.skip + 1 : 0;
        var last = state.skip + page.items.length;
        $("page").textContent = page.total ? first + " to " + last + " of " + page.total : "";
        $("prev").disabled = state.skip === 0;
        $("next").disabled = last >= page.total;
    }

    function renderTypes(types) {
        var key = types.map(function (t) { return t.attack_type; }).join("|");
        if (key === state.typesKey) { return; }
        state.typesKey = key;
        var select = $("type-filter");
        var current = select.value;
        clear(select);
        var all = el("option", null, "All");
        all.value = "";
        select.appendChild(all);
        types.forEach(function (t) {
            var option = el("option", null, words(t.attack_type));
            option.value = t.attack_type;
            select.appendChild(option);
        });
        select.value = current;
    }

    // -------------------------------------------------------------- rail

    function pair(list, term, value, dotClass) {
        list.appendChild(el("dt", null, term));
        var dd = el("dd");
        if (dotClass) { dd.appendChild(el("span", "dot " + dotClass)); }
        dd.appendChild(document.createTextNode(value));
        list.appendChild(dd);
    }

    function renderStatus(status) {
        var list = $("status");
        clear(list);
        pair(list, "Backend", "online", "on");
        if (!status.nodes.length) {
            pair(list, "Honeypot node", "no heartbeat received", "");
        }
        status.nodes.forEach(function (node) {
            pair(list, node.node_id, node.online
                ? "online, " + (node.ip || "address unknown")
                : "silent since " + localTime(node.last_seen),
                node.online ? "on" : "off");
            if (node.dropped_events) {
                pair(list, "Events the node dropped", node.dropped_events, "");
            }
        });
        status.services.forEach(function (service) {
            pair(list, service.protocol,
                (service.reported_enabled ? "listening" : "not reported") +
                (service.last_event_at ? ", last event " + localTime(service.last_event_at)
                                       : ", no events"),
                service.reported_enabled ? "on" : "");
        });
    }

    function renderTotals(stats) {
        var list = $("totals");
        clear(list);
        pair(list, "Events", stats.total_attacks);
        pair(list, "High or critical", stats.high_risk_attacks);
        pair(list, "Average risk", stats.average_risk_score);
        pair(list, "Latest event", localTime(stats.last_event_at));
    }

    function renderBars(target, rows, emptyText) {
        clear(target);
        if (!rows.length) {
            target.appendChild(el("p", "muted", emptyText));
            return;
        }
        var max = Math.max.apply(null, rows.map(function (r) { return r.count; })) || 1;
        rows.forEach(function (r) {
            var bar = el("div", "bar " + (r.className || ""));
            bar.appendChild(el("span", null, r.label));
            bar.appendChild(el("span", null, r.count));
            var fill = el("i");
            fill.style.width = Math.max(1, Math.round(r.count / max * 100)) + "%";
            bar.appendChild(fill);
            target.appendChild(bar);
        });
    }

    // ------------------------------------------------------------ detail

    function openDetail(id) {
        api("/attacks/" + encodeURIComponent(id)).then(function (event) {
            $("detail-title").textContent = "Event " + event.id + ": " + words(event.attack_type);
            var integrity = $("detail-integrity");
            integrity.textContent = event.integrity.valid
                ? "This record matches the content sealed in block " + event.block.block_index + "."
                : "This record does not match its block: " + event.integrity.detail + ".";
            integrity.className = "integrity" + (event.integrity.valid ? "" : " bad");

            var list = $("detail-fields");
            clear(list);
            [
                ["Received", localTime(event.received_at) + "  (" + event.received_at + ")"],
                ["Source address", event.source_ip],
                ["Node", event.node_id],
                ["Protocol", event.protocol + " / " + event.service],
                ["Method", event.method || ""],
                ["Path or topic", event.endpoint || ""],
                ["Captured data", event.payload || "(none)"],
                ["Severity", event.severity + ", risk " + event.risk_score],
                ["Rules matched", event.rule_ids.length ? event.rule_ids.join(", ") : "none"],
                ["Why", event.reasons.length ? event.reasons.join("\n") : "no rule matched"],
                ["Event id", event.event_uid],
                ["Device event id", event.client_event_id || ""],
                ["Block hash", event.block_hash || "(none)"],
                ["Event hash in block", event.block ? event.block.event_hash : "(none)"]
            ].forEach(function (row) {
                list.appendChild(el("dt", null, row[0]));
                list.appendChild(el("dd", null, row[1]));
            });
            $("detail").showModal();
        }).catch(function (error) {
            showBanner("Could not open that event. " + error.message);
        });
    }

    // ----------------------------------------------------------- refresh

    function refresh() {
        if (state.busy) { return; }
        state.busy = true;
        $("refresh").disabled = true;

        api("/blockchain/blocks?limit=1").then(function (head) {
            var skip = Math.max(0, head.total - cfg.CHAIN_BLOCKS_SHOWN);
            return Promise.all([
                api("/blockchain/verify"),
                api("/blockchain/blocks?skip=" + skip + "&limit=" + cfg.CHAIN_BLOCKS_SHOWN),
                api("/attacks?" + filterQuery().toString()),
                api("/dashboard/stats"),
                api("/dashboard/status"),
                api("/dashboard/protocols"),
                api("/dashboard/severity-distribution"),
                api("/dashboard/top-sources?limit=5"),
                api("/dashboard/attack-types")
            ]);
        }).then(function (r) {
            renderSeal(r[0], r[1]);
            renderEvents(r[2]);
            renderTotals(r[3]);
            renderStatus(r[4]);
            renderBars($("by-protocol"), r[5].map(function (p) {
                return { label: p.protocol, count: p.count };
            }), "No events yet.");
            renderBars($("by-severity"), ["critical", "high", "medium", "low"]
                .filter(function (s) { return r[6][s] > 0; })
                .map(function (s) { return { label: s, count: r[6][s], className: s }; }),
                "No events yet.");
            renderBars($("by-source"), r[7].map(function (s) {
                return { label: s.source_ip, count: s.count };
            }), "No events yet.");
            renderTypes(r[8]);
            hideBanner();
            $("token-form").hidden = true;
            $("main").hidden = false;
            $("updated").textContent = "Updated " + localTime(new Date().toISOString()).slice(11);
        }).catch(function (error) {
            if (error.status === 401) {
                $("token-form").hidden = false;
                $("main").hidden = true;
                $("updated").textContent = "Waiting for token";
                if (token()) { showBanner("That token was not accepted. Enter the value of HONEYGUARD_ADMIN_TOKEN."); }
            } else if (error.status) {
                showBanner("The backend reported a problem. " + error.message);
            } else {
                showBanner("Cannot reach the backend. What you see below is from the " +
                    "last successful update. Check that the backend is running; " +
                    "this page retries every " + cfg.REFRESH_MS / 1000 + " seconds.");
                $("updated").textContent = "Not updating";
            }
        }).then(function () {
            state.busy = false;
            $("refresh").disabled = false;
        });
    }

    function schedule() {
        clearInterval(state.timer);
        state.timer = setInterval(function () {
            if (!document.hidden) { refresh(); }
        }, cfg.REFRESH_MS);
    }

    // ------------------------------------------------------------ wiring

    $("refresh").addEventListener("click", refresh);

    $("filters").addEventListener("input", function () {
        state.skip = 0;
        clearTimeout(state.debounce);
        state.debounce = setTimeout(refresh, 300);
    });
    $("filters").addEventListener("reset", function () {
        state.skip = 0;
        setTimeout(refresh, 0);
    });
    $("filters").addEventListener("submit", function (e) { e.preventDefault(); refresh(); });

    $("prev").addEventListener("click", function () {
        state.skip = Math.max(0, state.skip - cfg.PAGE_SIZE);
        refresh();
    });
    $("next").addEventListener("click", function () {
        state.skip += cfg.PAGE_SIZE;
        refresh();
    });

    $("events").addEventListener("click", function (e) {
        var row = e.target.closest("tbody tr");
        if (row) { openDetail(row.dataset.id); }
    });
    $("events").addEventListener("keydown", function (e) {
        var row = e.target.closest("tbody tr");
        if (row && (e.key === "Enter" || e.key === " ")) {
            e.preventDefault();
            openDetail(row.dataset.id);
        }
    });
    $("detail-close").addEventListener("click", function () { $("detail").close(); });

    $("checkpoint").addEventListener("click", function () {
        api("/blockchain/checkpoint", { method: "POST" }).then(function (cp) {
            $("updated").textContent = "Checkpoint recorded at block " + cp.block_index;
            refresh();
        }).catch(function (error) {
            showBanner("Could not record a checkpoint. " + error.message);
        });
    });

    $("token-form").addEventListener("submit", function (e) {
        e.preventDefault();
        try { sessionStorage.setItem(TOKEN_KEY, $("token-input").value.trim()); } catch (err) { /* private mode */ }
        $("token-input").value = "";
        hideBanner();
        refresh();
    });

    document.addEventListener("visibilitychange", function () {
        if (!document.hidden) { refresh(); }
    });

    refresh();
    schedule();
}());
