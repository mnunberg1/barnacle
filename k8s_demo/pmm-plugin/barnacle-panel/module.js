/*
 * Barnacle panel: the same views as barnacle-app/module.js, picked by the
 * panel's "view" option. Talks to Barnacle through barnacle-app.
 */
define(["react", "@grafana/data", "@grafana/runtime", "@grafana/ui"], function (React, data, runtime, ui) {
    "use strict";
    var h = React.createElement;
    var ICON = runtime.config.appSubUrl + "/public/plugins/barnacle-app/img/barnacle.png";

    function proxy(path) {
        return runtime.config.appSubUrl + "/api/plugin-proxy/barnacle-app/" + path;
    }

    function text(r) {
        return r.text().then(function (t) {
            return r.ok ? t : "HTTP " + r.status + "\n" + t;
        });
    }

    function fail(e) {
        return "request failed: " + e;
    }

    /* Barnacle daemon: daemon/<cmd>, form-encoded for stmt/add and stmt/rm */
    function call(method, path, form) {
        var opts = { method: method, credentials: "same-origin" };
        if (form) {
            opts.body = new URLSearchParams(form);
            opts.headers = { "Content-Type": "application/x-www-form-urlencoded" };
        }
        return fetch(proxy("daemon/" + path), opts).then(text, fail);
    }

    /* PMM's own API (Query Analytics) */
    function pmm(path, body) {
        return fetch("/v1/qan/" + path, {
            method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
        }).then(function (r) { return r.ok ? r.json() : null; }, function () { return null; });
    }

    /* `barnacle status` text -> fields, agents and statements (with their variants) */
    function parseStatus(t) {
        var s = { fields: {}, agents: [], stmts: {}, ok: false };
        var tmpl = null;
        t.split("\n").forEach(function (ln) {
            var m;
            if ((m = ln.match(/^(daemon|valkey|monitor|dpipes|cpu|memory|agents|statements) (.*)$/))) {
                s.fields[m[1]] = m[2];
                s.ok = true;
            } else if ((m = ln.match(/^ {2}agent pid (\d+) host (\S+) state (\S+) {2}(.*)$/))) {
                s.agents.push({ pid: m[1], host: m[2], state: m[3], cmd: m[4] });
            } else if ((m = ln.match(/^ {2}\[[0-9a-fx]+\] template (\d+) variant\(s\) hits (\d+) {2}(.*)$/))) {
                tmpl = { state: m[1] + " variant(s)", hits: m[2], key: "", kids: [] };
                s.stmts[m[3]] = tmpl;
            } else if ((m = ln.match(/^ {4}\[[0-9a-fx]+\] (\S+) +hits (\d+) {2}bytes (\d+) {2}(\S+)$/))) {
                if (tmpl) {
                    tmpl.kids.push({ state: m[1], hits: m[2], key: m[4] });
                }
            } else if ((m = ln.match(/^ {2}\[[0-9a-fx]+\] (\S+) +hits (\d+) {2}bytes (\d+) {2}(bncl:([^:]+))$/))) {
                tmpl = null;
                s.stmts[m[5]] = { state: m[1], hits: m[2], key: m[4], kids: [] };
            }
        });
        return s;
    }

    /* `barnacle procs` text -> [{pid, state, host, cmd}] */
    function parseProcs(t) {
        var out = [];
        t.split("\n").forEach(function (ln) {
            var m = ln.match(/^proc (\d+) (\S+) host (\S+) {2}(.*)$/);
            if (m) {
                out.push({ pid: m[1], state: m[2], host: m[3], cmd: m[4] });
            }
        });
        return out;
    }

    /* the config file (first part of `barnacle config`) -> {cli: [...], ports: [...]} */
    function parseConfig(t) {
        var at = t.indexOf("\n# /", 1);
        var body = at < 0 ? t : t.slice(0, at);
        var c = { cli: [], ports: [] };
        body.split("\n").forEach(function (ln) {
            var m = ln.match(/^\s*(intercept_cli|intercept_port)\s*=\s*(.*?)\s*$/);
            if (m && m[1] === "intercept_cli") {
                c.cli.push(m[2]);
            } else if (m) {
                c.ports.push(m[2]);
            }
        });
        return c;
    }

    /* the statement file (second part of `barnacle config`) -> [{name, query}] */
    function parseStatements(t) {
        var at = t.indexOf("\n# /", 1);
        var body = at < 0 ? "" : t.slice(at);
        var out = [];
        body.split(/\n---[ \t]*\n/).forEach(function (doc) {
            var name = doc.match(/^\s+name:\s*(\S+)\s*$/m);
            var q = doc.match(/\n\s+query:\s*>?\s*([\s\S]*?)(?=\n\s+[a-z_]+:\s|\s*$)/);
            if (name) {
                out.push({ name: name[1], query: q ? q[1].replace(/\s+/g, " ").trim() : "" });
            }
        });
        return out;
    }

    /* for spotting a QAN query among Barnacle's statements: values as ?, no LIMIT, no spacing or quoting */
    function norm(q) {
        return (q || "").replace(/\bDISTINCTROW\b/gi, "DISTINCT").replace(/'(?:[^'\\]|\\.)*'/g, "?").replace(/\b\d+(\.\d+)?\b/g, "?")
            .replace(/\s+LIMIT\s+[?\d]+(\s*,\s*[?\d]+)?\s*$/i, "").replace(/[\s`"]/g, "").toLowerCase();
    }

    var box = { padding: "12px 14px", borderRadius: "8px", background: "rgba(127,127,127,0.08)", marginBottom: "16px" };
    var row = { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", marginBottom: "10px" };
    var mono = { fontFamily: "monospace", fontSize: "12px", whiteSpace: "pre-wrap", wordBreak: "break-all" };
    var cell = { padding: "6px 10px", borderBottom: "1px solid rgba(127,127,127,0.2)", textAlign: "left", verticalAlign: "top" };
    var table = { width: "100%", borderCollapse: "collapse" };

    function useBarnacle() {
        var st = React.useState("");
        var cf = React.useState("");
        var pr = React.useState("");
        function refresh() {
            call("GET", "status").then(st[1]);
            call("GET", "config").then(cf[1]);
            call("GET", "procs").then(pr[1]);
        }
        React.useEffect(function () {
            refresh();
            var t = setInterval(refresh, 5000);
            return function () { clearInterval(t); };
        }, []);
        return { status: st[0], config: cf[0], procs: pr[0], refresh: refresh };
    }

    /* --- Barnacle control ------------------------------------------------- */

    function Control() {
        var b = useBarnacle();
        var out = React.useState("");
        var nm = React.useState("");
        var qy = React.useState("");
        var cl = React.useState("");
        var po = React.useState("");
        var op = React.useState({});
        var output = out[0], setOutput = out[1];
        var name = nm[0], setName = nm[1];
        var query = qy[0], setQuery = qy[1];
        var cli = cl[0], setCli = cl[1];
        var port = po[0], setPort = po[1];
        var open = op[0], setOpen = op[1];

        /* run commands one after another; show every reply */
        function run(steps) {
            setOutput("...");
            var log = [];
            steps.reduce(function (prev, step) {
                return prev.then(function () {
                    return call("POST", step.path, step.form).then(function (t) {
                        log.push(step.path + ": " + t.trim());
                    });
                });
            }, Promise.resolve()).then(function () {
                setOutput(log.join("\n"));
                b.refresh();
            });
        }

        var s = parseStatus(b.status);
        var procs = parseProcs(b.procs);
        var conf = parseConfig(b.config);
        var stmts = parseStatements(b.config);
        var f = s.fields;
        var running = f.monitor === "on";

        var header = h("div", { style: row },
            h("img", { src: ICON, width: 32, height: 32, alt: "" }),
            h(ui.Badge, { text: s.ok ? "daemon " + f.daemon : "daemon unreachable", color: s.ok ? "green" : "red" }),
            h(ui.Badge, { text: "valkey " + (f.valkey || "?"), color: f.valkey === "connected" ? "green" : "orange" }),
            h(ui.Badge, { text: "monitor " + (f.monitor || "?"), color: running ? "green" : "orange" }),
            h(ui.Badge, { text: "cpu " + (f.cpu || "?"), color: "blue" }),
            h(ui.Badge, { text: "memory " + (f.memory || "?"), color: "blue" }),
            h(ui.Badge, { text: "dpipes " + (f.dpipes || "?"), color: "purple" }));

        var controls = h("div", { style: row },
            h(ui.Button, { icon: "play", onClick: function () {
                run([{ path: "monitor/on" }, { path: "attach" }, { path: "enable" }]);
            } }, "Start"),
            h(ui.Button, { icon: "pause", variant: "secondary", onClick: function () {
                run([{ path: "detach" }, { path: "monitor/off" }]);
            } }, "Stop"),
            h(ui.Button, { icon: "sync", variant: "secondary", onClick: function () { run([{ path: "reload" }]); } }, "Reload"),
            h(ui.Button, { icon: "power", variant: "destructive", onClick: function () { run([{ path: "down" }]); } }, "Restart daemon"));

        /* attach: an unattached process is ERTL-loaded first; a detached one only re-enabled */
        function attach(p) {
            if (p.state === "unattached") {
                run([{ path: "attach/" + p.pid }, { path: "enable/" + p.pid }]);
            } else {
                run([{ path: "enable/" + p.pid }]);
            }
        }
        var stateColor = { attached: "green", detached: "orange", unattached: "blue" };
        var procTable = h("table", { style: table },
            h("thead", null, h("tr", null, h("th", { style: cell }, "PID"), h("th", { style: cell }, "Host (pod)"),
                h("th", { style: cell }, "State"), h("th", { style: cell }, "Command"), h("th", { style: cell }, ""))),
            h("tbody", null, procs.length ? procs.map(function (p) {
                return h("tr", { key: p.pid },
                    h("td", { style: cell }, p.pid), h("td", { style: cell }, p.host),
                    h("td", { style: cell }, h(ui.Badge, { text: p.state, color: stateColor[p.state] || "red" })),
                    h("td", { style: Object.assign({}, cell, mono) }, p.cmd),
                    h("td", { style: cell },
                        p.state === "attached" ?
                            h(ui.Button, { size: "sm", variant: "secondary", onClick: function () { run([{ path: "detach/" + p.pid }]); } }, "Detach") :
                            h(ui.Button, { size: "sm", onClick: function () { attach(p); } }, "Attach")));
            }) : h("tr", null, h("td", { style: cell, colSpan: 5 },
                running ? "No matching processes." : "The monitor is off. Press Start."))));

        function ruleList(items, kind) {
            return h("table", { style: table }, h("tbody", null, items.length ? items.map(function (v) {
                return h("tr", { key: v },
                    h("td", { style: Object.assign({}, cell, mono) }, v),
                    h("td", { style: cell }, h(ui.Button, { size: "sm", variant: "destructive", onClick: function () {
                        run([{ path: kind + "/rm", form: { value: v } }]);
                    } }, "Remove")));
            }) : h("tr", null, h("td", { style: cell }, "None"))));
        }
        var config = h("div", null,
            h("h4", null, "Command lines (intercept_cli)"),
            ruleList(conf.cli, "cli"),
            h("div", { style: row },
                h("div", { style: { flex: "1" } }, h(ui.Input, { value: cli, placeholder: 'on_demand,"python3" "/opt/venv/bin/gunicorn"',
                    onChange: function (e) { setCli(e.currentTarget.value); } })),
                h(ui.Button, { size: "sm", icon: "plus", onClick: function () { run([{ path: "cli/add", form: { value: cli.trim() } }]); } }, "Add")),
            h("h4", null, "MySQL ports (intercept_port)"),
            ruleList(conf.ports, "port"),
            h("div", { style: row },
                h("div", { style: { width: "160px" } }, h(ui.Input, { value: port, placeholder: "3306",
                    onChange: function (e) { setPort(e.currentTarget.value.replace(/[^0-9]/g, "")); } })),
                h(ui.Button, { size: "sm", icon: "plus", onClick: function () { run([{ path: "port/add", form: { value: port } }]); } }, "Add")));

        var stmtRows = [];
        stmts.forEach(function (x) {
            var live = s.stmts[x.name] || { state: "not loaded", hits: "0", key: "", kids: [] };
            var kids = live.kids || [];
            stmtRows.push(h("tr", { key: x.name },
                h("td", { style: cell }, x.name),
                h("td", { style: cell }, live.state),
                h("td", { style: cell }, live.hits || "0"),
                h("td", { style: Object.assign({}, cell, mono) }, live.key || (kids.length ? "one per variant" : "")),
                h("td", { style: Object.assign({}, cell, mono) }, x.query.length > 220 ? x.query.slice(0, 220) + "…" : x.query),
                h("td", { style: cell },
                    kids.length ? h(ui.Button, { size: "sm", variant: "secondary", onClick: function () {
                        var n = Object.assign({}, open); n[x.name] = !open[x.name]; setOpen(n);
                    } }, open[x.name] ? "Hide variants" : "Variants") : null, " ",
                    h(ui.Button, { size: "sm", variant: "destructive", onClick: function () {
                        run([{ path: "stmt/rm", form: { name: x.name } }]);
                    } }, "Remove"))));
            if (open[x.name]) {
                kids.forEach(function (k) {
                    stmtRows.push(h("tr", { key: x.name + k.key },
                        h("td", { style: cell }, ""), h("td", { style: cell }, k.state), h("td", { style: cell }, k.hits),
                        h("td", { style: Object.assign({}, cell, mono), colSpan: 3 }, k.key)));
                });
            }
        });
        var stmtTable = h("table", { style: table },
            h("thead", null, h("tr", null, h("th", { style: cell }, "Name"), h("th", { style: cell }, "State"),
                h("th", { style: cell }, "Hits"), h("th", { style: cell }, "Valkey key"), h("th", { style: cell }, "Query"),
                h("th", { style: cell }, ""))),
            h("tbody", null, stmtRows.length ? stmtRows :
                h("tr", null, h("td", { style: cell, colSpan: 6 }, "No statements. Nothing is cached."))));

        var addForm = h("div", null,
            h(ui.Field, { label: "Name" }, h(ui.Input, { value: name, placeholder: "e.g. breed-leaderboard",
                onChange: function (e) { setName(e.currentTarget.value); } })),
            h(ui.Field, { label: "Query", description: "The SELECT as the application sends it. A ? makes a template." },
                h(ui.TextArea, { rows: 4, value: query, onChange: function (e) { setQuery(e.currentTarget.value); } })),
            h(ui.Button, { icon: "plus", onClick: function () {
                run([{ path: "stmt/add", form: { name: name.trim(), query: query.replace(/\s+/g, " ").trim() } }]);
            } }, "Add statement"));

        var raw = h("div", null,
            h("h4", null, "Status"), h("div", { style: Object.assign({}, box, mono) }, b.status),
            h("h4", null, "Processes"), h("div", { style: Object.assign({}, box, mono) }, b.procs),
            h("h4", null, "Configuration"), h("div", { style: Object.assign({}, box, mono) }, b.config));

        return h("div", null,
            header, controls,
            output ? h("div", { style: Object.assign({}, box, mono) }, output) : null,
            h("h3", null, "Processes"), h("div", { style: box }, procTable),
            h("h3", null, "Statements"), h("div", { style: box }, stmtTable),
            h("h3", null, "Add a statement"), h("div", { style: box }, addForm),
            h("h3", null, "Configuration"), h("div", { style: box }, config),
            h(ui.CollapsableSection, { label: "Raw output", isOpen: false }, raw));
    }

    /* --- Slow MySQL queries (from Query Analytics) ------------------------- */

    function SlowQueries(props) {
        var b = useBarnacle();
        var rs = React.useState(null);
        var ms = React.useState({});
        var fs = React.useState(props.show || "all");
        var rows = rs[0], setRows = rs[1];
        var msgs = ms[0], setMsgs = ms[1];
        var show = fs[0], setShow = fs[1];
        var range = props.timeRange;

        function period() {
            var to = range ? range.to.toDate() : new Date();
            var from = range ? range.from.toDate() : new Date(to.getTime() - 15 * 60000);
            return { period_start_from: from.toISOString(), period_start_to: to.toISOString() };
        }

        function load() {
            var body = Object.assign(period(), {
                group_by: "queryid", order_by: "-load", columns: ["load", "num_queries", "query_time"],
                labels: [{ key: "schema", value: ["shop", "sbtest"] }], limit: 15, offset: 0
            });
            pmm("metrics:getReport", body).then(function (r) {
                setRows(r && r.rows ? r.rows.filter(function (x) {
                    return x.dimension && /^\s*SELECT/i.test(x.fingerprint);
                }) : []);
            });
        }

        React.useEffect(function () {
            load();
            var t = setInterval(load, 30000);
            return function () { clearInterval(t); };
        }, [range && range.from.valueOf(), range && range.to.valueOf()]);

        function say(id, m) {
            setMsgs(function (o) { var n = Object.assign({}, o); n[id] = m; return n; });
        }

        /* asTemplate: QAN's fingerprint (values as ?), with LIMIT ? dropped */
        function cache(x, asTemplate) {
            say(x.dimension, "...");
            pmm("query:getExample", Object.assign(period(), { filter_by: x.dimension, group_by: "queryid", limit: 1 }))
                .then(function (r) {
                    var ex = r && r.query_examples && r.query_examples[0] ? r.query_examples[0].example : "";
                    var q = ex;
                    if (asTemplate) {
                        q = x.fingerprint.replace(/\s+LIMIT \?( , \?)?\s*$/i, "").replace(/\bDISTINCTROW\b/gi, "DISTINCT");
                    }
                    if (!q) {
                        say(x.dimension, "QAN has no example of this query yet");
                        return;
                    }
                    var table = (x.fingerprint.match(/FROM\s+`?(\w+)`?/i) || [null, "query"])[1];
                    var name = table.replace(/_/g, "-") + "-" + x.dimension.slice(0, 6) + (asTemplate ? "-t" : "");
                    call("POST", "stmt/add", { name: name, query: q.replace(/\s+/g, " ").trim() }).then(function (t) {
                        say(x.dimension, t.trim() === "ok" ? "cached as " + name : t.trim());
                        b.refresh();
                    });
                });
        }

        var stmts = parseStatements(b.config);
        var bs = parseStatus(b.status);
        function cachedAs(x) {
            var fp = norm(x.fingerprint);
            for (var ii = 0; ii < stmts.length; ii++) {
                if (stmts[ii].name.indexOf(x.dimension.slice(0, 6)) >= 0 || norm(stmts[ii].query) === fp) {
                    return stmts[ii].name;
                }
            }
            return "";
        }

        var secs = (function () { var p = period(); return (new Date(p.period_start_to) - new Date(p.period_start_from)) / 1000; })();

        var shown = rows;
        if (rows !== null && show === "uncached") {
            shown = rows.filter(function (x) { return !cachedAs(x); });
        }

        var body = rows === null ? h("tr", null, h("td", { style: cell, colSpan: 6 }, "Loading Query Analytics…")) :
            rows.length === 0 ? h("tr", null, h("td", { style: cell, colSpan: 6 }, "Query Analytics has no queries for this time range.")) :
            shown.length === 0 ? h("tr", null, h("td", { style: cell, colSpan: 6 }, "Every query here is already in Barnacle.")) :
            shown.map(function (x) {
                var avg = x.metrics && x.metrics.query_time ? x.metrics.query_time.stats.avg : 0;
                var mine = cachedAs(x);
                var rewritten = /SLEEP/.test(x.fingerprint);
                return h("tr", { key: x.dimension },
                    h("td", { style: cell }, x.rank),
                    h("td", { style: Object.assign({}, cell, mono), title: x.fingerprint },
                        x.fingerprint.length > 200 ? x.fingerprint.slice(0, 200) + "…" : x.fingerprint),
                    h("td", { style: cell }, (avg * 1000).toFixed(avg < 0.01 ? 2 : 0) + " ms"),
                    h("td", { style: cell }, (x.num_queries / secs).toFixed(2) + "/s"),
                    h("td", { style: cell }, (x.load || 0).toFixed(3)),
                    h("td", { style: Object.assign({ minWidth: "230px" }, cell) },
                        mine ? h("div", null, h(ui.Badge, { text: "in Barnacle: " + mine + " (" + ((bs.stmts[mine] || {}).state || "not loaded") + ")", color: "green" })) :
                        rewritten ? h("div", { style: { fontSize: "12px" } }, "Rewritten by the server (query rewriter): cache the original statement from the Barnacle page.") :
                        h("div", { style: row },
                            h("button", { className: "css-btn", onClick: function () { cache(x, false); },
                                style: { display: "inline-flex", alignItems: "center", gap: "6px", padding: "4px 10px 4px 4px", borderRadius: "16px",
                                         border: "1px solid #3aa0b3", background: "rgba(58,160,179,0.15)", color: "inherit", cursor: "pointer" } },
                                h("img", { src: ICON, width: 22, height: 22, alt: "" }), "Cache with Barnacle"),
                            h(ui.Button, { size: "sm", variant: "secondary", onClick: function () { cache(x, true); } }, "as template")),
                        msgs[x.dimension] ? h("div", { style: Object.assign({ marginTop: "4px" }, mono) }, msgs[x.dimension]) : null));
            });

        return h("div", null,
            h("div", { style: row }, h("img", { src: ICON, width: 28, height: 28, alt: "" }),
                h("span", null, "The exchange's heaviest MySQL statements, from Query Analytics. ",
                  h("b", null, "Cache with Barnacle"), " caches the statement exactly as it was run; ",
                  h("b", null, "as template"), " caches every variant (a ? for each value)."),
                h(ui.RadioButtonGroup, { size: "sm", value: show, onChange: setShow, options: [
                    { value: "all", label: "All queries" },
                    { value: "uncached", label: "Not in Barnacle" }
                ] }),
                h(ui.Button, { size: "sm", variant: "secondary", icon: "sync", onClick: load }, "Refresh")),
            h("table", { style: table },
                h("thead", null, h("tr", null, h("th", { style: cell }, "#"), h("th", { style: cell }, "Query"),
                    h("th", { style: cell }, "Avg time"), h("th", { style: cell }, "Rate"), h("th", { style: cell }, "Load"),
                    h("th", { style: cell }, "Barnacle"))),
                h("tbody", null, body)));
    }

    function Panel(props) {
        var v = props.options.view;
        var body;
        if (v === "slowqueries") {
            body = h(SlowQueries, { timeRange: props.timeRange, show: props.options.show });
        } else {
            body = h(Control);
        }
        return h("div", { style: { height: "100%", overflow: "auto", padding: "4px" } }, body);
    }

    return {
        plugin: new data.PanelPlugin(Panel).setPanelOptions(function (b) {
            return b.addRadio({
                path: "view", name: "View", defaultValue: "control",
                settings: { options: [
                    { value: "control", label: "Barnacle" },
                    { value: "slowqueries", label: "Slow MySQL queries" }
                ] }
            }).addRadio({
                path: "show", name: "Slow MySQL queries: show", defaultValue: "all",
                settings: { options: [
                    { value: "all", label: "All queries" },
                    { value: "uncached", label: "Not in Barnacle" }
                ] },
                showIf: function (o) { return o.view === "slowqueries"; }
            });
        })
    };
});
