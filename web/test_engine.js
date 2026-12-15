/* Parity tests: the JS engine vs the Python engine's actual outputs. */
"use strict";
const V = require("./veritas_engine.js");
const fs = require("fs");
const assert = require("assert");

let passed = 0, failed = 0;
function ok(name, cond) {
  if (cond) { passed++; }
  else { failed++; console.error("FAIL:", name); }
}

// ---- 1) event normalization (aliases, type inference) --------------------
const ev = V.toEvent({ EventID: "1", Image: "/bin/sh", ParentImage: "/usr/sbin/php-fpm", User: "www", ComputerName: "web-01", TimeCreated: 10 });
ok("alias Image->process", ev.process === "/bin/sh");
ok("alias ParentImage", ev.parent_process === "/usr/sbin/php-fpm");
ok("alias ComputerName->host", ev.host === "web-01");
ok("type infer 4688", V.toEvent({ EventID: "4688" }).type === "ProcessCreate");
ok("type infer eid3", V.toEvent({ event_id: "3" }).type === "NetworkConnect");
ok("type infer 4625", V.toEvent({ EventID: "4625" }).type === "AuthLogon");
ok("lsass marker", V.toEvent({ TargetObject: "lsass.exe" }).type === "LsassAccess");

// ---- 2) sigma parse + match semantics ------------------------------------
const SHELL_RULE = `
id: sig-web-shell
title: web server spawns shell
logsource: {category: process_creation}
detection:
    sel:
        Image|re: '/bin/(sh|bash)'
    filter_benign:
        User: nginx-monitor
    condition: sel and not filter_benign
`;
const rules = V.parseSigmaDocs(SHELL_RULE);
ok("one rule parsed", rules.length === 1);
const r = rules[0];
ok("block table", JSON.stringify(r.blockNames) === JSON.stringify([["sel", false, 1], ["filter_benign", true, 1]]));
ok("condition rendered", r.condition === "(sel AND NOT(filter_benign))");
const mk = over => V.toEvent({ EventID: "1", Image: "/bin/sh", ParentImage: "/usr/sbin/php-fpm", User: "www", ComputerName: "web-01", TimeCreated: 10, ...over });
ok("fires on sh", V.ruleMatches(r, mk({})) === true);
ok("filter excludes nginx-monitor", V.ruleMatches(r, mk({ User: "nginx-monitor" })) === false);
ok("fullmatch: /usr/bin/shell no", V.ruleMatches(r, mk({ Image: "/usr/bin/shell" })) === false);
ok("bash also fires", V.ruleMatches(r, mk({ Image: "/bin/bash" })) === true);

// any-of list semantics
const LIST = V.parseSigmaDocs(`
id: r-list
title: t
detection:
    sel:
        - Image: /bin/sh
        - Image: /bin/bash
    condition: sel
`)[0];
ok("list any-of: sh", V.ruleMatches(LIST, mk({ Image: "/bin/sh" })));
ok("list any-of: bash", V.ruleMatches(LIST, mk({ Image: "/bin/bash" })));
ok("list any-of: dash no", !V.ruleMatches(LIST, mk({ Image: "/bin/dash" })));

// contains/startswith/endswith + negate
const CONT = V.parseSigmaDocs(`id: c\ntitle: t\ndetection:\n    sel:\n        CommandLine|contains: whoami\n    condition: sel`)[0];
ok("contains hit", V.ruleMatches(CONT, mk({ CommandLine: "/bin/sh -c whoami" })));
ok("contains miss", !V.ruleMatches(CONT, mk({ CommandLine: "/bin/sh -c id" })));
const NEG = V.parseSigmaDocs(`id: n\ntitle: t\ndetection:\n    sel:\n        Image|endswith|not: powershell.exe\n    condition: sel`)[0];
ok("negate endswith: sh yes", V.ruleMatches(NEG, mk({})) === true);
ok("negate endswith: powershell no", V.ruleMatches(NEG, mk({ Image: "powershell.exe" })) === false);

// unknown modifier rejected
let threw = false;
try { V.parseSigmaDocs(`id: x\ntitle: t\ndetection:\n    sel:\n        Image|zzz: q\n    condition: sel`); } catch { threw = true; }
ok("unknown modifier rejected", threw);

// unknown field term = false (fail closed)
const UNK = V.parseSigmaDocs(`id: u\ntitle: t\ndetection:\n    sel:\n        TotallyNotAField: x\n    condition: sel`)[0];
ok("unknown field never matches", V.ruleMatches(UNK, mk({})) === false);

// case-insensitive equality
const CASE = V.parseSigmaDocs(`id: ci\ntitle: t\ndetection:\n    sel:\n        Image: /BIN/SH\n    condition: sel`)[0];
ok("case-insensitive eq", V.ruleMatches(CASE, mk({ Image: "/bin/sh" })));

// ---- 3) audits ------------------------------------------------------------
const deadRules = V.parseSigmaDocs(SHELL_RULE + "\n---\n" + `id: sig-dead\ntitle: t\nlogsource: {category: proxy}\ndetection:\n    sel:\n        DestinationHostname|endswith: .evil.com\n    condition: sel`);
const dead = V.checkReachability(deadRules);
ok("dead rule detected", dead.length === 1 && dead[0].rule_id === "sig-dead");
const gaps = V.checkKBCoverage([rules[0]]);
const gapKeys = gaps.map(g => g.pattern_id + ":" + g.action);
ok("KB gap AP-05:cred_access", gapKeys.includes("AP-05:cred_access"));
ok("KB gap AP-06:net_connect", gapKeys.includes("AP-06:net_connect"));

// ---- 4) parity with the REAL Python outputs (demo scene) ------------------
const path = require("path");
const cliDir = process.env.VERITAS_CLI_DIR || path.join(__dirname, "..", "tests", "data", "phase10_cli");
const rulesYml = fs.readFileSync(cliDir + "/rules.yml", "utf8");
const eventsJsonl = fs.readFileSync(cliDir + "/events.jsonl", "utf8");
const pyScan = JSON.parse(fs.readFileSync(cliDir + "/scan.json", "utf8"));
const pyAudit = JSON.parse(fs.readFileSync(cliDir + "/audit.json", "utf8"));
const pyTrace = JSON.parse(fs.readFileSync(cliDir + "/trace.json", "utf8"));

const jRules = V.parseSigmaDocs(rulesYml);
const jEvents = eventsJsonl.trim().split("\n").map(JSON.parse).map(V.toEvent);
ok("6 rules parsed", jRules.length === 6);
ok("64 events loaded", jEvents.length === pyScan.n_events);

const jScan = V.scan(jRules, jEvents);
const jFired = Object.fromEntries(Object.entries(jScan).filter(([, v]) => v.length).map(([k, v]) => [k, v.length]));
const pyFiredCounts = Object.fromEntries(Object.entries(pyScan.fired).map(([k, v]) => [k, v.length]));
ok("scan fired set matches Python", JSON.stringify(Object.keys(jFired).sort()) === JSON.stringify(Object.keys(pyScan.fired).sort()));
ok("scan per-rule counts match Python", JSON.stringify(jFired) === JSON.stringify(pyFiredCounts));
ok("scan silent matches Python", JSON.stringify(jScan ? Object.keys(jScan).filter(k => !jScan[k].length).sort() : []) === JSON.stringify(pyScan.silent));

const jDead = V.checkReachability(jRules);
ok("audit dead rules match Python", JSON.stringify(jDead.map(d => d.rule_id)) === JSON.stringify(pyAudit.dead_rules.map(d => d.rule_id)));
const jGaps = V.checkKBCoverage(jRules).map(g => g.pattern_id + ":" + g.action).sort();
const pyGaps = pyAudit.kb_coverage_gaps.map(g => g.pattern_id + ":" + g.action).sort();
ok("audit KB gaps match Python", JSON.stringify(jGaps) === JSON.stringify(pyGaps));

const jAlerts = V.trace(jRules, jEvents).filter(a => a.events.length);
ok("trace alert set matches Python", JSON.stringify(jAlerts.map(a => a.rule_id).sort()) === JSON.stringify(pyTrace.alerts.map(a => a.rule_id).sort()));
for (const pyA of pyTrace.alerts) {
  const jA = jAlerts.find(a => a.rule_id === pyA.rule_id);
  ok("alert graph nodes match: " + pyA.rule_id,
    JSON.stringify(jA.graph.nodes.map(n => n.node_id).sort()) === JSON.stringify(pyA.graph.nodes.sort()));
  ok("alert graph edge count match: " + pyA.rule_id, jA.graph.edges.length === pyA.graph.edges.length);
}

const ug = V.unionGraph(V.trace(jRules, jEvents));
ok("union graph size matches Python", ug.nodes.length === pyTrace.union_graph.nodes && ug.edges.length === pyTrace.union_graph.edges);

// ---- 5) blast radius parity with phase10 report ---------------------------
const pyReport = JSON.parse(fs.readFileSync(process.env.VERITAS_PY_REPORT || path.join(__dirname, "..", "tests", "data", "phase10_detection_report.json"), "utf8"));
const br = V.blastRadius(ug);
ok("containment_holds matches", br.containment_holds === pyReport.union_blast_radius.containment_holds);
ok("reachable critical includes db-01 & backup-vault",
  br.reachable_critical.includes("db-01") && br.reachable_critical.includes("backup-vault"));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
