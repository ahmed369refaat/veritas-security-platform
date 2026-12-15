/* Veritas JS engine — faithful port of the Python platform (Phases 1/9/10).
 * Same alias table, same Sigma semantics (any-of lists, fullmatch `re`,
 * fail-closed unknown blocks), same replay/complete rules, same KB.
 * Exported as a plain object so it runs in Node (tests) and the browser
 * (interactive page) from one file. */
"use strict";

// ---- Phase 1: aliases & event model -------------------------------------
const ALIASES = {
  EventID: "event_id", event_code: "event_id",
  TimeCreated: "ts", timestamp: "ts", "@timestamp": "ts", UtcTime: "ts",
  ComputerName: "host", Computer: "host", Hostname: "host",
  SubjectUserName: "user", TargetUserName: "user", AccountName: "user",
  Image: "process", ProcessName: "process", exe: "process",
  ParentImage: "parent_process", ParentProcessName: "parent_process",
  ProcessId: "pid", ParentProcessId: "ppid",
  ProcessGuid: "logon_id", TargetLogonId: "logon_id", SubjectLogonId: "logon_id",
  CommandLine: "command_line", " commandline": "command_line",
  TargetObject: "target_object", DestinationIp: "dst_ip",
  DestinationPort: "dst_port", SourceIp: "src_ip",
  SourceNetworkAddress: "src_ip", Status: "success",
};
const FIELDS = ["event_id", "type", "ts", "host", "user", "process",
  "parent_process", "pid", "ppid", "logon_id", "command_line",
  "target_object", "src_ip", "dst_ip", "dst_port", "success"];

function inferType(rec) {
  const t = rec.type;
  if (t && ["ProcessCreate", "AuthLogon", "NetworkConnect", "LsassAccess", "FileCreate"].includes(t)) return t;
  if (String(rec.event_id ?? "") === "3") return "NetworkConnect";
  const combined = Object.values(rec).join(" ");
  if (["4688"].some(m => combined.includes(m))) return "ProcessCreate";
  if (["4624", "4625", "4771", "4776"].some(m => combined.includes(m))) return "AuthLogon";
  if (["LsassAccess", "lsass", "4656", "4103"].some(m => combined.includes(m))) return "LsassAccess";
  if (combined.includes("FileCreate")) return "FileCreate";
  return "ProcessCreate";
}

function toEvent(rec) {
  const norm = {};
  for (const [k, v] of Object.entries(rec)) {
    const mapped = ALIASES[k] ?? k;
    // case-insensitive fold for un-aliased keys (Sigma writes `User`,
    // the model field is `user`) — matches the Python matcher's
    // lower-case fallback at match time, applied once at load
    norm[mapped] = v;
    if (!FIELDS.includes(mapped)) {
      const lower = mapped.toLowerCase();
      if (FIELDS.includes(lower)) norm[lower] = v;
    }
  }
  const ev = { type: inferType(norm), ts: Number(norm.ts) || 0 };
  for (const f of FIELDS) if (f !== "type" && norm[f] !== undefined && norm[f] !== null && norm[f] !== "") ev[f] = norm[f];
  if ("event_id" in ev) ev.event_id = String(ev.event_id);
  if ("dst_port" in ev) ev.dst_port = parseInt(ev.dst_port, 10);
  if ("success" in ev) ev.success = ["true", "success", "0x0", "ok"].includes(String(ev.success).toLowerCase());
  return ev;
}

// ---- Phase 10: Sigma parsing & matching (port of matcher.py) -----------
function parseSigmaDocs(text) {
  // split on --- document separators, parse each with a minimal YAML subset:
  // mappings, nested maps, lists of maps, quoted/plain scalars
  return text.split(/\n---\n?/).map(s => s.trim()).filter(Boolean).map(parseOneRule);
}

function parseOneRule(doc) {
  const root = miniYaml(doc);
  const det = root.detection || {};
  const blocks = {};
  for (const [k, v] of Object.entries(det)) if (k !== "condition") blocks[k] = v;
  if (!Object.keys(blocks).length) throw new Error("no detection blocks");
  const condText = det.condition || "selection";
  const selections = [], filters = [], blockNames = [];
  for (const [name, body] of Object.entries(blocks)) {
    const isFilter = name.toLowerCase().includes("filter");
    const groups = Array.isArray(body) ? body : [body];
    for (const g of groups) {
      const terms = [];
      for (const [rawField, val] of Object.entries(g || {})) {
        const vals = Array.isArray(val) ? val : [val];
        for (const v of vals) terms.push(fieldMatch(rawField, String(v)));
      }
      (isFilter ? filters : selections).push({ terms });
    }
    blockNames.push([name, isFilter, groups.length]);
  }
  return {
    rule_id: String(root.id || "sigma-unknown"),
    title: String(root.title || ""),
    level: String(root.level || "medium"),
    logsource: root.logsource || {},
    selections, filters, blockNames,
    condition: normalizeCondition(condText, blocks),
  };
}

function fieldMatch(rawField, value) {
  if (!rawField.includes("|")) return { field: rawField, value, modifier: null, negate: false };
  const parts = rawField.split("|");
  const base = parts[0], mods = parts.slice(1);
  const KNOWN = ["contains", "startswith", "endswith", "re", "base64offset"];
  const modifier = KNOWN.includes(mods[0]) ? mods[0] : null;
  if (mods[0] && !modifier) throw new Error(`unsupported modifier '${mods[0]}' on '${rawField}'`);
  return { field: base, value, modifier, negate: parts.length > 1 && parts[parts.length - 1] === "not" };
}

// mini-YAML: mappings / lists / scalars, enough for Sigma rules
function miniYaml(text) {
  const lines = text.split("\n").map(l => l.replace(/#.*$/, "").replace(/\r$/, "")).filter(l => l.trim());
  let pos = 0;
  function parseBlock(indent) {
    if (pos >= lines.length) return null;
    const node = {};
    while (pos < lines.length) {
      const line = lines[pos];
      const curIndent = line.length - line.trimStart().length;
      if (curIndent < indent) break;
      const trimmed = line.trim();
      if (trimmed.startsWith("- ")) {
        // list of items at this indent — collect into array
        const arr = [];
        while (pos < lines.length) {
          const l = lines[pos];
          const li = l.length - l.trimStart().length;
          if (li !== curIndent || !l.trim().startsWith("-")) break;
          const inline = l.trim().slice(2).trim();
          pos++;
          if (inline.includes(":")) {
            // map item starting inline: "Image: /bin/sh" then deeper keys
            const obj = {};
            const m = splitKV(inline);
            if (m) { obj[m[0]] = m[1]; }
            const nextIndent = li + 2;
            while (pos < lines.length) {
              const l2 = lines[pos];
              const i2 = l2.length - l2.trimStart().length;
              if (i2 < nextIndent || l2.trim().startsWith("- ") && i2 <= curIndent) break;
              const m2 = splitKV(l2.trim());
              if (!m2) break;
              obj[m2[0]] = m2[1];
              pos++;
            }
            arr.push(obj);
          } else {
            arr.push(scalar(inline));
          }
        }
        return arr;
      }
      const kv = splitKV(trimmed);
      if (!kv) { pos++; continue; }
      const [key, inlineVal] = kv;
      pos++;
      if (inlineVal !== "") { node[key] = scalar(inlineVal); }
      else {
        // child block: list or map at deeper indent
        if (pos < lines.length) {
          const nextLine = lines[pos];
          const ni = nextLine.length - nextLine.trimStart().length;
          if (ni > curIndent) {
            const child = parseBlock(ni);
            if (child !== null) node[key] = child;
          } else if (nextLine.trim().startsWith("- ")) {
            node[key] = parseBlock(curIndent); // list at same indent
          }
        }
        if (!(key in node)) node[key] = {};
      }
    }
    return node;
  }
  function splitKV(s) {
    const m = s.match(/^([^:]+):\s*(.*)$/);
    if (!m) return null;
    return [m[1].trim().replace(/^['"]|['"]$/g, ""), m[2].trim()];
  }
  function scalar(v) {
    if (v.startsWith("[") && v.endsWith("]")) {
      return v.slice(1, -1).split(",").map(x => scalar(x.trim()));
    }
    if (v.startsWith("{") && v.endsWith("}")) {
      // inline flow mapping: {category: process_creation, product: windows}
      const obj = {};
      for (const part of v.slice(1, -1).split(",")) {
        const kv = splitKV(part.trim());
        if (kv) obj[kv[0]] = scalar(kv[1]);
      }
      return obj;
    }
    return v.replace(/^['"]|['"]$/g, "");
  }
  const result = parseBlock(0);
  return result || {};
}

function normalizeCondition(text, blocks) {
  // port of _ConditionParser.render(): refs stay by name, not/and/or kept
  const tokens = text.match(/1 of|all of|\(|\)|\bnot\b|\band\b|\bor\b|[\w*.\-]+/gi) || [];
  function parseTokens(toks) {
    let i = 0;
    const peek = () => toks[i], take = () => toks[i++];
    function expr() {
      let node = term();
      while (peek() && ["and", "or"].includes(peek().toLowerCase())) {
        const op = take().toLowerCase();
        node = { op, kids: [node, term()] };
      }
      return node;
    }
    function term() {
      if (peek() && peek().toLowerCase() === "not") { take(); return { op: "not", kids: [term()] }; }
      if (peek() === "(") { take(); const n = expr(); take(); return n; }
      const tok = peek() || "";
      if (["1 of", "all of"].includes(tok.toLowerCase())) {
        take();
        const pat = take();
        const names = Object.keys(blocks).filter(n => globMatch(n, pat));
        if (!names.length) throw new Error(`condition: glob '${pat}' matches no block`);
        return { op: tok.toLowerCase() === "1 of" ? "any" : "all", kids: names.map(n => ({ op: "ref", kids: [n] })) };
      }
      if (/^[\w*.\-]+$/.test(tok)) {
        take();
        if (!(tok in blocks)) throw new Error(`condition: unknown block '${tok}'`);
        return { op: "ref", kids: [tok] };
      }
      throw new Error(`condition: unexpected token '${tok}'`);
    }
    const node = expr();
    if (i < toks.length) throw new Error(`condition: trailing token '${toks[i]}'`);
    return node;
  }
  function renderNode(n) {
    if (n.op === "ref") return n.kids[0];
    if (n.op === "not") return `NOT(${renderNode(n.kids[0])})`;
    const joiner = { and: " AND ", or: " OR ", any: " OR ", all: " AND " }[n.op];
    return "(" + n.kids.map(renderNode).join(joiner) + ")";
  }
  return renderNode(parseTokens(tokens));
}

function globMatch(name, pat) {
  const re = new RegExp("^" + pat.split("*").map(escapeRe).join(".*") + "$");
  return re.test(name);
}
function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

// ---- matcher (port of SigmaMatcher) -------------------------------------
function fieldValues(ev, name) {
  let key = ALIASES[name] ?? name;
  if (!FIELDS.includes(key)) {
    const lower = Object.fromEntries(FIELDS.map(f => [f.toLowerCase(), f]));
    key = lower[name.toLowerCase()] ?? key;
  }
  if (!FIELDS.includes(key)) return [];
  const v = ev[key];
  if (v === undefined || v === null || v === "") return [];
  if (typeof v === "boolean") return [v ? "true" : "false"];
  return [String(v)];
}

function matchOne(fm, ev) {
  const vals = fieldValues(ev, fm.field);
  if (!vals.length) {
    const known = new Set([...FIELDS.map(f => f.toLowerCase()), ...Object.keys(ALIASES).map(k => k.toLowerCase())]);
    if (!known.has(fm.field.toLowerCase())) return false;  // broken rule term
    return fm.negate;  // absent value: negated holds vacuously
  }
  let hit = false;
  for (const v of vals) {
    const a = v.toLowerCase(), b = fm.value.toLowerCase();
    if (!fm.modifier || fm.modifier === "base64offset") hit = hit || a === b;
    else if (fm.modifier === "contains") hit = hit || a.includes(b);
    else if (fm.modifier === "startswith") hit = hit || a.startsWith(b);
    else if (fm.modifier === "endswith") hit = hit || a.endsWith(b);
    else if (fm.modifier === "re") {
      try { hit = hit || new RegExp(`^(?:${fm.value})$`, "i").test(v); }
      catch { hit = hit || false; }
    }
  }
  return fm.negate ? !hit : hit;
}

function blockTable(rule) {
  // port of SigmaMatcher.block_names: parser table first, legacy fallback
  const out = {};
  if (rule.blockNames && rule.blockNames.length) {
    const sels = [...rule.selections], filts = [...rule.filters];
    for (const [name, isFilter, count] of rule.blockNames) {
      const src = isFilter ? filts : sels;
      const groups = src.splice(0, count);
      out[name] = out[name] ? out[name].concat(groups) : groups;
    }
    return out;
  }
  const ids = [];
  for (const tok of (rule.condition.match(/[A-Za-z_][\w.\-]*/g) || [])) {
    if (["and", "or", "not"].includes(tok.toLowerCase())) continue;
    if (!ids.includes(tok)) ids.push(tok);
  }
  const sels = [...rule.selections], filts = [...rule.filters];
  for (const name of ids) {
    if (name.toLowerCase().includes("filter") && filts.length) out[name] = [filts.shift()];
    else if (sels.length) out[name] = [sels.shift()];
  }
  return out;
}

function evalCondition(rule, held) {
  // recursive-descent over the normalized condition string
  const tokens = rule.condition.match(/\(|\)|\bAND\b|\bOR\b|\bNOT\b|[A-Za-z_][\w.\-]*/g) || [];
  let pos = 0;
  const peek = () => tokens[pos], take = () => tokens[pos++];
  function expr() {
    let node = term();
    while (peek() === "AND" || peek() === "OR") {
      const op = take();
      const rhs = term();
      node = op === "AND" ? (node && rhs) : (node || rhs);
    }
    return node;
  }
  function term() {
    if (peek() === "NOT") { take(); return !term(); }
    if (peek() === "(") { take(); const n = expr(); take(); return n; }
    const tok = take();
    return held.has(tok);  // unknown block => not held (fail-closed)
  }
  const result = expr();
  if (pos !== tokens.length) throw new Error(`condition trailing tokens: '${rule.condition}'`);
  return result;
}

function ruleMatches(rule, ev) {
  const blocks = blockTable(rule);
  const held = new Set();
  for (const [name, groups] of Object.entries(blocks)) {
    if (groups.some(g => g.terms.every(t => matchOne(t, ev)))) held.add(name);
  }
  return evalCondition(rule, held);
}

function scan(rules, events) {
  const out = {};
  for (const r of rules) out[r.rule_id] = [];
  for (const ev of [...events].sort((a, b) => a.ts - b.ts)) {
    for (const r of rules) if (ruleMatches(r, ev)) out[r.rule_id].push(ev);
  }
  return out;
}

// ---- audits (port of matcher/kb_bridge) ----------------------------------
const LOGSOURCE_TYPES = {
  process_creation: ["ProcessCreate"], network_connection: ["NetworkConnect"],
  file_event: ["FileCreate"], authentication: ["AuthLogon"],
  credential_access: ["LsassAccess"], process_access: ["LsassAccess"],
};
const ACTION_TYPES = {
  proc_spawn: "ProcessCreate", file_write: "FileCreate",
  net_connect: "NetworkConnect", cred_access: "LsassAccess",
  auth: "AuthLogon",
};
const KB_PATTERNS = [
  { pattern_id: "AP-01", stage: "initial-access", title: "Zero-day exploit gains a foothold", actions: ["auth"] },
  { pattern_id: "AP-02", stage: "execution", title: "Service account spawns a shell", actions: ["proc_spawn"] },
  { pattern_id: "AP-03", stage: "persistence", title: "Executable dropped to disk", actions: ["file_write"] },
  { pattern_id: "AP-04", stage: "privilege-escalation", title: "Privilege escalation outside the whitelist", actions: ["proc_spawn"] },
  { pattern_id: "AP-05", stage: "credential-access", title: "Credential / session theft", actions: ["cred_access", "net_connect"] },
  { pattern_id: "AP-06", stage: "lateral-movement", title: "Cross-segment database lateral movement", actions: ["net_connect"] },
  { pattern_id: "AP-07", stage: "lateral-movement", title: "Cross-segment SSH lateral movement", actions: ["net_connect"] },
  { pattern_id: "AP-08", stage: "impact", title: "Critical-asset data access", actions: ["net_connect", "file_write"] },
];

function checkReachability(rules) {
  const findings = [];
  for (const r of rules) {
    const cat = (r.logsource || {}).category || "";
    const types = LOGSOURCE_TYPES[cat];
    if (cat && !types) findings.push({ rule_id: r.rule_id, reason: `logsource category '${cat}' maps to no supported event type (dead rule, can never fire)` });
    else if (!cat && !r.selections.length) findings.push({ rule_id: r.rule_id, reason: "rule has no detection blocks (can never fire)" });
  }
  return findings;
}

function checkKBCoverage(rules) {
  const routing = {};
  for (const t of Object.values(ACTION_TYPES)) routing[t] = false;
  for (const r of rules) {
    const cat = (r.logsource || {}).category || "";
    for (const t of LOGSOURCE_TYPES[cat] || []) routing[t] = true;
  }
  const gaps = [];
  for (const p of KB_PATTERNS) {
    for (const a of p.actions) {
      if (!routing[ACTION_TYPES[a]]) gaps.push({ pattern_id: p.pattern_id, action: a, needed_eventtype: ACTION_TYPES[a] });
    }
  }
  return gaps;
}

// ---- Phase 9: replay + completion (port) ---------------------------------
const SEGMENTS = [["web-", "10.0.30.0/24"], ["db-", "10.0.20.0/24"], ["backup-", "10.0.20.0/24"], ["jump-", "10.0.10.0/24"]];
const SERVICE_PORTS = [[3306, "mysql"], [3389, "rdp"], [445, "smb"]];
const HOST_ALIASES = { "10.0.20.7": "db-01" };
const CRITICAL_DEFAULT = ["db-01", "backup-vault"];
const ENTRY_DEFAULT = ["web-01"];

function canonical(h) { return HOST_ALIASES[h] ?? h; }

function replay(events, critical = CRITICAL_DEFAULT, entry = ENTRY_DEFAULT) {
  const nodes = new Map(), edges = [], seenProcs = {};
  const crit = new Set(critical), ent = new Set(entry);
  function touch(id, ts, kind, name) {
    id = canonical(id);
    if (!nodes.has(id)) nodes.set(id, { node_id: id, kind, name: name || id, critical: crit.has(id), entry_point: ent.has(id), first_ts: ts });
    else nodes.get(id).first_ts = Math.min(nodes.get(id).first_ts, ts);
  }
  function edge(src, dst, kind, ts, note, viaPort) {
    src = canonical(src); dst = canonical(dst);
    if (edges.some(e => e.src === src && e.dst === dst && e.kind === kind && e.via_port === viaPort)) return;
    edges.push({ src, dst, kind, note: `${note} @${Math.round(ts)}`, via_port: viaPort ?? null });
  }
  for (const ev of [...events].sort((a, b) => a.ts - b.ts)) {
    const h = ev.host || "unknown-host";
    const proc = (ev.process || "").split("/").pop();
    const parent = (ev.parent_process || "").split("/").pop();
    touch(h, ev.ts, "host", h);
    if (ev.type === "ProcessCreate") {
      const pidNode = `${proc}@${h}`;
      touch(pidNode, ev.ts, "process", proc);
      if (!(h in seenProcs)) edge(h, pidNode, "proc_spawn", ev.ts, "host runs service");
      if (parent && parent !== proc) {
        const parNode = `${parent}@${h}`;
        touch(parNode, ev.ts, "process", parent);
        edge(parNode, pidNode, "proc_spawn", ev.ts, `${parent} -> ${proc}`);
      }
      seenProcs[proc] = pidNode;
    } else if (ev.type === "NetworkConnect") {
      const dstH = ev.dst_ip || "unknown-target";
      if (proc) {
        let srcNode = seenProcs[proc] ?? `${proc}@${h}`;
        if (!nodes.has(canonical(srcNode))) touch(srcNode, ev.ts, "process", proc);
        edge(srcNode, dstH, "lateral", ev.ts, `${proc} connect`, ev.dst_port);
      } else {
        edge(h, dstH, "lateral", ev.ts, "host connect", ev.dst_port);
      }
      touch(dstH, ev.ts, "host", dstH);
    } else if (ev.type === "LsassAccess") {
      if (proc) {
        let srcNode = seenProcs[proc] ?? `${proc}@${h}`;
        if (!nodes.has(canonical(srcNode))) touch(srcNode, ev.ts, "process", proc);
        edge(srcNode, h, "cred_use", ev.ts, `${proc} -> lsass`);
      } else {
        edge(h, h, "cred_use", ev.ts, "lsass");
      }
    } else if (ev.type === "AuthLogon") {
      const srcIp = ev.src_ip || "internet";
      touch(srcIp, ev.ts, "host", srcIp);
      edge(srcIp, h, "exploit", ev.ts, "auth entry");
    }
  }
  return { nodes: [...nodes.values()], edges };
}

function complete(graph) {
  let nodes = new Map(graph.nodes.map(n => [n.node_id, { ...n }]));
  let edges = graph.edges.map(e => ({ ...e }));
  // rule 0: alias resolution
  edges = edges.map(e => ({ ...e, src: canonical(e.src), dst: canonical(e.dst) }));
  edges = edges.filter((e, i) => !edges.slice(0, i).some(x => x.src === e.src && x.dst === e.dst && x.kind === e.kind && x.via_port === e.via_port));
  nodes = new Map([...nodes.entries()].filter(([id]) => !(id in HOST_ALIASES)));
  // rule 1: segments by naming convention
  for (const n of nodes.values()) {
    for (const [prefix, cidr] of SEGMENTS) {
      if (n.node_id.startsWith(prefix)) { n.segment = cidr; break; }
    }
  }
  // rule 2: service nodes behind lateral ports
  const addNodes = [], addEdges = [];
  for (const e of edges) {
    if (e.kind !== "lateral" || e.via_port == null) continue;
    const svc = SERVICE_PORTS.find(([p]) => p === e.via_port);
    if (!svc) continue;
    const svcId = `svc-${svc[1]}@${e.dst}`;
    if (nodes.has(svcId) || addNodes.some(n => n.node_id === svcId)) continue;
    const hostNode = nodes.get(e.dst);
    addNodes.push({ node_id: svcId, kind: "service", name: svc[1], critical: !!(hostNode && hostNode.critical), segment: hostNode ? hostNode.segment : null, first_ts: 0 });
    addEdges.push({ src: e.dst, dst: svcId, kind: "cred_use", note: `implicit service ${svc[1]}/${e.via_port}`, via_port: e.via_port });
  }
  addNodes.forEach(n => nodes.set(n.node_id, n));
  edges = edges.concat(addEdges);
  // rule 3: critical asset data-access edges (db-01 -> backup-vault shape)
  for (const [hostId, assetId] of [["db-01", "backup-vault"]]) {
    if (!nodes.has(hostId)) continue;
    if (!nodes.get(hostId).critical) continue;
    if (!nodes.has(assetId)) {
      let seg = null;
      for (const [prefix, cidr] of SEGMENTS) if (assetId.startsWith(prefix)) { seg = cidr; break; }
      nodes.set(assetId, { node_id: assetId, kind: "asset", name: assetId, critical: true, segment: seg, first_ts: 0 });
    }
    if (!edges.some(e => e.src === hostId && e.dst === assetId && e.kind === "data_access")) {
      edges.push({ src: hostId, dst: assetId, kind: "data_access", note: "completed: critical host -> asset", via_port: null });
    }
  }
  return { nodes: [...nodes.values()], edges };
}

// ---- firewall oracle (lab policy, first-match semantics) ------------------
const POLICY = [ // ordered; first match wins; default deny
  { src: "10.10.0.0/16", dst: "10.0.0.0/8", action: "accept", ports: null },
  { src: "172.16.10.0/24", dst: "10.0.0.0/8", action: "deny", ports: null },
  { src: "10.10.0.0/16", dst: "10.0.20.0/24", action: "deny", ports: [445] },
  { src: "172.16.10.0/24", dst: "10.0.20.0/24", action: "accept", ports: [3306] },
  { src: "172.16.10.0/24", dst: "10.0.20.0/24", action: "deny", ports: [445] },
  { src: "10.10.0.0/16", dst: "10.0.20.0/24", action: "deny", ports: null },
  { src: "0.0.0.0/0", dst: "10.0.30.0/24", action: "accept", ports: [443] },
  { src: "0.0.0.0/0", dst: "10.0.30.99/32", action: "deny", ports: [443] },
  { src: "10.20.0.0/16", dst: "10.0.30.0/24", action: "accept", ports: [80] },
  { src: "10.20.0.0/16", dst: "10.0.0.0/8", action: "accept", ports: [80] },
];

function ipToInt(ip) { return ip.split(".").map(Number).reduce((a, b) => (a << 8) + b, 0) >>> 0; }
function cidrContains(cidr, ip) {
  const [net, bits] = cidr.split("/");
  const mask = bits === "0" ? 0 : (~0 << (32 - Number(bits))) >>> 0;
  return (ipToInt(net) & mask) === (ipToInt(ip) & mask);
}
function policyAllows(srcSeg, dstSeg, proto, port) {
  // first matching rule (segment CIDR -> representative host IP = network address)
  for (const r of POLICY) {
    if (!cidrContains(r.src, srcSeg.split("/")[0]) || !cidrContains(r.dst, dstSeg.split("/")[0])) continue;
    if (r.ports && (port == null || !r.ports.includes(port))) continue;
    return r.action === "accept";
  }
  return false; // default deny
}

// ---- blast radius (port of BlastRadiusAnalyzer) ---------------------------
function blastRadius(graph) {
  const nodes = new Map(graph.nodes.map(n => [n.node_id, n]));
  const adj = new Map(graph.nodes.map(n => [n.node_id, []]));
  for (const e of graph.edges) {
    const u = nodes.get(e.src), v = nodes.get(e.dst);
    if (!u || !v) continue;
    let traversable = !e.isolated;
    if (traversable && e.kind === "lateral" && u.segment && v.segment) {
      traversable = policyAllows(u.segment, v.segment, "TCP", e.via_port);
    }
    if (traversable) adj.get(e.src).push(e.dst);
  }
  const entries = graph.nodes.filter(n => n.entry_point).map(n => n.node_id);
  const criticals = graph.nodes.filter(n => n.critical).map(n => n.node_id);
  const reachableCritical = [], unisolatedPaths = [];
  function dfs(node, target, path, visited) {
    if (node === target) { unisolatedPaths.push([...path]); return; }
    for (const nxt of adj.get(node) || []) {
      if (visited.has(nxt)) continue;
      visited.add(nxt); path.push(nxt);
      dfs(nxt, target, path, visited);
      path.pop(); visited.delete(nxt);
      if (unisolatedPaths.length >= 20) return;
    }
  }
  for (const entry of entries) {
    for (const t of [...criticals].sort()) {
      const visited = new Set([entry]);
      dfs(entry, t, [entry], visited);
      if (unisolatedPaths.length) reachableCritical.push(t);
      if (unisolatedPaths.length >= 20) break;
    }
  }
  return { containment_holds: reachableCritical.length === 0, reachable_critical: [...new Set(reachableCritical)], unisolated_paths: unisolatedPaths };
}

// ---- trace bridge (port of DetectionToProvenanceBridge) -------------------
function trace(rules, events) {
  const alerts = [];
  for (const r of rules) {
    const fired = [...events].sort((a, b) => a.ts - b.ts).filter(ev => ruleMatches(r, ev));
    if (!fired.length) { alerts.push({ rule_id: r.rule_id, events: [], graph: null }); continue; }
    const g = complete(replay(fired));
    alerts.push({ rule_id: r.rule_id, events: fired, graph: g });
  }
  return alerts;
}

function unionGraph(alerts) {
  const fired = alerts.filter(a => a.graph);
  const nodes = new Map(), edges = [], seen = new Set();
  for (const a of fired) {
    for (const n of a.graph.nodes) nodes.set(n.node_id, n);
    for (const e of a.graph.edges) {
      const k = `${e.src}|${e.dst}|${e.kind}|${e.via_port}`;
      if (!seen.has(k)) { seen.add(k); edges.push(e); }
    }
  }
  return { nodes: [...nodes.values()], edges };
}

const Veritas = { ALIASES, toEvent, parseSigmaDocs, ruleMatches, scan, checkReachability, checkKBCoverage, KB_PATTERNS, replay, complete, blastRadius, trace, unionGraph, policyAllows };

if (typeof module !== "undefined" && module.exports) module.exports = Veritas;
if (typeof window !== "undefined") window.Veritas = Veritas;
