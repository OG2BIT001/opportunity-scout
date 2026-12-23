// Opportunity Scout runtime v0.2 — deterministic core, optional live-fetch + BYOK.
// Security: no eval/innerHTML, https-only URLs, bounded fetch, key memory-only.
(function (global) {
  "use strict";
  const LIMITS = { maxAgents: 8, maxCalls: 12, timeoutMs: 10000, maxBytes: 262144, maxText: 200000 };

  const isObj = v => v !== null && typeof v === "object" && !Array.isArray(v);
  const num = v => (typeof v === "number" && Number.isFinite(v)) ? v : undefined;
  function safeHttps(u) {
    if (typeof u !== "string" || u.length > 2048) return null;
    try { const x = new URL(u.trim()); return x.protocol === "https:" && x.hostname.includes(".") ? x.href : null; }
    catch { return null; }
  }
  function cleanText(s, max) {
    return typeof s === "string" ? s.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max || 200) : "";
  }

  function validateNetwork(net) {
    if (!isObj(net) || !Array.isArray(net.tools) || !net.tools.length) throw new Error("network has no agents");
    if (net.tools.length > LIMITS.maxAgents) throw new Error("too many agents");
    const names = new Set();
    for (const a of net.tools) {
      if (!isObj(a) || typeof a.name !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(a.name) || names.has(a.name))
        throw new Error("duplicate or invalid agent name");
      if (a.tools !== undefined && !Array.isArray(a.tools)) throw new Error("agent tools must be array");
      names.add(a.name);
    }
    const front = isObj(net.metadata) && net.metadata.front_agent;
    if (!front || !names.has(front)) throw new Error("invalid front agent");
    for (const a of net.tools) for (const t of a.tools || []) {
      if (t === a.name) throw new Error("self reference: " + t);
      if (typeof t !== "string" || (!names.has(t) && !safeHttps(t))) throw new Error("missing agent reference: " + t);
    }
    // cycle check (DFS)
    const graph = Object.fromEntries(net.tools.map(a => [a.name, (a.tools || []).filter(t => names.has(t))]));
    const state = {};
    const dfs = n => { if (state[n] === 1) throw new Error("agent cycle at " + n); if (state[n] === 2) return;
      state[n] = 1; graph[n].forEach(dfs); state[n] = 2; };
    Object.keys(graph).forEach(dfs);
    return true;
  }

  function deadlineCheck(iso, now) {
    if (typeof iso !== "string" || !/(Z|[+-]\d{2}:?\d{2})$/i.test(iso.trim()))
      return { ok: false, error: "deadline needs explicit timezone (Z or offset)" };
    const end = Date.parse(iso);
    if (!Number.isFinite(end)) return { ok: false, error: "unparseable deadline" };
    const t = num(now) !== undefined ? now : Date.now();
    const ms = end - t;
    if (ms > 5 * 365.25 * 86400e3) return { ok: false, error: "deadline implausibly far (>5y)" };
    return { ok: true, deadlineUtc: new Date(end).toISOString(),
      hoursLeft: Math.round(ms / 36000) / 100, expired: ms <= 0, urgent: ms > 0 && ms < 48 * 3600e3 };
  }

  function eligibilityCheck(o) {
    o = isObj(o) ? o : {};
    const fails = [], unknowns = [], fee = num(o.feeUsd);
    if (fee === undefined) unknowns.push("fee unverified");
    else if (fee < 0) unknowns.push("fee invalid (negative)");
    else if (fee > 0) fails.push("submission fee $" + fee + " fails free-only");
    if (o.deposit === true) fails.push("deposit required");
    else if (o.deposit !== false && o.deposit !== undefined) unknowns.push("deposit unverified");
    if (!safeHttps(o.rulesUrl)) unknowns.push("official rules https URL not verified");
    return { pass: !fails.length && !unknowns.length, fails, unknowns };
  }

  function trustScore(o) {
    o = isObj(o) ? o : {};
    let score = 100; const signals = [];
    const hit = (p, l) => { score -= p; signals.push(l); };
    const age = num(o.accountAgeDays), prize = num(o.prizeUsd);
    if (age !== undefined && age < 30) hit(25, "account under 30 days old");
    if (o.pressure === true) hit(20, "urgency pressure tactics");
    if (o.walletConnect === true) hit(20, "wallet connect demanded before details");
    if (!safeHttps(o.rulesUrl)) hit(15, "no verified official rules page");
    if (prize !== undefined && prize > 100000 && !cleanText(o.sponsor, 100)) hit(20, "huge prize, no named sponsor");
    if (o.liveSignals) for (const s of o.liveSignals.slice(0, 8)) hit(10, cleanText(s, 120));
    return { score: Math.max(0, Math.min(100, score)), signals };
  }

  function scout(o, now) {
    o = isObj(o) ? o : {};
    const d = deadlineCheck(o.deadlineIso, now), e = eligibilityCheck(o), t = trustScore(o);
    const reasons = [];
    let verdict = "GO";
    if (!d.ok) { verdict = "CAUTION"; reasons.push("deadline unverified: " + d.error); }
    if (d.expired) { verdict = "PASS"; reasons.push("deadline expired"); }
    if (e.fails.length) { verdict = "PASS"; reasons.push(...e.fails); }
    if (t.score < 40) { verdict = "PASS"; reasons.push("trust score " + t.score + "/100"); }
    if (verdict !== "PASS" && (d.urgent || e.unknowns.length || t.score < 75)) {
      verdict = "CAUTION";
      if (d.urgent) reasons.push("under 48h left");
      reasons.push(...e.unknowns);
      if (t.score < 75) reasons.push("trust signals present");
    }
    if (verdict === "GO") reasons.push("free, in date, rules linked, no strong scam signals");
    return { name: cleanText(o.name, 120) || "Unnamed opportunity", verdict, reasons,
      deadline: d, eligibility: e, trust: t,
      trace: ["scout -> deadline_agent", "scout -> eligibility_agent", "scout -> trust_agent", "scout -> verdict"] };
  }

  // Live fetch: https only, timeout, byte cap, text only — never executes page code.
  async function fetchPageText(url, fetchImpl) {
    const safe = safeHttps(url); if (!safe) throw new Error("only https URLs allowed");
    const f = fetchImpl || global.fetch; if (!f) throw new Error("fetch unavailable");
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl && setTimeout(() => ctrl.abort(), LIMITS.timeoutMs);
    try {
      const r = await f(safe, { signal: ctrl && ctrl.signal, redirect: "follow", credentials: "omit" });
      if (!r.ok) throw new Error("fetch " + r.status);
      const ct = (r.headers && r.headers.get && r.headers.get("content-type")) || "";
      if (ct && !/text|json|xml/.test(ct)) throw new Error("non-text content: " + ct);
      let text = await r.text();
      if (text.length > LIMITS.maxBytes) text = text.slice(0, LIMITS.maxBytes);
      return text.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<style[\s\S]*?<\/style>/gi, " ")
        .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").slice(0, LIMITS.maxText);
    } finally { if (timer) clearTimeout(timer); }
  }

  function extractSignals(text) {
    const t = cleanText(String(text || ""), LIMITS.maxText).toLowerCase(), signals = [], facts = {};
    const fee = t.match(/(?:submission|entry|registration)\s+fee[^$0-9]{0,20}\$?\s*(\d+(?:\.\d{1,2})?)/);
    if (fee) facts.feeUsd = Number(fee[1]);
    if (/\bfree (?:to enter|entry|submission)\b|no entry fee/.test(t)) facts.feeUsd = 0;
    if (/connect (?:your )?wallet (?:to|before|now)/.test(t)) signals.push("page demands wallet connect");
    if (/act now|limited spots|hurry|only \d+ left/.test(t)) signals.push("page urgency pressure");
    if (/seed phrase|private key/.test(t)) signals.push("page mentions seed/private key — never share");
    const dl = t.match(/deadline[^a-z0-9]{0,10}((?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]* \d{1,2},? \d{4})/);
    if (dl) facts.deadlineText = dl[1];
    return { facts, signals };
  }

  // Optional BYOK: OpenAI-compatible, https endpoint, key memory-only, bounded.
  async function byokExplain(result, cfg, fetchImpl) {
    if (!isObj(cfg) || !safeHttps(cfg.endpoint) || typeof cfg.key !== "string" || cfg.key.length < 8)
      throw new Error("BYOK needs https endpoint + key");
    const f = fetchImpl || global.fetch;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl && setTimeout(() => ctrl.abort(), LIMITS.timeoutMs);
    try {
      const r = await f(safeHttps(cfg.endpoint), { method: "POST", signal: ctrl && ctrl.signal,
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + cfg.key },
        body: JSON.stringify({ model: cleanText(cfg.model, 80) || "gpt-4o-mini", max_tokens: 300,
          messages: [{ role: "user", content: "Explain this verdict in 3 plain sentences, do not change it: " +
            JSON.stringify({ verdict: result.verdict, reasons: result.reasons }).slice(0, 2000) }] }) });
      if (!r.ok) throw new Error("BYOK " + r.status);
      const j = await r.json();
      return cleanText(j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content, 1500);
    } finally { if (timer) clearTimeout(timer); }
  }

  async function load(url, fetchImpl) {
    const f = fetchImpl || global.fetch;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl && setTimeout(() => ctrl.abort(), LIMITS.timeoutMs);
    try {
      const r = await f(url || "agent-network.json", { signal: ctrl && ctrl.signal, credentials: "omit" });
      if (!r.ok) throw new Error("manifest fetch " + r.status);
      const txt = await r.text();
      if (txt.length > LIMITS.maxBytes) throw new Error("manifest too large");
      const net = JSON.parse(txt); validateNetwork(net); return net;
    } finally { if (timer) clearTimeout(timer); }
  }

  const api = { validateNetwork, deadlineCheck, eligibilityCheck, trustScore, scout, load,
    fetchPageText, extractSignals, byokExplain, safeHttps, cleanText, LIMITS, version: "0.2.0" };
  if (typeof module !== "undefined") module.exports = api;
  global.OpportunityScout = api;
  // Peer call: other agentic sites may postMessage {type:'opportunity-scout', request:{...}}
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("message", ev => {
      if (!isObj(ev.data) || ev.data.type !== "opportunity-scout" || !isObj(ev.data.request)) return;
      const res = scout(ev.data.request);
      if (ev.source && ev.origin && ev.origin !== "null")
        ev.source.postMessage({ type: "opportunity-scout-result", result: res }, ev.origin);
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
