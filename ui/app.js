(function () {
  "use strict";

  const state = {
    logs: [],
    hasMore: false,
    total: 0,
    sources: [],
    rules: [],
    sourceLabels: [],
    decisionFilter: "",
    sourceFilter: "",
    searchQuery: "",
    allowlistSearch: "",
    paused: false,
    auditMode: false,
    defaultAction: "deny",
    autoRecordDomains: false,
    sse: null,
  };

  // Theme initialization
  function initTheme() {
    const saved = localStorage.getItem("eg_theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.dataset.theme = saved;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      document.documentElement.dataset.theme = "light";
    } else {
      document.documentElement.dataset.theme = "dark";
    }

    document.getElementById("theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
      document.documentElement.dataset.theme = next;
      localStorage.setItem("eg_theme", next);
    });
  }

  function toast(message, kind = "info") {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast toast-${kind}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, options);
    if (res.status === 401) {
      window.location.href = "/login";
      throw new Error("Unauthorized");
    }
    if (res.status === 204) {
      return null;
    }
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!res.ok) {
      const msg = (data && data.error) || `Request failed (${res.status})`;
      throw new Error(msg);
    }
    return data;
  }

  function formatBytes(n) {
    const val = Number(n) || 0;
    if (val === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    let num = val;
    while (num >= 1024 && i < units.length - 1) {
      num /= 1024;
      i += 1;
    }
    return `${num >= 10 || i === 0 ? num.toFixed(0) : num.toFixed(1)} ${units[i]}`;
  }

  function formatDuration(ms) {
    const val = Number(ms) || 0;
    if (val < 1000) return `${val} ms`;
    return `${(val / 1000).toFixed(2)} s`;
  }

  function formatTime(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  const MULTIPART_SUFFIXES = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.hk", "org.hk", "edu.hk", "net.hk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.tw", "org.tw", "net.tw",
    "com.cn", "net.cn", "org.cn",
    "com.sg", "net.sg", "co.nz",
  ]);

  function wildcardSuggestion(host) {
    const clean = (host || "").trim().toLowerCase().replace(/\.$/, "");
    const parts = clean.split(".").filter(Boolean);
    if (parts.length >= 4 && MULTIPART_SUFFIXES.has(parts.slice(-2).join("."))) {
      return `.${parts.slice(-3).join(".")}`;
    }
    if (parts.length === 3 && MULTIPART_SUFFIXES.has(parts.slice(-2).join("."))) {
      return `.${clean}`;
    }
    if (parts.length >= 3) {
      return `.${parts.slice(-2).join(".")}`;
    }
    if (parts.length >= 1) {
      return `.${clean}`;
    }
    return clean;
  }

  function isIpLiteral(host) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(":");
  }

  // Stats
  async function loadStats() {
    try {
      const stats = await api("/api/stats");
      document.getElementById("stat-allowed").textContent = String(stats.total_allowed);
      document.getElementById("stat-denied").textContent = String(stats.total_denied);
      document.getElementById("stat-rules").textContent = String(stats.active_rules);
      const wouldDeny = Number(stats.total_would_deny) || 0;
      document.getElementById("stat-would-deny").textContent = String(wouldDeny);
      document.getElementById("stat-would-deny-wrap").hidden = wouldDeny === 0 && !stats.audit_mode;
      applyPolicyUI(
        Boolean(stats.audit_mode),
        stats.default_action || "deny",
        Boolean(stats.auto_record_domains)
      );
    } catch {
      // ignore transient errors
    }
  }

  function applyPolicyUI(auditMode, defaultAction, autoRecord) {
    state.auditMode = auditMode;
    state.defaultAction = defaultAction === "allow" ? "allow" : "deny";
    state.autoRecordDomains = autoRecord;

    const policyBtn = document.getElementById("policy-toggle");
    const autoBtn = document.getElementById("autorecord-toggle");
    const auditBtn = document.getElementById("audit-toggle");
    const banner = document.getElementById("audit-banner");

    const isAllow = state.defaultAction === "allow";
    policyBtn.textContent = isAllow ? "Policy: Allow-Default" : "Policy: Deny-Default";
    policyBtn.classList.toggle("btn-policy-allow", isAllow);

    autoBtn.textContent = autoRecord ? "Auto-Record: On" : "Auto-Record: Off";
    autoBtn.classList.toggle("btn-audit-on", autoRecord);

    auditBtn.textContent = auditMode ? "Audit: On" : "Audit: Off";
    auditBtn.classList.toggle("btn-audit-on", auditMode);

    const msgs = [];
    if (isAllow) {
      msgs.push(
        autoRecord
          ? "Allow-Default + Auto-Record active: new domains are allowed and saved as ALLOW rules — toggle any rule to DENY to block immediately."
          : "Allow-Default active: unmatched domains are allowed unless blocked by an explicit DENY rule."
      );
    }
    if (auditMode && !isAllow) {
      msgs.push(
        "Audit Mode enabled — unallowlisted domains are logged as WOULD_DENY and allowed through."
      );
    }
    if (msgs.length > 0) {
      banner.textContent = `${msgs.join(" ")} SSRF and port blocks remain strictly enforced.`;
      banner.hidden = false;
    } else {
      banner.hidden = true;
    }
  }

  // Auth status
  async function initAuth() {
    try {
      const status = await fetch("/api/auth/status").then((r) => r.json());
      const logoutBtn = document.getElementById("logout-btn");
      if (status.auth_required) {
        logoutBtn.hidden = false;
        logoutBtn.addEventListener("click", async () => {
          await fetch("/api/auth/logout", { method: "POST" });
          window.location.href = "/login";
        });
      }
    } catch {
      // ignore
    }
  }

  // Tabs
  function initTabs() {
    const tabs = document.querySelectorAll(".tab");
    const panels = document.querySelectorAll(".tab-panel");
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        const target = tab.dataset.tab;
        tabs.forEach((t) => t.classList.toggle("active", t === tab));
        panels.forEach((p) => {
          const active = p.id === `tab-${target}`;
          p.hidden = !active;
          p.classList.toggle("active", active);
        });
        if (target === "allowlist") loadAllowlist();
        if (target === "sources") loadSources();
      });
    });
  }

  // Traffic Logs
  async function loadLogs(append = false) {
    const params = new URLSearchParams();
    params.set("limit", "100");
    if (state.decisionFilter) params.set("decision", state.decisionFilter);
    if (state.sourceFilter) params.set("source", state.sourceFilter);
    if (state.searchQuery) params.set("search", state.searchQuery);
    if (append && state.logs.length > 0) {
      params.set("before_id", String(state.logs[state.logs.length - 1].id));
    }

    try {
      const page = await api(`/api/logs?${params.toString()}`);
      state.logs = append ? state.logs.concat(page.items) : page.items;
      state.hasMore = page.has_more;
      state.total = page.total;
      state.sources = page.sources || [];
      renderSourceFilter();
      renderClientSuggestions();
      renderLogs();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderSourceFilter() {
    const select = document.getElementById("source-filter");
    const current = state.sourceFilter;
    select.innerHTML = "";
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = "All sources";
    select.appendChild(allOpt);
    state.sources.forEach((src) => {
      const opt = document.createElement("option");
      opt.value = src;
      opt.textContent = src;
      if (src === current) opt.selected = true;
      select.appendChild(opt);
    });
  }

  function renderClientSuggestions() {
    const datalist = document.getElementById("client-suggestions");
    if (!datalist) return;
    const names = new Set();
    (state.sources || []).forEach((s) => {
      const v = (s || "").trim();
      if (v && v !== "*") names.add(v);
    });
    (state.rules || []).forEach((r) => {
      const v = (r.client || r.scope || "").trim();
      if (v && v !== "*" && v.toLowerCase() !== "global") names.add(v);
    });
    (state.sourceLabels || []).forEach((l) => {
      const v = (l.label || "").trim();
      if (v && v !== "*") names.add(v);
    });

    datalist.innerHTML = "";
    const globalOpt = document.createElement("option");
    globalOpt.value = "*";
    globalOpt.textContent = "* (Global)";
    datalist.appendChild(globalOpt);

    Array.from(names)
      .sort((a, b) => a.localeCompare(b))
      .forEach((name) => {
        const opt = document.createElement("option");
        opt.value = name;
        datalist.appendChild(opt);
      });
  }

  function matchesActiveFilters(entry) {
    if (state.decisionFilter && entry.decision !== state.decisionFilter) return false;
    if (state.sourceFilter && entry.source_name !== state.sourceFilter && entry.source_ip !== state.sourceFilter) {
      return false;
    }
    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      const hay = `${entry.target_host} ${entry.source_name} ${entry.reason}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function renderLogs() {
    const tbody = document.getElementById("traffic-tbody");
    const empty = document.getElementById("traffic-empty");
    tbody.innerHTML = "";

    if (state.logs.length === 0) {
      empty.hidden = false;
    } else {
      empty.hidden = true;
      const frag = document.createDocumentFragment();
      state.logs.forEach((entry) => frag.appendChild(buildLogRow(entry)));
      tbody.appendChild(frag);
    }

    document.getElementById("traffic-count").textContent = `Showing ${state.logs.length} of ${state.total}`;
    document.getElementById("load-more-btn").hidden = !state.hasMore;
  }

  function buildLogRow(entry) {
    const tr = document.createElement("tr");
    tr.dataset.id = String(entry.id);

    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.title = entry.timestamp;
    tdTime.textContent = formatTime(entry.timestamp);
    tr.appendChild(tdTime);

    const tdSource = document.createElement("td");
    const srcDiv = document.createElement("div");
    srcDiv.className = "source-cell";
    const srcName = document.createElement("span");
    srcName.className = "source-name";
    srcName.textContent = entry.source_name || entry.source_ip;
    const srcIp = document.createElement("span");
    srcIp.className = "source-ip";
    srcIp.textContent = entry.source_ip;
    srcDiv.appendChild(srcName);
    srcDiv.appendChild(srcIp);
    tdSource.appendChild(srcDiv);
    tr.appendChild(tdSource);

    const tdTarget = document.createElement("td");
    tdTarget.className = "mono";
    tdTarget.textContent = `${entry.target_host}:${entry.target_port}`;
    tr.appendChild(tdTarget);

    const tdMethod = document.createElement("td");
    tdMethod.className = "mono";
    tdMethod.textContent = entry.method;
    tr.appendChild(tdMethod);

    const tdDecision = document.createElement("td");
    const badge = document.createElement("span");
    let badgeClass = "badge-denied";
    if (entry.decision === "ALLOWED") badgeClass = "badge-allowed";
    else if (entry.decision === "WOULD_DENY") badgeClass = "badge-audit";
    badge.className = `badge ${badgeClass}`;
    badge.textContent = entry.decision;
    const reason = document.createElement("span");
    reason.className = "reason-text";
    reason.textContent = entry.status_code ? `${entry.reason} (${entry.status_code})` : entry.reason;
    tdDecision.appendChild(badge);
    tdDecision.appendChild(reason);
    tr.appendChild(tdDecision);

    const tdBytes = document.createElement("td");
    tdBytes.className = "num";
    const totalBytes = (Number(entry.bytes_sent) || 0) + (Number(entry.bytes_received) || 0);
    tdBytes.title = `Sent: ${formatBytes(entry.bytes_sent)} / Received: ${formatBytes(entry.bytes_received)}`;
    tdBytes.textContent = formatBytes(totalBytes);
    tr.appendChild(tdBytes);

    const tdDur = document.createElement("td");
    tdDur.className = "num";
    tdDur.textContent = formatDuration(entry.duration_ms);
    tr.appendChild(tdDur);

    const tdAct = document.createElement("td");
    const isDomain = entry.target_host && !isIpLiteral(entry.target_host);
    const clientName = (entry.source_name || entry.source_ip || "").trim();
    if (entry.decision === "DENIED" || entry.decision === "WOULD_DENY") {
      const canQuickAllow =
        (entry.reason === "not_in_allowlist" ||
          entry.reason === "audit_not_in_allowlist" ||
          entry.reason === "blocked_by_rule") &&
        isDomain;
      if (canQuickAllow) {
        const wrap = document.createElement("div");
        wrap.className = "quick-actions";

        if (clientName) {
          const exactBtn = document.createElement("button");
          exactBtn.className = "btn btn-allow btn-xs";
          exactBtn.textContent = `Allow (${clientName})`;
          exactBtn.title = `Allow ${entry.target_host} for ${clientName}`;
          exactBtn.addEventListener("click", () => quickSetRule(entry.target_host, clientName, "ALLOW", exactBtn));
          wrap.appendChild(exactBtn);

          const wild = wildcardSuggestion(entry.target_host);
          if (wild && wild.startsWith(".")) {
            const wildBtn = document.createElement("button");
            wildBtn.className = "btn btn-secondary btn-xs";
            wildBtn.textContent = `${wild} (${clientName})`;
            wildBtn.title = `Allow wildcard ${wild} for ${clientName} (matches root & subdomains)`;
            wildBtn.addEventListener("click", () => quickSetRule(wild, clientName, "ALLOW", wildBtn));
            wrap.appendChild(wildBtn);
          }
        }

        const globalBtn = document.createElement("button");
        globalBtn.className = clientName ? "btn btn-ghost btn-xs" : "btn btn-allow btn-xs";
        globalBtn.textContent = "Allow Global (*)";
        globalBtn.title = `Allow ${entry.target_host} globally for all clients (*)`;
        globalBtn.addEventListener("click", () => quickSetRule(entry.target_host, "*", "ALLOW", globalBtn));
        wrap.appendChild(globalBtn);

        tdAct.appendChild(wrap);
      } else if (entry.reason === "private_ip_blocked" || entry.reason === "port_denied") {
        const lock = document.createElement("span");
        lock.className = "badge badge-lock";
        lock.textContent = entry.reason === "private_ip_blocked" ? "SSRF blocked" : "Port blocked";
        lock.title = "Hard policy enforcement cannot be bypassed via rules";
        tdAct.appendChild(lock);
      }
    } else if (entry.decision === "ALLOWED" && isDomain) {
      const wrap = document.createElement("div");
      wrap.className = "quick-actions";

      const targetClient = clientName || "*";
      const blockBtn = document.createElement("button");
      blockBtn.className = "btn btn-deny-xs btn-xs";
      blockBtn.textContent = clientName ? `Block (${clientName})` : "Block Global (*)";
      blockBtn.title = `Block ${entry.target_host} for ${targetClient}`;
      blockBtn.addEventListener("click", () => quickSetRule(entry.target_host, targetClient, "DENY", blockBtn));
      wrap.appendChild(blockBtn);

      if (clientName) {
        const globalBlockBtn = document.createElement("button");
        globalBlockBtn.className = "btn btn-ghost btn-xs";
        globalBlockBtn.textContent = "Block Global (*)";
        globalBlockBtn.title = `Block ${entry.target_host} globally for all clients (*)`;
        globalBlockBtn.addEventListener("click", () => quickSetRule(entry.target_host, "*", "DENY", globalBlockBtn));
        wrap.appendChild(globalBlockBtn);
      }

      const wild = wildcardSuggestion(entry.target_host);
      if (wild && wild.startsWith(".")) {
        const wildBlockBtn = document.createElement("button");
        wildBlockBtn.className = "btn btn-secondary btn-xs";
        wildBlockBtn.textContent = `!${wild}`;
        wildBlockBtn.title = `Block wildcard ${wild} for ${targetClient} (overrides allow rules)`;
        wildBlockBtn.addEventListener("click", () => quickSetRule(wild, targetClient, "DENY", wildBlockBtn));
        wrap.appendChild(wildBlockBtn);
      }

      tdAct.appendChild(wrap);
    }
    tr.appendChild(tdAct);

    return tr;
  }

  async function quickSetRule(pattern, client, action, btn) {
    btn.disabled = true;
    try {
      await api("/api/allowlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pattern,
          client,
          action,
          note: "Updated from live monitor",
          enabled: true,
          upsert: true,
        }),
      });
      const label = client === "*" ? "Global (*)" : client;
      toast(`${action === "DENY" ? "Blocked" : "Allowed"} ${pattern} for ${label}`, "success");
      loadStats();
    } catch (err) {
      toast(err.message, "error");
      btn.disabled = false;
    }
  }

  // SSE Live Updates
  function setLiveState(kind, text) {
    const pill = document.getElementById("live-indicator");
    pill.className = `status-pill status-${kind}`;
    document.getElementById("live-text").textContent = text;
  }

  function connectSSE() {
    if (state.sse) state.sse.close();
    const es = new EventSource("/api/events");
    state.sse = es;

    es.onopen = () => {
      if (!state.paused) setLiveState("live", "Live");
    };

    es.addEventListener("traffic", (ev) => {
      let entry;
      try {
        entry = JSON.parse(ev.data);
      } catch {
        return;
      }

      if (entry.source_name && !state.sources.includes(entry.source_name)) {
        state.sources.push(entry.source_name);
        state.sources.sort();
        renderSourceFilter();
        renderClientSuggestions();
      }

      if (state.paused) return;

      const existingIdx = state.logs.findIndex((item) => item.id === entry.id);
      if (existingIdx !== -1) {
        state.logs[existingIdx] = entry;
        const oldRow = document.querySelector(`#traffic-tbody tr[data-id="${entry.id}"]`);
        if (oldRow) oldRow.replaceWith(buildLogRow(entry));
        return;
      }

      if (matchesActiveFilters(entry)) {
        state.logs.unshift(entry);
        state.total += 1;
        if (state.logs.length > 500) state.logs.pop();
        renderLogs();
      }

      loadStats();
    });

    es.onerror = () => {
      setLiveState("offline", "Reconnecting");
    };
  }

  // Allowlist CRUD
  async function loadAllowlist() {
    try {
      state.rules = await api("/api/allowlist");
      renderAllowlist();
      renderClientSuggestions();
      loadStats();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderAllowlist() {
    const tbody = document.getElementById("allowlist-tbody");
    const empty = document.getElementById("allowlist-empty");
    tbody.innerHTML = "";

    const q = state.allowlistSearch.trim().toLowerCase();
    const filtered = q
      ? state.rules.filter((r) => {
          const client = (r.client || r.scope || "*").toLowerCase();
          return (
            r.pattern.toLowerCase().includes(q) ||
            client.includes(q) ||
            r.note.toLowerCase().includes(q)
          );
        })
      : state.rules;

    if (filtered.length === 0) {
      empty.hidden = false;
      return;
    }
    empty.hidden = true;

    const frag = document.createDocumentFragment();
    filtered.forEach((rule) => {
      const tr = document.createElement("tr");

      const tdEn = document.createElement("td");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = rule.enabled;
      cb.addEventListener("change", async () => {
        try {
          await api(`/api/allowlist/${rule.id}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled: cb.checked }),
          });
          rule.enabled = cb.checked;
          toast(`${rule.pattern} ${cb.checked ? "enabled" : "disabled"}`, "success");
          loadStats();
        } catch (err) {
          cb.checked = !cb.checked;
          toast(err.message, "error");
        }
      });
      tdEn.appendChild(cb);
      tr.appendChild(tdEn);

      const tdAction = document.createElement("td");
      const ruleAction = (rule.action || "ALLOW").toUpperCase();
      const actionBtn = document.createElement("button");
      actionBtn.className = `btn-action-pill ${ruleAction === "DENY" ? "badge-denied" : "badge-allowed"}`;
      actionBtn.textContent = ruleAction;
      actionBtn.title = "Click to toggle between ALLOW and DENY";
      actionBtn.addEventListener("click", async () => {
        const nextAction = ruleAction === "DENY" ? "ALLOW" : "DENY";
        try {
          await api(`/api/allowlist/${rule.id}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action: nextAction }),
          });
          rule.action = nextAction;
          toast(`${rule.pattern} set to ${nextAction}`, "success");
          renderAllowlist();
          loadStats();
        } catch (err) {
          toast(err.message, "error");
        }
      });
      tdAction.appendChild(actionBtn);
      tr.appendChild(tdAction);

      const tdPat = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = rule.pattern;
      const typeBadge = document.createElement("span");
      typeBadge.className = `badge ${rule.pattern.startsWith(".") ? "badge-wildcard" : "badge-exact"}`;
      typeBadge.style.marginLeft = "8px";
      typeBadge.textContent = rule.pattern.startsWith(".") ? "wildcard" : "exact";
      tdPat.appendChild(code);
      tdPat.appendChild(typeBadge);
      tr.appendChild(tdPat);

      const tdClient = document.createElement("td");
      const client = (rule.client || rule.scope || "*").trim();
      const isGlobal = client === "*" || client.toLowerCase() === "global";
      const clientBadge = document.createElement("span");
      clientBadge.className = `badge ${isGlobal ? "badge-scope-global" : "badge-scope-client mono"}`;
      clientBadge.textContent = isGlobal ? "* (Global)" : client;
      tdClient.appendChild(clientBadge);
      tr.appendChild(tdClient);

      const tdNote = document.createElement("td");
      tdNote.className = "muted";
      tdNote.textContent = rule.note || "";
      tr.appendChild(tdNote);

      const tdAct = document.createElement("td");
      const acts = document.createElement("div");
      acts.className = "quick-actions";
      const editBtn = document.createElement("button");
      editBtn.className = "btn btn-secondary btn-xs";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => openEditModal(rule));
      const delBtn = document.createElement("button");
      delBtn.className = "btn btn-danger btn-xs";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        try {
          await api(`/api/allowlist/${rule.id}`, { method: "DELETE" });
          toast(`Deleted ${rule.pattern}`, "success");
          loadAllowlist();
        } catch (err) {
          toast(err.message, "error");
        }
      });
      acts.appendChild(editBtn);
      acts.appendChild(delBtn);
      tdAct.appendChild(acts);
      tr.appendChild(tdAct);

      frag.appendChild(tr);
    });
    tbody.appendChild(frag);
  }

  function openEditModal(rule) {
    document.getElementById("edit-id").value = String(rule.id);
    document.getElementById("edit-pattern").value = rule.pattern;
    document.getElementById("edit-action").value = (rule.action || "ALLOW").toUpperCase();
    document.getElementById("edit-client").value = rule.client || rule.scope || "*";
    document.getElementById("edit-note").value = rule.note || "";
    document.getElementById("edit-modal").hidden = false;
  }

  // Sources CRUD
  async function loadSources() {
    try {
      state.sourceLabels = await api("/api/sources");
      renderSources();
      renderClientSuggestions();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderSources() {
    const tbody = document.getElementById("sources-tbody");
    const empty = document.getElementById("sources-empty");
    tbody.innerHTML = "";

    if (state.sourceLabels.length === 0) {
      empty.hidden = false;
      return;
    }
    empty.hidden = true;

    const frag = document.createDocumentFragment();
    state.sourceLabels.forEach((lbl) => {
      const tr = document.createElement("tr");

      const tdCidr = document.createElement("td");
      tdCidr.className = "mono";
      tdCidr.textContent = lbl.cidr;
      tr.appendChild(tdCidr);

      const tdLabel = document.createElement("td");
      tdLabel.textContent = lbl.label;
      tr.appendChild(tdLabel);

      const tdNote = document.createElement("td");
      tdNote.className = "muted";
      tdNote.textContent = lbl.note || "";
      tr.appendChild(tdNote);

      const tdAct = document.createElement("td");
      const delBtn = document.createElement("button");
      delBtn.className = "btn btn-danger btn-xs";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        try {
          await api(`/api/sources/${lbl.id}`, { method: "DELETE" });
          toast(`Removed label for ${lbl.cidr}`, "success");
          loadSources();
        } catch (err) {
          toast(err.message, "error");
        }
      });
      tdAct.appendChild(delBtn);
      tr.appendChild(tdAct);

      frag.appendChild(tr);
    });
    tbody.appendChild(frag);
  }

  function bindEvents() {
    // Decision filter pills
    document.querySelectorAll("#decision-filters .pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll("#decision-filters .pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.decisionFilter = pill.dataset.decision || "";
        loadLogs(false);
      });
    });

    document.getElementById("source-filter").addEventListener("change", (e) => {
      state.sourceFilter = e.target.value;
      loadLogs(false);
    });

    let searchTimer = null;
    document.getElementById("traffic-search").addEventListener("input", (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.searchQuery = e.target.value.trim();
        loadLogs(false);
      }, 200);
    });

    document.getElementById("pause-btn").addEventListener("click", (e) => {
      state.paused = !state.paused;
      e.target.textContent = state.paused ? "Resume" : "Pause";
      setLiveState(state.paused ? "paused" : "live", state.paused ? "Paused" : "Live");
      if (!state.paused) loadLogs(false);
    });

    document.getElementById("refresh-traffic-btn").addEventListener("click", () => {
      loadLogs(false);
      loadStats();
    });

    document.getElementById("export-logs-btn").addEventListener("click", () => {
      const params = new URLSearchParams();
      params.set("format", "csv");
      if (state.decisionFilter) params.set("decision", state.decisionFilter);
      if (state.sourceFilter) params.set("source", state.sourceFilter);
      if (state.searchQuery) params.set("search", state.searchQuery);
      window.location.href = `/api/logs/export?${params.toString()}`;
    });

    document.getElementById("clear-logs-btn").addEventListener("click", async () => {
      if (!confirm("Clear all traffic logs from SQLite? This cannot be undone.")) return;
      try {
        const res = await api("/api/logs", { method: "DELETE" });
        toast(`Cleared ${res.deleted} log entries`, "success");
        loadLogs(false);
        loadStats();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("policy-toggle").addEventListener("click", async () => {
      const next = state.defaultAction === "allow" ? "deny" : "allow";
      try {
        const res = await api("/api/settings", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ default_action: next }),
        });
        applyPolicyUI(Boolean(res.audit_mode), res.default_action, Boolean(res.auto_record_domains));
        loadStats();
        toast(
          res.default_action === "allow"
            ? "Default policy set to ALLOW (explicit DENY rules still block)"
            : "Default policy set to DENY (allowlist mode)",
          "success"
        );
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("autorecord-toggle").addEventListener("click", async () => {
      const next = !state.autoRecordDomains;
      try {
        const res = await api("/api/settings", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ auto_record_domains: next }),
        });
        applyPolicyUI(Boolean(res.audit_mode), res.default_action, Boolean(res.auto_record_domains));
        toast(
          res.auto_record_domains
            ? "Auto-Record enabled: new allowed domains are added to Rules"
            : "Auto-Record disabled",
          "success"
        );
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("audit-toggle").addEventListener("click", async () => {
      const next = !state.auditMode;
      try {
        const res = await api("/api/settings", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ audit_mode: next }),
        });
        applyPolicyUI(Boolean(res.audit_mode), res.default_action, Boolean(res.auto_record_domains));
        loadStats();
        toast(
          res.audit_mode
            ? "Audit Mode enabled (WOULD_DENY logged, SSRF/ports still blocked)"
            : "Audit Mode disabled (strict enforcement active)",
          "success"
        );
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("load-more-btn").addEventListener("click", () => loadLogs(true));

    // Add rule
    document.getElementById("add-rule-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pattern = document.getElementById("rule-pattern").value.trim();
      const action = document.getElementById("rule-action").value;
      const client = document.getElementById("rule-client").value.trim() || "*";
      const note = document.getElementById("rule-note").value.trim();
      try {
        await api("/api/allowlist", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pattern, action, client, note, enabled: true }),
        });
        document.getElementById("rule-pattern").value = "";
        document.getElementById("rule-note").value = "";
        toast(`Added ${action} rule for ${pattern} (${client === "*" ? "Global" : client})`, "success");
        loadAllowlist();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("allowlist-search").addEventListener("input", (e) => {
      state.allowlistSearch = e.target.value;
      renderAllowlist();
    });

    // Import modal
    const importModal = document.getElementById("import-modal");
    document.getElementById("open-import-btn").addEventListener("click", () => {
      importModal.hidden = false;
    });
    document.getElementById("close-import-btn").addEventListener("click", () => {
      importModal.hidden = true;
    });
    document.getElementById("import-file").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      document.getElementById("import-text").value = await file.text();
    });
    document.getElementById("submit-import-btn").addEventListener("click", async () => {
      const text = document.getElementById("import-text").value;
      try {
        const res = await api("/api/allowlist/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text }),
        });
        const errSuffix = res.errors && res.errors.length ? ` (${res.errors.length} invalid)` : "";
        toast(`Imported ${res.inserted}, skipped ${res.skipped}${errSuffix}`, "success");
        importModal.hidden = true;
        document.getElementById("import-text").value = "";
        loadAllowlist();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Edit modal
    const editModal = document.getElementById("edit-modal");
    document.getElementById("close-edit-btn").addEventListener("click", () => {
      editModal.hidden = true;
    });
    document.getElementById("edit-rule-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const id = document.getElementById("edit-id").value;
      const pattern = document.getElementById("edit-pattern").value.trim();
      const action = document.getElementById("edit-action").value;
      const client = document.getElementById("edit-client").value.trim() || "*";
      const note = document.getElementById("edit-note").value.trim();
      try {
        await api(`/api/allowlist/${id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pattern, action, client, note }),
        });
        editModal.hidden = true;
        toast(`Updated ${pattern} (${action}, ${client === "*" ? "Global" : client})`, "success");
        loadAllowlist();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Add source label
    document.getElementById("add-source-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const cidr = document.getElementById("source-cidr").value.trim();
      const label = document.getElementById("source-label").value.trim();
      const note = document.getElementById("source-note").value.trim();
      try {
        await api("/api/sources", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cidr, label, note }),
        });
        document.getElementById("source-cidr").value = "";
        document.getElementById("source-label").value = "";
        document.getElementById("source-note").value = "";
        toast(`Added label ${label} for ${cidr}`, "success");
        loadSources();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  // Bootstrap
  initTheme();
  initTabs();
  initAuth();
  bindEvents();
  loadStats();
  loadLogs(false);
  connectSSE();
})();
