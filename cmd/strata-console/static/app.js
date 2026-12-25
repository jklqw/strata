(function () {
  "use strict";

  // STRICT XSS RULE: Never use innerHTML / outerHTML / document.write with any data.
  // All DOM nodes are constructed via createElement + textContent.

  const meta = (name) => {
    const node = document.querySelector(`meta[name="${name}"]`);
    return node ? node.getAttribute("content") || "" : "";
  };

  const state = {
    csrfToken: meta("csrf-token"),
    daemon: meta("daemon-endpoint"),
    version: meta("console-version"),
    view: "dashboard",
    selectedSandboxId: null,
    selectedTab: "overview",
    host: null,
    sandboxes: [],
    images: [],
    events: [],
    trackedJobs: new Map(),
    term: null,
    fitAddon: null,
    termWS: null,
    termSessionId: "",
    sse: null,
    logsAbort: null,
    homePath: "",
    homeETag: "",
    homeSelectedFile: "",
    gcReport: null,
  };

  const root = document.getElementById("app-root");
  const topTitle = document.getElementById("topbar-title");
  const modalRoot = document.getElementById("modal-root");
  const modalCard = document.getElementById("modal-card");
  const toastRoot = document.getElementById("toast-root");

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v === true) node.setAttribute(k, "");
        else node.setAttribute(k, String(v));
      }
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      if (c instanceof Node) node.appendChild(c);
      else node.appendChild(document.createTextNode(String(c)));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function toast(msg, kind) {
    const cls = kind === "error" ? "toast toast-error" : kind === "ok" ? "toast toast-ok" : "toast";
    const t = el("div", { class: cls, text: msg });
    toastRoot.appendChild(t);
    setTimeout(() => t.remove(), 5000);
  }

  function fmtBytes(n) {
    if (n === null || n === undefined || Number.isNaN(Number(n))) return "—";
    const num = Number(n);
    if (num < 1024) return num + " B";
    if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KiB";
    if (num < 1024 * 1024 * 1024) return (num / (1024 * 1024)).toFixed(1) + " MiB";
    return (num / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(ts);
    return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
  }

  function statePill(s) {
    const st = String(s || "unknown").toLowerCase();
    let cls = "pill";
    if (st === "running" || st === "pass" || st === "completed" || st === "succeeded") cls += " pill-ok";
    else if (st === "paused" || st === "stopped" || st === "warm" || st === "warn" || st === "pending") cls += " pill-warn";
    else if (st === "error" || st === "failed" || st === "fail" || st === "crashed") cls += " pill-danger";
    else cls += " pill-info";
    return el("span", { class: cls, text: st });
  }

  async function apiFetch(path, opts) {
    const o = Object.assign({ method: "GET" }, opts || {});
    const headers = Object.assign({}, o.headers || {});
    const mut = ["POST", "PUT", "PATCH", "DELETE"].includes(o.method.toUpperCase());
    if (mut) headers["X-CSRF-Token"] = state.csrfToken;
    const resp = await fetch("/console/api/proxy" + path, {
      method: o.method,
      headers,
      body: o.body,
      signal: o.signal,
      credentials: "same-origin",
    });
    if (resp.status === 401) {
      window.location.href = "/login";
      throw new Error("authentication required");
    }
    return resp;
  }

  function formatAPIError(data, status) {
    const code = data && data.code ? String(data.code) : "";
    const rawMsg = data && (data.message || data.error) ? String(data.message || data.error) : ("HTTP " + status);
    const reqID = data && data.request_id ? String(data.request_id) : "";
    const hints = {
      sandbox_conflict: "Sandbox state does not allow this action right now",
      capacity_exceeded: "Host capacity exceeded — stop/evict another sandbox or lower limits",
      quota: "Disk or storage quota exceeded — free space or increase disk_mb",
      quota_exceeded: "Disk or storage quota exceeded — free space or increase disk_mb",
      hook_failed: "Lifecycle hook delivery failed — check hook endpoint status",
      checkpoint_corrupt: "Checkpoint integrity check failed — restore was aborted safely",
      not_found: "Requested resource was not found",
    };
    const prefix = hints[code];
    let msg = prefix ? (prefix + " (" + rawMsg + ")") : rawMsg;
    if (data && data.details && Array.isArray(data.details.candidates) && data.details.candidates.length) {
      msg += " | Stop one of these: " + data.details.candidates.join(", ");
    }
    const metaParts = [];
    if (code) metaParts.push("code: " + code);
    if (reqID) metaParts.push("request_id: " + reqID);
    if (metaParts.length) msg += " [" + metaParts.join(" | ") + "]";
    return msg;
  }

  function nonRunningBanner(sb, featureLabel) {
    const st = String(sb.state || "unknown").toLowerCase();
    const btns = [];
    const doAction = async (verb, label) => {
      try {
        await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + ":" + verb, { method: "POST", json: {} });
        toast(label + " requested", "ok");
        render();
      } catch (err) {
        toast(err.message, "error");
      }
    };
    if (st === "cold") {
      btns.push(el("button", { type: "button", class: "btn btn-sm", text: "Hydrate", onclick: () => doAction("hydrate", "Hydrate") }));
    }
    if (st === "paused") {
      btns.push(el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Resume sandbox", onclick: () => doAction("resume", "Resume") }));
    }
    if (st === "stopped" || st === "cold") {
      btns.push(el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Start sandbox", onclick: () => doAction("start", "Start") }));
    }
    return el("div", { class: "warn-banner row-between" },
      el("span", { text: featureLabel + " is disabled while sandbox is '" + st + "'." }),
      btns.length ? el("div", { class: "row" }, btns) : null
    );
  }

  async function apiJSON(path, opts) {
    const o = Object.assign({}, opts || {});
    const headers = Object.assign({}, o.headers || {});
    if (o.json !== undefined) {
      headers["Content-Type"] = "application/json";
      o.body = JSON.stringify(o.json);
      delete o.json;
    }
    o.headers = headers;
    const resp = await apiFetch(path, o);
    const text = await resp.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }
    }
    if (!resp.ok) {
      const err = new Error(formatAPIError(data, resp.status));
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    if (data && data.id && data.kind && data.status && path.startsWith("/v1/")) {
      state.trackedJobs.set(data.id, data);
    }
    if (data && data.job_id) {
      trackJob(data.job_id);
    }
    return data;
  }

  async function trackJob(jobId) {
    if (!jobId) return;
    try {
      const j = await apiJSON("/v1/jobs/" + encodeURIComponent(jobId));
      state.trackedJobs.set(j.id, j);
    } catch (_) { /* ignore */ }
  }

  function closeModal() {
    modalRoot.classList.add("hidden");
    clear(modalCard);
  }

  function openModal(title, bodyNode, buttons) {
    clear(modalCard);
    modalCard.appendChild(el("div", { class: "row-between" },
      el("h2", { class: "m-0", text: title }),
      el("button", { type: "button", class: "btn btn-sm", text: "Close", onclick: closeModal })
    ));
    modalCard.appendChild(bodyNode);
    if (buttons && buttons.length) {
      modalCard.appendChild(el("div", { class: "row mt-1 justify-end" }, buttons));
    }
    modalRoot.classList.remove("hidden");
  }

  function confirmDangerous(title, warningText, confirmWord, onConfirm) {
    const input = el("input", { type: "text", placeholder: "Type " + confirmWord + " to confirm", autocomplete: "off" });
    const goBtn = el("button", {
      type: "button",
      class: "btn btn-danger",
      text: "Confirm",
      disabled: true,
      onclick: async () => {
        closeModal();
        try {
          await onConfirm();
        } catch (err) {
          toast(err.message, "error");
        }
      },
    });
    input.addEventListener("input", () => { goBtn.disabled = input.value.trim() !== confirmWord; });
    const body = el("div", { class: "stack" },
      el("div", { class: "warn-banner", text: warningText }),
      el("div", {}, el("label", { text: "Type exact confirmation phrase: " + confirmWord }), input)
    );
    openModal(title, body, [
      el("button", { type: "button", class: "btn", text: "Cancel", onclick: closeModal }),
      goBtn,
    ]);
    input.focus();
  }

  function connectEventsSSE() {
    if (state.sse) state.sse.close();
    const dot = document.getElementById("sse-indicator");
    const lbl = document.getElementById("sse-label");
    const es = new EventSource("/console/api/proxy/v1/events?after=0");
    state.sse = es;
    es.onopen = () => {
      dot.className = "status-dot dot-ok";
      lbl.textContent = "Events: live";
    };
    es.onerror = () => {
      dot.className = "status-dot dot-off";
      lbl.textContent = "Events: reconnecting";
    };
    es.onmessage = (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        state.events.unshift(parsed);
        if (state.events.length > 200) state.events.length = 200;
        if (parsed.job_id) trackJob(parsed.job_id);
        if (state.view === "dashboard" && state.events.length <= 25) {
          const tbl = document.getElementById("recent-events-body");
          if (tbl) renderEventRows(tbl, state.events.slice(0, 12));
        }
      } catch (_) { /* ignore malformed frame */ }
    };
  }

  function renderEventRows(tbody, list) {
    clear(tbody);
    if (!list.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "4", class: "muted", text: "No events received yet." })));
      return;
    }
    for (const ev of list) {
      tbody.appendChild(el("tr", {},
        el("td", { class: "mono small", text: ev.seq ?? "—" }),
        el("td", {}, el("span", { class: "pill pill-info", text: ev.type || "event" })),
        el("td", { class: "mono small", text: ev.sandbox_id || ev.job_id || "—" }),
        el("td", { class: "small muted", text: fmtTime(ev.created_at) })
      ));
    }
  }

  function cleanupActiveStreams() {
    if (state.termResizeObs) {
      try { state.termResizeObs.disconnect(); } catch (_) {}
      state.termResizeObs = null;
    }
    if (state.termWS) {
      try { state.termWS.close(); } catch (_) {}
      state.termWS = null;
    }
    if (state.term) {
      try { state.term.dispose(); } catch (_) {}
      state.term = null;
      state.fitAddon = null;
    }
    if (state.logsAbort) {
      state.logsAbort.abort();
      state.logsAbort = null;
    }
  }

  function setNav(view) {
    cleanupActiveStreams();
    state.view = view;
    if (view !== "sandbox") state.selectedSandboxId = null;
    for (const btn of document.querySelectorAll(".nav-btn")) {
      btn.classList.toggle("active", btn.dataset.view === view);
    }
    render();
  }

  async function refreshCore() {
    const [host, sbxResp, imgResp] = await Promise.allSettled([
      apiJSON("/v1/host"),
      apiJSON("/v1/sandboxes"),
      apiJSON("/v1/images"),
    ]);
    if (host.status === "fulfilled") state.host = host.value;
    if (sbxResp.status === "fulfilled") {
      state.sandboxes = Array.isArray(sbxResp.value) ? sbxResp.value : (sbxResp.value.sandboxes || sbxResp.value.items || []);
    }
    if (imgResp.status === "fulfilled") {
      state.images = Array.isArray(imgResp.value) ? imgResp.value : (imgResp.value.images || imgResp.value.items || []);
    }
  }

  function imageRef(img) {
    if (!img) return "";
    if (img.ref) return img.ref;
    if (img.name && img.version) return img.name + "@" + img.version;
    return img.name || "";
  }

  async function render() {
    clear(root);
    try {
      if (state.view === "dashboard") await renderDashboard();
      else if (state.view === "sandbox") await renderSandboxDetail(state.selectedSandboxId);
      else if (state.view === "images") await renderImages();
      else if (state.view === "jobs") await renderJobs();
      else if (state.view === "gc") await renderGC();
      else if (state.view === "usage") await renderOwnersUsage();
      else if (state.view === "doctor") await renderDoctor();
      else if (state.view === "about") await renderAbout();
    } catch (err) {
      root.appendChild(el("div", { class: "alert alert-error", text: "Error loading view: " + err.message }));
    }
  }

  async function renderDashboard() {
    topTitle.textContent = "Dashboard";
    root.appendChild(el("div", { class: "muted", text: "Loading host and sandboxes…" }));
    await refreshCore();
    clear(root);

    const h = state.host || {};
    const diskUsed = (h.disk_total_mb || 0) - (h.disk_free_mb || 0);
    const diskPct = h.disk_total_mb ? Math.min(100, Math.round((diskUsed / h.disk_total_mb) * 100)) : 0;

    const diskFill = el("div", { class: "bar-fill" + (diskPct > 85 ? " bar-danger" : diskPct > 70 ? " bar-warn" : "") });
    diskFill.style.width = diskPct + "%";

    root.appendChild(el("div", { class: "grid-4" },
      el("div", { class: "card" },
        el("div", { class: "stat-label", text: "Host" }),
        el("div", { class: "stat-val", text: h.hostname || "—" }),
        el("div", { class: "small muted", text: (h.driver || "—") + " · " + (h.quota_mode || "—") })
      ),
      el("div", { class: "card" },
        el("div", { class: "stat-label", text: "CPU / RAM" }),
        el("div", { class: "stat-val", text: (h.cpu_cores || 0) + "c / " + Math.round((h.memory_total_mb || 0) / 1024) + " GiB" }),
        el("div", { class: "small muted", text: h.kernel || "—" })
      ),
      el("div", { class: "card" },
        el("div", { class: "stat-label", text: "Disk Free" }),
        el("div", { class: "stat-val", text: (h.disk_free_mb || 0) + " MiB" }),
        el("div", { class: "bar mt-1" }, diskFill)
      ),
      el("div", { class: "card" },
        el("div", { class: "stat-label", text: "Sandboxes" }),
        el("div", { class: "stat-val", text: String(state.sandboxes.length) }),
        el("div", { class: "small muted", text: state.sandboxes.filter((s) => s.state === "running").length + " running" })
      )
    ));

    const tbody = el("tbody");
    if (!state.sandboxes.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "6", class: "muted", text: "No sandboxes yet. Click '+ Create Sandbox' to start." })));
    } else {
      for (const sb of state.sandboxes) {
        const tr = el("tr", {
          class: "clickable-row",
          onclick: () => {
            state.selectedSandboxId = sb.id;
            state.selectedTab = "overview";
            state.view = "sandbox";
            render();
          },
        },
          el("td", {}, el("strong", { text: sb.name || sb.id }), el("div", { class: "mono small muted", text: sb.id })),
          el("td", { class: "mono small", text: sb.owner_id || "—" }),
          el("td", { class: "mono small", text: sb.username || "—" }),
          el("td", {}, statePill(sb.state)),
          el("td", { class: "small", text: sb.image || "—" }),
          el("td", { class: "small mono", text: sb.limits ? (sb.limits.memory_mb + "M / " + sb.limits.cpu_millis + "m / " + sb.limits.disk_mb + "M") : "—" })
        );
        tbody.appendChild(tr);
      }
    }

    root.appendChild(el("div", { class: "card" },
      el("div", { class: "row-between mb-1" },
        el("h2", { class: "m-0", text: "Sandboxes" }),
        el("button", { type: "button", class: "btn btn-sm btn-primary", text: "+ Create Sandbox", onclick: openCreateSandboxModal })
      ),
      el("div", { class: "table-wrap" },
        el("table", {},
          el("thead", {}, el("tr", {},
            el("th", { text: "Name / ID" }),
            el("th", { text: "Owner" }),
            el("th", { text: "Username" }),
            el("th", { text: "State" }),
            el("th", { text: "Image" }),
            el("th", { text: "Limits" })
          )),
          tbody
        )
      )
    ));

    const evBody = el("tbody", { id: "recent-events-body" });
    renderEventRows(evBody, state.events.slice(0, 12));
    root.appendChild(el("div", { class: "card" },
      el("h2", { text: "Recent Events (SSE)" }),
      el("div", { class: "table-wrap" },
        el("table", {},
          el("thead", {}, el("tr", {},
            el("th", { text: "Seq" }),
            el("th", { text: "Type" }),
            el("th", { text: "Target" }),
            el("th", { text: "Time" })
          )),
          evBody
        )
      )
    ));
  }

  async function openCreateSandboxModal() {
    try {
      const imgResp = await apiJSON("/v1/images");
      state.images = Array.isArray(imgResp) ? imgResp : (imgResp.images || imgResp.items || []);
    } catch (_) {
      state.images = [];
    }
    const refs = state.images.map(imageRef).filter(Boolean);
    const hasImages = refs.length > 0;

    const fOwner = el("input", { type: "text", value: "demo-owner", required: true });
    const fName = el("input", { type: "text", placeholder: "dev-box", required: true });
    const fUser = el("input", { type: "text", value: "alice", required: true });
    const fImage = el("select", { disabled: !hasImages });
    if (hasImages) {
      const preferred = refs.includes("ubuntu-24.04@1.0.1") ? "ubuntu-24.04@1.0.1" : refs[0];
      for (const r of refs) {
        const opt = el("option", { value: r, text: r });
        if (r === preferred) opt.selected = true;
        fImage.appendChild(opt);
      }
    } else {
      fImage.appendChild(el("option", { value: "", text: "No images available" }));
    }
    const fToolchains = el("input", { type: "text", placeholder: "node-lts, python-3.12" });
    const fMem = el("input", { type: "number", value: "1024", min: "64" });
    const fCPU = el("input", { type: "number", value: "500", min: "100" });
    const fPids = el("input", { type: "number", value: "512", min: "32" });
    const fDisk = el("input", { type: "number", value: "2048", min: "64" });
    const errBox = el("div", { class: "alert alert-error hidden" });

    const body = el("div", { class: "stack" },
      !hasImages ? el("div", { class: "warn-banner", text: "No images found. Build them with: ./scripts/dev-images.sh (or ./scripts/dev-console.sh --build-images). Create is disabled until an image is registered." }) : null,
      errBox,
      el("div", { class: "form-grid" },
        el("div", {}, el("label", { text: "Owner ID" }), fOwner),
        el("div", {}, el("label", { text: "Sandbox Name" }), fName),
        el("div", {}, el("label", { text: "Linux Username" }), fUser),
        el("div", {}, el("label", { text: "Image" }), fImage)
      ),
      el("div", {}, el("label", { text: "Toolchains (comma-separated, optional)" }), fToolchains),
      el("div", { class: "form-grid" },
        el("div", {}, el("label", { text: "Memory (MiB)" }), fMem),
        el("div", {}, el("label", { text: "CPU (millis)" }), fCPU),
        el("div", {}, el("label", { text: "PIDs" }), fPids),
        el("div", {}, el("label", { text: "Disk (MiB)" }), fDisk)
      )
    );

    const submit = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Create",
      disabled: !hasImages,
      title: hasImages ? "Create sandbox" : "No images registered. Run ./scripts/dev-images.sh first.",
      onclick: async () => {
        if (!hasImages) return;
        errBox.classList.add("hidden");
        const tcs = fToolchains.value.split(",").map((s) => s.trim()).filter(Boolean);
        try {
          const created = await apiJSON("/v1/sandboxes", {
            method: "POST",
            json: {
              owner_id: fOwner.value.trim(),
              name: fName.value.trim(),
              username: fUser.value.trim(),
              image: fImage.value.trim(),
              toolchains: tcs,
              limits: {
                memory_mb: Number(fMem.value),
                cpu_millis: Number(fCPU.value),
                pids: Number(fPids.value),
                disk_mb: Number(fDisk.value),
                swap_mb: 0,
              },
            },
          });
          toast("Created sandbox " + (created.name || created.id), "ok");
          closeModal();
          state.selectedSandboxId = created.id;
          state.selectedTab = "overview";
          state.view = "sandbox";
          render();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
        }
      },
    });
    openModal("Create Sandbox", body, [
      el("button", { type: "button", class: "btn", text: "Cancel", onclick: closeModal }),
      submit,
    ]);
  }

  async function renderSandboxDetail(id) {
    if (!id) { setNav("dashboard"); return; }
    const sb = await apiJSON("/v1/sandboxes/" + encodeURIComponent(id));
    topTitle.textContent = "Sandbox: " + (sb.name || sb.id);

    const action = (verb, label, cls, confirmCfg) => el("button", {
      type: "button",
      class: "btn btn-sm " + (cls || ""),
      text: label,
      onclick: () => {
        const run = async () => {
          try {
            if (verb === "delete") {
              await apiJSON("/v1/sandboxes/" + encodeURIComponent(id), { method: "DELETE" });
              toast("Sandbox deleted", "ok");
              setNav("dashboard");
              return;
            }
            if (verb === "purge") {
              await apiJSON("/v1/sandboxes/" + encodeURIComponent(id) + "?purge=true", { method: "DELETE" });
              toast("Sandbox purged", "ok");
              setNav("dashboard");
              return;
            }
            await apiJSON("/v1/sandboxes/" + encodeURIComponent(id) + ":" + verb, { method: "POST", json: {} });
            toast("Action :" + verb + " requested", "ok");
            render();
          } catch (err) {
            toast(err.message, "error");
          }
        };
        if (confirmCfg) confirmDangerous(confirmCfg.title, confirmCfg.warn, confirmCfg.word, run);
        else run();
      },
    });

    root.appendChild(el("div", { class: "card" },
      el("div", { class: "row-between" },
        el("div", { class: "row" },
          el("button", { type: "button", class: "btn btn-sm", text: "← Back", onclick: () => setNav("dashboard") }),
          el("strong", { text: sb.name || sb.id }),
          statePill(sb.state),
          el("span", { class: "mono small muted", text: sb.id })
        ),
        el("div", { class: "row" },
          action("start", "Start", "btn-primary"),
          action("stop", "Stop"),
          action("restart", "Restart"),
          action("pause", "Pause"),
          action("resume", "Resume"),
          action("evict", "Evict", "", {
            title: "Evict Sandbox to Cold",
            warn: "Eviction verifies the latest checkpoints, moves local upper/work/home to trash, and goes cold.",
            word: sb.name || sb.id,
          }),
          action("hydrate", "Hydrate"),
          action("delete", "Delete", "btn-danger", {
            title: "Soft-Delete Sandbox",
            warn: "Marks this sandbox deleted. User data remains until purged.",
            word: sb.name || sb.id,
          }),
          action("purge", "Purge", "btn-danger", {
            title: "Hard-Purge Sandbox",
            warn: "IRREVERSIBLE: permanently destroys local upper/work/home directories for this sandbox.",
            word: "PURGE " + (sb.name || sb.id),
          })
        )
      )
    ));

    const tabs = [
      ["overview", "Overview & Limits"],
      ["terminal", "Terminal & Exec"],
      ["files", "Files (Home)"],
      ["ports", "Ports"],
      ["checkpoints", "Checkpoints"],
      ["diff", "Diff"],
      ["logs", "Logs"],
      ["events", "Events"],
      ["rebase", "Rebase (Experimental)"],
    ];
    const tabBar = el("div", { class: "tabs" });
    for (const [key, label] of tabs) {
      tabBar.appendChild(el("button", {
        type: "button",
        class: "tab-btn" + (state.selectedTab === key ? " active" : ""),
        text: label,
        onclick: () => {
          cleanupActiveStreams();
          state.selectedTab = key;
          render();
        },
      }));
    }
    root.appendChild(tabBar);

    const panel = el("div", { class: "stack" });
    root.appendChild(panel);
    if (state.selectedTab === "overview") await renderTabOverview(panel, sb);
    else if (state.selectedTab === "terminal") renderTabTerminal(panel, sb);
    else if (state.selectedTab === "files") await renderTabFiles(panel, sb);
    else if (state.selectedTab === "ports") await renderTabPorts(panel, sb);
    else if (state.selectedTab === "checkpoints") await renderTabCheckpoints(panel, sb);
    else if (state.selectedTab === "diff") await renderTabDiff(panel, sb);
    else if (state.selectedTab === "logs") await renderTabLogs(panel, sb);
    else if (state.selectedTab === "events") renderTabSandboxEvents(panel, sb);
    else if (state.selectedTab === "rebase") renderTabRebase(panel, sb);
  }

  async function renderTabOverview(panel, sb) {
    const [usageRes, quotaRes, portsRes] = await Promise.allSettled([
      apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/usage"),
      apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/quota"),
      apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/ports"),
    ]);
    const usage = usageRes.status === "fulfilled" ? usageRes.value : {};
    const quota = quotaRes.status === "fulfilled" ? quotaRes.value : {};
    const ports = portsRes.status === "fulfilled" ? (portsRes.value.ports || portsRes.value || []) : [];

    panel.appendChild(el("div", { class: "grid-2" },
      el("div", { class: "card" },
        el("h3", { text: "Metadata" }),
        el("table", {}, el("tbody", {},
          el("tr", {}, el("th", { text: "Owner" }), el("td", { class: "mono", text: sb.owner_id })),
          el("tr", {}, el("th", { text: "Username / UID" }), el("td", { class: "mono", text: (sb.username || "—") + " / " + (sb.uid ?? "—") })),
          el("tr", {}, el("th", { text: "Image" }), el("td", { class: "mono", text: sb.image || "—" })),
          el("tr", {}, el("th", { text: "Toolchains" }), el("td", { text: (sb.toolchains || []).join(", ") || "none" })),
          el("tr", {}, el("th", { text: "Created" }), el("td", { text: fmtTime(sb.created_at) })),
          el("tr", {}, el("th", { text: "Hooks" }), el("td", { class: "small mono", text: sb.hooks ? JSON.stringify(sb.hooks) : "none" }))
        ))
      ),
      el("div", { class: "card" },
        el("h3", { text: "Disk & Checkpoint Usage" }),
        el("pre", { class: "pre", text: JSON.stringify({ usage, quota }, null, 2) }),
        el("h3", { class: "mt-2", text: "Listening Ports" }),
        el("pre", { class: "pre", text: JSON.stringify(ports, null, 2) })
      )
    ));

    const lim = sb.limits || {};
    const fMem = el("input", { type: "number", value: String(lim.memory_mb || 1024) });
    const fCPU = el("input", { type: "number", value: String(lim.cpu_millis || 500) });
    const fPids = el("input", { type: "number", value: String(lim.pids || 512) });
    const fDisk = el("input", { type: "number", value: String(lim.disk_mb || 2048) });
    const ip = sb.idle_policy || {};
    const fStopS = el("input", { type: "number", value: String(ip.stop_after_s ?? 1800) });
    const fFreezeS = el("input", { type: "number", value: String(ip.freeze_after_s ?? 300) });
    const fEvictS = el("input", { type: "number", value: String(ip.evict_after_s ?? 21600) });
    const oomEvents = state.events.filter((e) => e.sandbox_id === sb.id && String(e.type || "").includes("oom"));

    panel.appendChild(el("div", { class: "card" },
      el("h3", { text: "Live Limits & Idle Policy (PATCH)" }),
      el("div", { class: "form-grid" },
        el("div", {}, el("label", { text: "Memory (MiB)" }), fMem),
        el("div", {}, el("label", { text: "CPU (millis)" }), fCPU),
        el("div", {}, el("label", { text: "PIDs" }), fPids),
        el("div", {}, el("label", { text: "Disk (MiB)" }), fDisk),
        el("div", {}, el("label", { text: "Idle stop_after_s" }), fStopS),
        el("div", {}, el("label", { text: "Idle freeze_after_s" }), fFreezeS),
        el("div", {}, el("label", { text: "Idle evict_after_s" }), fEvictS)
      ),
      el("div", { class: "mt-1" },
        el("button", {
          type: "button",
          class: "btn btn-primary btn-sm",
          text: "Save Limits & Idle Policy",
          onclick: async () => {
            try {
              await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id), {
                method: "PATCH",
                json: {
                  limits: { memory_mb: Number(fMem.value), cpu_millis: Number(fCPU.value), pids: Number(fPids.value), disk_mb: Number(fDisk.value), swap_mb: 0 },
                  idle_policy: { stop_after_s: Number(fStopS.value), freeze_after_s: Number(fFreezeS.value), evict_after_s: Number(fEvictS.value) },
                },
              });
              toast("Limits and idle policy updated", "ok");
              render();
            } catch (err) {
              toast(err.message, "error");
            }
          },
        })
      )
    ));
    panel.appendChild(el("div", { class: "card" },
      el("h3", { text: "OOM Events (" + oomEvents.length + ")" }),
      el("pre", { class: "pre", text: oomEvents.length ? JSON.stringify(oomEvents, null, 2) : "No OOM events recorded in this session." })
    ));
  }

  async function renderTabPorts(panel, sb) {
    const isRunning = String(sb.state || "").toLowerCase() === "running";
    if (!isRunning) {
      panel.appendChild(nonRunningBanner(sb, "Port discovery"));
      return;
    }
    const out = el("pre", { class: "pre", text: "Loading listening ports…" });
    const loadPorts = async () => {
      const data = await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/ports");
      out.textContent = JSON.stringify(data.ports || data || [], null, 2);
    };
    panel.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row-between" },
        el("h3", { class: "m-0", text: "Listening Ports" }),
        el("button", { type: "button", class: "btn btn-sm", text: "Refresh", onclick: () => loadPorts().catch((err) => toast(err.message, "error")) })
      ),
      out
    ));
    try { await loadPorts(); } catch (err) { out.textContent = "Error: " + err.message; }
  }

  function decodeBase64Bytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function renderTabTerminal(panel, sb) {
    const isRunning = String(sb.state || "").toLowerCase() === "running";
    if (!isRunning) {
      panel.appendChild(nonRunningBanner(sb, "Terminal & Exec"));
    }
    const statusLbl = el("span", { class: "small muted", text: isRunning ? "Connecting…" : "Disabled (" + (sb.state || "stopped") + ")" });
    const termBox = el("div", { class: "term-box" });
    const termCard = el("div", { class: "card term-card" });

    const fitAndSync = () => {
      if (!state.fitAddon || !state.term) return;
      try {
        state.fitAddon.fit();
        if (state.termWS && state.termWS.readyState === WebSocket.OPEN && state.term.cols > 0 && state.term.rows > 0) {
          state.termWS.send(JSON.stringify({ type: "resize", cols: state.term.cols, rows: state.term.rows }));
        }
      } catch (_) {}
    };

    const connectTerm = (reconnect) => {
      cleanupActiveStreams();
      clear(termBox);
      if (!window.Terminal) {
        statusLbl.textContent = "xterm.js not loaded";
        return;
      }
      const term = new window.Terminal({
        cursorBlink: true,
        cursorStyle: "block",
        cursorInactiveStyle: "outline",
        cursorWidth: 2,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
        fontSize: 13,
        lineHeight: 1.25,
        scrollback: 5000,
        theme: {
          background: "#0d1117",
          foreground: "#e6edf3",
          cursor: "#58a6ff",
          cursorAccent: "#0d1117",
          selectionBackground: "#264f78",
          black: "#484f58",
          red: "#ff7b72",
          green: "#56d364",
          yellow: "#e3b341",
          blue: "#79c0ff",
          magenta: "#d2a8ff",
          cyan: "#56d4dd",
          white: "#d0d7de",
          brightBlack: "#8b949e",
          brightRed: "#ffa198",
          brightGreen: "#7ee787",
          brightYellow: "#f2cc60",
          brightBlue: "#a5d6ff",
          brightMagenta: "#e2c5ff",
          brightCyan: "#76e3ea",
          brightWhite: "#ffffff",
        },
      });
      const fit = window.FitAddon && window.FitAddon.FitAddon ? new window.FitAddon.FitAddon() : null;
      if (fit) term.loadAddon(fit);
      term.open(termBox);
      termBox.addEventListener("mousedown", () => term.focus());
      if (fit) { try { fit.fit(); } catch (_) {} }
      state.term = term;
      state.fitAddon = fit;

      if (window.ResizeObserver) {
        const obs = new window.ResizeObserver(() => fitAndSync());
        obs.observe(termBox);
        state.termResizeObs = obs;
      }

      const params = new URLSearchParams();
      params.set("cols", String(term.cols || 100));
      params.set("rows", String(term.rows || 30));
      params.set("term", "xterm-256color");
      if (reconnect && state.termSessionId) params.set("session_id", state.termSessionId);
      const wsURL = "ws://" + window.location.host + "/console/api/ws/sandboxes/" + encodeURIComponent(sb.id) + "/terminal?" + params.toString();
      const ws = new WebSocket(wsURL);
      state.termWS = ws;
      statusLbl.textContent = "Connecting…";

      ws.onopen = () => { statusLbl.textContent = "Connected"; };
      ws.onclose = () => { statusLbl.textContent = "Disconnected (session " + (state.termSessionId || "none") + ")"; };
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "ready" && msg.session_id) {
            state.termSessionId = msg.session_id;
            statusLbl.textContent = (msg.reattached ? "Reattached: " : "Connected: ") + msg.session_id;
            fitAndSync();
            setTimeout(() => term.focus(), 50);
          } else if ((msg.type === "data" || msg.type === "output") && msg.data) {
            term.write(decodeBase64Bytes(msg.data));
          } else if (msg.type === "exit") {
            term.writeln("\r\n\x1b[33m[process exited: " + msg.exit_code + "]\x1b[0m");
          } else if (msg.type === "error") {
            term.writeln("\r\n\x1b[31m[error: " + (msg.message || msg.code) + "]\x1b[0m");
          }
        } catch (_) {}
      };
      term.onData((data) => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "data", text: data }));
        }
      });
      term.onResize((sz) => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "resize", cols: sz.cols, rows: sz.rows }));
        }
      });
      term.attachCustomKeyEventHandler((ev) => {
        if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && ev.key.toLowerCase() === "c") {
          const sel = term.getSelection();
          if (sel && navigator.clipboard) navigator.clipboard.writeText(sel).catch(() => {});
          return false;
        }
        if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && ev.key.toLowerCase() === "v") {
          if (navigator.clipboard) {
            navigator.clipboard.readText().then((txt) => {
              if (txt && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "data", text: txt }));
            }).catch(() => {});
          }
          return false;
        }
        return true;
      });
    };

    const fsBtn = el("button", {
      type: "button",
      class: "btn btn-sm",
      text: "Fullscreen",
      onclick: () => {
        const isFS = termCard.classList.toggle("term-fullscreen");
        fsBtn.textContent = isFS ? "Exit Fullscreen" : "Fullscreen";
        setTimeout(() => { fitAndSync(); if (state.term) state.term.focus(); }, 30);
      },
    });

    const cmdInput = el("input", { type: "text", class: "grow mono", placeholder: "sudo apt update", disabled: !isRunning });
    cmdInput.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && isRunning) runExec(); });
    const execOut = el("pre", { class: "pre", text: "" });
    const runExec = async () => {
      if (!isRunning) return;
      const cmdStr = cmdInput.value.trim();
      if (!cmdStr) return;
      execOut.textContent = "Running…\n";
      try {
        const resp = await apiFetch("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/exec", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cmd: ["/bin/sh", "-c", cmdStr], timeout_s: 120 }),
        });
        if (!resp.ok) {
          let data = null;
          try { data = JSON.parse(await resp.text()); } catch (_) {}
          execOut.textContent = "Error: " + formatAPIError(data, resp.status);
          return;
        }
        const reader = resp.body.getReader();
        const dec = new TextDecoder();
        const outDec = new TextDecoder("utf-8", { fatal: false });
        let buf = "";
        execOut.textContent = "";
        const handleLine = (line) => {
          const trimmed = line.trim();
          if (!trimmed) return;
          try {
            const msg = JSON.parse(trimmed);
            if ((msg.type === "stdout" || msg.type === "stderr") && msg.data) {
              execOut.textContent += outDec.decode(decodeBase64Bytes(msg.data), { stream: true });
            } else if (msg.type === "exit") {
              execOut.textContent += outDec.decode();
              execOut.textContent += "\n[exit " + msg.exit_code + " in " + (msg.duration_ms ?? 0) + "ms]\n";
            } else if (msg.type === "error") {
              execOut.textContent += "\n[error: " + (msg.message || msg.code || "exec failed") + "]\n";
            } else if (msg.type === "truncated") {
              execOut.textContent += "\n[output truncated]\n";
            }
          } catch (_) {
            execOut.textContent += trimmed + "\n";
          }
        };
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          const lines = buf.split("\n");
          buf = lines.pop() || "";
          for (const line of lines) handleLine(line);
        }
        buf += dec.decode();
        if (buf.trim()) handleLine(buf);
      } catch (err) {
        execOut.textContent = "Error: " + err.message;
      }
    };

    termCard.appendChild(el("div", { class: "row-between" },
      el("h3", { class: "m-0", text: "Interactive PTY Terminal" }),
      el("div", { class: "row" },
        statusLbl,
        el("button", { type: "button", class: "btn btn-sm", text: "Copy", onclick: () => { if (state.term && navigator.clipboard) navigator.clipboard.writeText(state.term.getSelection() || "").catch(() => {}); } }),
        el("button", { type: "button", class: "btn btn-sm", text: "Clear", onclick: () => { if (state.term) state.term.clear(); } }),
        fsBtn,
        el("button", { type: "button", class: "btn btn-sm btn-primary", text: "New Session", disabled: !isRunning, onclick: () => connectTerm(false) }),
        el("button", { type: "button", class: "btn btn-sm", text: "Reconnect", disabled: !isRunning, onclick: () => connectTerm(true) }),
        el("button", { type: "button", class: "btn btn-sm", text: "Disconnect", disabled: !isRunning, onclick: () => { cleanupActiveStreams(); statusLbl.textContent = "Disconnected"; } })
      )
    ));
    termCard.appendChild(termBox);
    panel.appendChild(termCard);
    panel.appendChild(el("div", { class: "card stack" },
      el("h3", { class: "m-0", text: "One-Shot Exec (streamed)" }),
      el("div", { class: "row" }, cmdInput, el("button", { type: "button", class: "btn btn-primary btn-sm", text: "Run", disabled: !isRunning, onclick: runExec })),
      execOut
    ));

    // Auto-connect when the sandbox is running.
    if (isRunning) {
      setTimeout(() => connectTerm(false), 30);
    }
  }

  async function renderTabFiles(panel, sb) {
    const isRunning = String(sb.state || "").toLowerCase() === "running";
    if (!isRunning) {
      panel.appendChild(nonRunningBanner(sb, "File editing"));
    }
    const pathInput = el("input", { type: "text", class: "grow mono", value: state.homePath, placeholder: "(root of home)" });
    const listBody = el("tbody");
    const editor = el("textarea", { class: "editor-area", placeholder: isRunning ? "Select a small text file to view/edit." : "Start the sandbox to edit files.", disabled: !isRunning });
    const etagLbl = el("span", { class: "small muted mono", text: "ETag: none" });
    const fileTitle = el("span", { class: "mono small", text: state.homeSelectedFile || "No file selected" });

    const loadTree = async () => {
      state.homePath = pathInput.value.trim();
      const q = state.homePath ? ("?path=" + encodeURIComponent(state.homePath)) : "";
      const data = await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/home/tree" + q);
      const entries = data.entries || data.items || [];
      clear(listBody);
      if (!entries.length) {
        listBody.appendChild(el("tr", {}, el("td", { colspan: "4", class: "muted", text: "Directory is empty." })));
        return;
      }
      for (const e of entries) {
        const entryPath = e.path || (state.homePath ? state.homePath + "/" + e.name : e.name);
        const badges = [];
        if (e.type === "symlink") badges.push(el("span", { class: "pill pill-warn", text: "symlink (read-only)" }));
        if (e.non_utf8) badges.push(el("span", { class: "pill pill-warn", text: "non-UTF-8" }));
        listBody.appendChild(el("tr", {},
          el("td", { class: "mono small" }, e.name || entryPath, " ", ...badges),
          el("td", { class: "small", text: e.type || "file" }),
          el("td", { class: "mono small", text: e.type === "dir" ? "—" : fmtBytes(e.size) }),
          el("td", { class: "row" },
            e.type === "dir"
              ? el("button", { type: "button", class: "btn btn-sm", text: "Open", onclick: () => { pathInput.value = entryPath; loadTree().catch((err) => toast(err.message, "error")); } })
              : (e.type !== "symlink" ? el("button", { type: "button", class: "btn btn-sm", text: "Edit", disabled: !isRunning, onclick: () => openFile(entryPath) }) : el("span", { class: "muted small", text: "unsupported" })),
            el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Delete", disabled: !isRunning, onclick: () => confirmDangerous("Delete Home Entry", "Delete " + entryPath + " from home?", entryPath, async () => {
              await apiFetch("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/home/files/" + encodeURIComponent(entryPath), { method: "DELETE" });
              toast("Deleted " + entryPath, "ok");
              await loadTree();
            }) })
          )
        ));
      }
    };

    const openFile = async (p) => {
      try {
        const resp = await apiFetch("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/home/files/" + encodeURIComponent(p));
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        state.homeSelectedFile = p;
        state.homeETag = resp.headers.get("ETag") || "";
        fileTitle.textContent = p;
        etagLbl.textContent = "ETag: " + (state.homeETag || "none");
        editor.value = await resp.text();
      } catch (err) {
        toast(err.message, "error");
      }
    };

    const saveFile = async () => {
      if (!state.homeSelectedFile) return;
      const headers = { "Content-Type": "application/octet-stream" };
      if (state.homeETag) headers["If-Match"] = state.homeETag;
      try {
        const resp = await apiFetch("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/home/files/" + encodeURIComponent(state.homeSelectedFile), {
          method: "PUT",
          headers,
          body: editor.value,
        });
        if (resp.status === 412) {
          toast("Conflict (412 Precondition Failed): file changed on disk; reload before saving.", "error");
          return;
        }
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        state.homeETag = resp.headers.get("ETag") || "";
        etagLbl.textContent = "ETag: " + (state.homeETag || "none");
        toast("Saved " + state.homeSelectedFile, "ok");
        await loadTree();
      } catch (err) {
        toast(err.message, "error");
      }
    };

    const newFileInput = el("input", { type: "text", placeholder: "hello.txt", class: "mono", disabled: !isRunning });
    panel.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row" },
        pathInput,
        el("button", { type: "button", class: "btn btn-sm btn-primary", text: "List", onclick: () => loadTree().catch((err) => toast(err.message, "error")) }),
        newFileInput,
        el("button", { type: "button", class: "btn btn-sm", text: "New File", disabled: !isRunning, onclick: () => {
          const p = (state.homePath ? state.homePath + "/" : "") + newFileInput.value.trim();
          if (!newFileInput.value.trim()) return;
          state.homeSelectedFile = p;
          state.homeETag = "";
          fileTitle.textContent = p;
          etagLbl.textContent = "ETag: none (new)";
          editor.value = "";
        } })
      ),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { text: "Name" }), el("th", { text: "Type" }), el("th", { text: "Size" }), el("th", { text: "Actions" }))),
        listBody
      ))
    ));
    panel.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row-between" }, fileTitle, etagLbl),
      editor,
      el("div", { class: "row" },
        el("button", { type: "button", class: "btn btn-primary btn-sm", text: "Save (If-Match)", disabled: !isRunning, onclick: saveFile })
      )
    ));
    if (isRunning || String(sb.state || "").toLowerCase() === "stopped") {
      try { await loadTree(); } catch (err) { toast(err.message, "error"); }
    }
  }

  async function renderTabCheckpoints(panel, sb) {
    const scopeSel = el("select", {},
      el("option", { value: "both", text: "system + home" }),
      el("option", { value: "system", text: "system only" }),
      el("option", { value: "home", text: "home only" })
    );
    const labelIn = el("input", { type: "text", placeholder: "label (optional)" });
    const createBtn = el("button", {
      type: "button",
      class: "btn btn-primary btn-sm",
      text: "Create Checkpoint",
      onclick: async () => {
        try {
          const body = { label: labelIn.value.trim() || undefined };
          if (scopeSel.value === "system") { body.include_system = true; body.include_home = false; }
          else if (scopeSel.value === "home") { body.include_system = false; body.include_home = true; }
          else { body.include_system = true; body.include_home = true; }
          await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/checkpoints", { method: "POST", json: body });
          toast("Checkpoint job started", "ok");
          render();
        } catch (err) {
          toast(err.message, "error");
        }
      },
    });
    const cloneName = el("input", { type: "text", placeholder: "clone-name" });
    const cloneBtn = el("button", {
      type: "button",
      class: "btn btn-sm",
      text: "Clone Sandbox",
      onclick: () => confirmDangerous("Clone Sandbox", "Creates a new same-owner cold sandbox referencing the latest checkpoint chunks.", cloneName.value.trim() || "clone", async () => {
        await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + ":clone", {
          method: "POST",
          json: { name: cloneName.value.trim() },
        });
        toast("Clone job started", "ok");
      }),
    });

    panel.appendChild(el("div", { class: "card row-between" },
      el("div", { class: "row" }, scopeSel, labelIn, createBtn),
      el("div", { class: "row" }, cloneName, cloneBtn)
    ));

    const data = await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/checkpoints");
    const list = Array.isArray(data) ? data : (data.checkpoints || data.items || []);
    const tbody = el("tbody");
    if (!list.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "6", class: "muted", text: "No checkpoints yet." })));
    } else {
      for (const cp of list) {
        tbody.appendChild(el("tr", {},
          el("td", { class: "mono small", text: cp.id }),
          el("td", { class: "small", text: cp.kind || cp.scope || "—" }),
          el("td", {}, statePill(cp.status)),
          el("td", { class: "small", text: (cp.label || "—") + (cp.pinned ? " [pinned]" : "") }),
          el("td", { class: "small mono", text: "seq " + (cp.seq ?? "—") }),
          el("td", { class: "row" },
            el("button", { type: "button", class: "btn btn-sm", text: cp.pinned ? "Unpin" : "Pin", onclick: async () => {
              await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/checkpoints/" + encodeURIComponent(cp.id) + (cp.pinned ? ":unpin" : ":pin"), { method: "POST", json: {} });
              render();
            } }),
            el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Restore", onclick: () => confirmDangerous("Restore Checkpoint", "Replaces local sandbox state with checkpoint " + cp.id + ". Sandbox must be stopped or cold.", cp.id, async () => {
              await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/checkpoints/" + encodeURIComponent(cp.id) + ":restore", { method: "POST", json: {} });
              toast("Restore job started", "ok");
            }) }),
            el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Delete", onclick: () => confirmDangerous("Delete Checkpoint", "Deletes checkpoint metadata " + cp.id + ". Chunks remain until GC grace expires.", cp.id, async () => {
              await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/checkpoints/" + encodeURIComponent(cp.id), { method: "DELETE" });
              toast("Checkpoint deleted", "ok");
              render();
            }) })
          )
        ));
      }
    }
    panel.appendChild(el("div", { class: "card table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { text: "ID" }), el("th", { text: "Kind" }), el("th", { text: "Status" }), el("th", { text: "Label" }), el("th", { text: "Seq" }), el("th", { text: "Actions" }))),
      tbody
    )));
  }

  async function renderTabDiff(panel, sb) {
    const out = el("pre", { class: "pre", text: "Click Load Diff to compare current state." });
    const scope = el("select", {}, el("option", { value: "system", text: "system" }), el("option", { value: "home", text: "home" }));
    const prefix = el("input", { type: "text", placeholder: "path prefix filter (optional)" });
    const load = async () => {
      const q = new URLSearchParams({ scope: scope.value, limit: "100" });
      if (prefix.value.trim()) q.set("prefix", prefix.value.trim());
      const d = await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/diff?" + q.toString());
      out.textContent = JSON.stringify(d, null, 2);
    };
    panel.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row" }, scope, prefix, el("button", { type: "button", class: "btn btn-primary btn-sm", text: "Load Diff", onclick: () => load().catch((err) => toast(err.message, "error")) })),
      out
    ));
  }

  async function renderTabLogs(panel, sb) {
    const out = el("pre", { class: "pre", text: "Loading logs…" });
    const tail = async () => {
      const resp = await apiFetch("/v1/sandboxes/" + encodeURIComponent(sb.id) + "/logs?tail=200");
      out.textContent = await resp.text();
    };
    panel.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row-between" }, el("h3", { class: "m-0", text: "Console Logs (redacted)" }), el("button", { type: "button", class: "btn btn-sm", text: "Refresh", onclick: () => tail().catch((err) => toast(err.message, "error")) })),
      out
    ));
    try { await tail(); } catch (err) { out.textContent = "Error: " + err.message; }
  }

  function renderTabSandboxEvents(panel, sb) {
    const list = state.events.filter((e) => e.sandbox_id === sb.id);
    const tbody = el("tbody");
    renderEventRows(tbody, list);
    panel.appendChild(el("div", { class: "card table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { text: "Seq" }), el("th", { text: "Type" }), el("th", { text: "Target" }), el("th", { text: "Time" }))),
      tbody
    )));
  }

  function renderTabRebase(panel, sb) {
    const img = el("input", { type: "text", placeholder: "ubuntu-24.04@1.0.2" });
    const out = el("pre", { class: "pre", text: "Run Dry-Run first to inspect package replay plan." });
    panel.appendChild(el("div", { class: "card stack" },
      el("div", { class: "warn-banner", text: "EXPERIMENTAL: Rebase replays recorded apt packages onto a newer base image. Always run dry-run first." }),
      el("div", { class: "row" }, img,
        el("button", { type: "button", class: "btn btn-sm", text: "Dry-Run", onclick: async () => {
          try {
            const d = await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + ":rebase", { method: "POST", json: { target_image: img.value.trim(), dry_run: true } });
            out.textContent = JSON.stringify(d, null, 2);
          } catch (err) { toast(err.message, "error"); }
        } }),
        el("button", { type: "button", class: "btn btn-danger btn-sm", text: "Apply Rebase", onclick: () => confirmDangerous("Apply Experimental Rebase", "Rebases sandbox onto " + img.value.trim() + " (requires experimental.rebase enabled on stratad).", "REBASE", async () => {
          const d = await apiJSON("/v1/sandboxes/" + encodeURIComponent(sb.id) + ":rebase", { method: "POST", json: { target_image: img.value.trim(), dry_run: false } });
          out.textContent = JSON.stringify(d, null, 2);
        }) })
      ),
      out
    ));
  }

  async function renderImages() {
    topTitle.textContent = "Images & Layers";
    const [imgs, layers] = await Promise.allSettled([apiJSON("/v1/images"), apiJSON("/v1/layers")]);
    const imgList = imgs.status === "fulfilled" ? (Array.isArray(imgs.value) ? imgs.value : (imgs.value.images || imgs.value.items || [])) : [];
    state.images = imgList;
    if (imgs.status === "fulfilled" && imgList.length === 0) {
      root.appendChild(el("div", {
        class: "warn-banner",
        text: "No images found. Build ubuntu-24.04@1.0.1 and the 5 toolchain layers into the dev daemon with: ./scripts/dev-images.sh (or ./scripts/dev-console.sh --build-images). Monitor progress with: ./scripts/dev-images.sh status",
      }));
    }
    root.appendChild(el("div", { class: "card" }, el("h2", { text: "Images" }), el("pre", { class: "pre", text: JSON.stringify(imgs.status === "fulfilled" ? imgs.value : imgs.reason.message, null, 2) })));
    root.appendChild(el("div", { class: "card" }, el("h2", { text: "Layers" }), el("pre", { class: "pre", text: JSON.stringify(layers.status === "fulfilled" ? layers.value : layers.reason.message, null, 2) })));
  }

  async function renderJobs() {
    topTitle.textContent = "Jobs (tracked this session)";
    const list = Array.from(state.trackedJobs.values());
    const tbody = el("tbody");
    if (!list.length) tbody.appendChild(el("tr", {}, el("td", { colspan: "5", class: "muted", text: "No jobs observed yet in this browser session." })));
    for (const j of list) {
      tbody.appendChild(el("tr", {},
        el("td", { class: "mono small", text: j.id }),
        el("td", { text: j.kind }),
        el("td", {}, statePill(j.status)),
        el("td", { class: "small", text: (j.progress_pct || 0) + "% " + (j.progress_msg || "") }),
        el("td", {}, el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Cancel", onclick: async () => {
          await apiJSON("/v1/jobs/" + encodeURIComponent(j.id) + ":cancel", { method: "POST", json: {} });
          await trackJob(j.id);
          render();
        } }))
      ));
    }
    root.appendChild(el("div", { class: "card table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { text: "ID" }), el("th", { text: "Kind" }), el("th", { text: "Status" }), el("th", { text: "Progress" }), el("th", { text: "Action" }))),
      tbody
    )));
  }

  async function renderGC() {
    topTitle.textContent = "GC & Unknown Blobs";
    const ownerIn = el("input", { type: "text", placeholder: "owner_id (optional)" });
    const out = el("pre", { class: "pre", text: state.gcReport ? JSON.stringify(state.gcReport, null, 2) : "Run Dry-Run to inspect GC candidates and unknown-provenance blobs." });
    const runGC = async (opts) => {
      try {
        const res = await apiJSON("/v1/gc", { method: "POST", json: Object.assign({ owner_id: ownerIn.value.trim() || undefined }, opts) });
        state.gcReport = res;
        out.textContent = JSON.stringify(res, null, 2);
        toast(opts.dry_run ? "GC dry-run complete" : "GC completed", "ok");
      } catch (err) { toast(err.message, "error"); }
    };
    root.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row" },
        ownerIn,
        el("button", { type: "button", class: "btn btn-primary btn-sm", text: "Dry-Run", onclick: () => runGC({ dry_run: true }) }),
        el("button", { type: "button", class: "btn btn-danger btn-sm", text: "Run GC", onclick: () => confirmDangerous("Run Garbage Collection", "Deletes unreferenced chunks past their grace period.", "RUN GC", () => runGC({ dry_run: false })) }),
        el("button", { type: "button", class: "btn btn-danger btn-sm", text: "Purge Unknown Blobs", onclick: () => confirmDangerous("Purge Unknown-Provenance Blobs", "DANGER: deletes store blobs with NO provenance row older than 7 days. Requires force.", "PURGE UNKNOWN", () => runGC({ dry_run: false, unknown_purge: true, force: true })) })
      ),
      out
    ));
  }

  async function renderOwnersUsage() {
    topTitle.textContent = "Owners Usage";
    const ownerIn = el("input", { type: "text", value: "demo-owner" });
    const out = el("pre", { class: "pre", text: "Enter an owner ID and click Load." });
    root.appendChild(el("div", { class: "card stack" },
      el("div", { class: "row" }, ownerIn, el("button", { type: "button", class: "btn btn-primary btn-sm", text: "Load", onclick: async () => {
        try {
          const d = await apiJSON("/v1/owners/" + encodeURIComponent(ownerIn.value.trim()) + "/usage");
          out.textContent = JSON.stringify(d, null, 2);
        } catch (err) { toast(err.message, "error"); }
      } })),
      out
    ));
  }

  async function renderDoctor() {
    topTitle.textContent = "Doctor (/v1/host checks)";
    const h = await apiJSON("/v1/host");
    const tbody = el("tbody");
    for (const c of (h.checks || [])) {
      tbody.appendChild(el("tr", {},
        el("td", { class: "mono small", text: c.name }),
        el("td", {}, statePill(c.status)),
        el("td", { class: "small", text: c.message }),
        el("td", { class: "small muted", text: c.remediation || "" })
      ));
    }
    root.appendChild(el("div", { class: "card table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { text: "Check" }), el("th", { text: "Status" }), el("th", { text: "Message" }), el("th", { text: "Remediation" }))),
      tbody
    )));
  }

  async function renderAbout() {
    topTitle.textContent = "About";
    const resp = await fetch("/console/api/me", { credentials: "same-origin" });
    const me = await resp.json();
    root.appendChild(el("div", { class: "card stack" },
      el("div", { class: "warn-banner", text: "Strata Test Console is a local DEV/TEST tool. Never expose it beyond loopback." }),
      el("pre", { class: "pre", text: JSON.stringify(me, null, 2) })
    ));
  }

  for (const btn of document.querySelectorAll(".nav-btn")) {
    btn.addEventListener("click", () => setNav(btn.dataset.view));
  }
  document.getElementById("btn-refresh").addEventListener("click", () => render());
  document.getElementById("btn-new-sandbox").addEventListener("click", openCreateSandboxModal);
  document.getElementById("btn-logout").addEventListener("click", async () => {
    await fetch("/logout", { method: "POST", headers: { "X-CSRF-Token": state.csrfToken }, credentials: "same-origin" });
    window.location.href = "/login";
  });
  modalRoot.addEventListener("click", (ev) => { if (ev.target === modalRoot) closeModal(); });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && !modalRoot.classList.contains("hidden")) closeModal(); });

  connectEventsSSE();
  render();
})();
