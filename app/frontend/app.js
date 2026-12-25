(() => {
  "use strict";

  const API = (window.API_URL || "").replace(/\/+$/, "");
  const LOW_STOCK = 5;
  const LOG_MAX = 50;
  const $ = (id) => document.getElementById(id);

  const form = $("item-form");
  const fields = {
    id: $("item-id"),
    name: $("name"),
    description: $("description"),
    quantity: $("quantity"),
    price: $("price"),
  };

  const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "EUR" });
  const int = new Intl.NumberFormat("en-US");
  const dateFmt = new Intl.DateTimeFormat("en-US", { dateStyle: "short", timeStyle: "short" });
  const timeFmt = new Intl.DateTimeFormat("en-US", { timeStyle: "medium" });

  let items = [];
  const latencies = [];

  // Empty API_URL: frontend and API share the same origin (Nginx reverse proxy).
  $("api-url").textContent = API || `${location.origin} (same origin)`;
  $("env").textContent = `env: ${window.APP_ENV || "local"}`;

  function logCall(method, path, status, ms) {
    const log = $("log");
    log.querySelector(".log-empty")?.remove();
    const li = document.createElement("li");
    const cls = `c${String(status)[0]}`;
    for (const [text, c] of [
      [timeFmt.format(new Date()), "t"],
      [method, "m"],
      [path, "p"],
      [status || "ERR", cls],
      [`${ms} ms`, "ms"],
    ]) {
      const span = document.createElement("span");
      span.textContent = text;
      span.className = c;
      li.append(span);
    }
    log.prepend(li);
    while (log.children.length > LOG_MAX) log.lastChild.remove();
  }

  function recordLatency(ms) {
    latencies.push(ms);
    if (latencies.length > 20) latencies.shift();
    const avg = latencies.reduce((a, b) => a + b, 0) / latencies.length;
    $("kpi-latency").textContent = `${Math.round(avg)} ms`;
  }

  async function request(path, options = {}, { log = true } = {}) {
    const method = options.method || "GET";
    const t0 = performance.now();
    let res;
    try {
      res = await fetch(API + path, {
        ...options,
        headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      });
    } catch {
      const ms = Math.round(performance.now() - t0);
      if (log) logCall(method, path, 0, ms);
      const err = new Error("API unreachable");
      err.status = 0;
      throw err;
    }
    const ms = Math.round(performance.now() - t0);
    recordLatency(ms);
    if (log) logCall(method, path, res.status, ms);
    return { res, ms };
  }

  async function api(path, options = {}) {
    const { res } = await request(path, options);
    if (res.status === 204) return null;
    const body = await res.json().catch(() => null);
    if (!res.ok) {
      const err = new Error(describeError(res.status, body));
      err.status = res.status;
      throw err;
    }
    return body;
  }

  function describeError(status, body) {
    const detail = body && body.detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d) => `${(d.loc || []).filter((p) => p !== "body").join(".") || "request"}: ${d.msg}`)
        .join(" · ");
    }
    if (typeof detail === "string") return detail;
    return `HTTP error ${status}`;
  }

  function setCheck(id, state, detail) {
    const el = $(id);
    el.className = `check ${state}`;
    el.querySelector(".detail").textContent = detail;
  }

  function setStatus(state, label) {
    const el = $("health");
    el.className = `status status-${state}`;
    el.querySelector(".label").textContent = label;
  }

  async function refreshHealth() {
    $("last-check").textContent = `Last check: ${timeFmt.format(new Date())}`;
    try {
      const { res, ms } = await request("/health", {}, { log: false });
      const h = await res.json().catch(() => ({}));
      setCheck("check-api", res.ok ? "ok" : "warn", `HTTP ${res.status} · ${ms} ms`);
      setCheck("check-db", h.database === "ok" ? "ok" : "ko", h.database === "ok" ? "connected" : "unreachable");
      setCheck("check-version", h.version ? "ok" : "warn", h.version ? `v${h.version}` : "unknown");
      if (res.ok && h.status === "ok") setStatus("ok", `Healthy · v${h.version}`);
      else setStatus("ko", "Degraded: database unreachable");
    } catch {
      setCheck("check-api", "ko", "unreachable");
      setCheck("check-db", "warn", "unknown");
      setCheck("check-version", "warn", "unknown");
      setStatus("ko", "API unreachable");
    }
  }

  function cell(text, cls) {
    const td = document.createElement("td");
    td.textContent = text;
    if (cls) td.className = cls;
    return td;
  }

  function button(label, cls, onClick) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.className = `btn btn-sm ${cls}`;
    b.addEventListener("click", onClick);
    return b;
  }

  function renderKpis() {
    $("kpi-count").textContent = int.format(items.length);
    $("kpi-units").textContent = int.format(items.reduce((s, it) => s + it.quantity, 0));
    $("kpi-value").textContent = money.format(items.reduce((s, it) => s + it.quantity * it.price, 0));
  }

  function renderTable() {
    const q = $("search").value.trim().toLowerCase();
    const visible = q
      ? items.filter((it) => `${it.name} ${it.description}`.toLowerCase().includes(q))
      : items;
    const editingId = fields.id.value;

    $("items").replaceChildren(
      ...visible.map((it) => {
        const tr = document.createElement("tr");
        if (String(it.id) === editingId) tr.className = "editing";
        const ops = document.createElement("td");
        ops.className = "ops";
        ops.append(
          button("Edit", "btn-ghost", () => startEdit(it)),
          button("Delete", "btn-danger", () => removeItem(it))
        );
        tr.append(
          cell(`#${it.id}`, "id"),
          cell(it.name),
          cell(it.description, "desc"),
          cell(int.format(it.quantity), it.quantity < LOW_STOCK ? "num stock-low" : "num"),
          cell(money.format(it.price), "num"),
          cell(dateFmt.format(new Date(it.updated_at)), "date"),
          ops
        );
        return tr;
      })
    );

    const empty = $("empty");
    empty.hidden = visible.length > 0;
    empty.textContent = items.length
      ? "No items match your filter."
      : "No items yet. Create one using the form.";
  }

  async function loadItems() {
    $("list-error").textContent = "";
    try {
      items = await api("/api/items");
      renderKpis();
      renderTable();
    } catch (e) {
      $("list-error").textContent = `Unable to load items: ${e.message}`;
    }
  }

  function readForm() {
    return {
      name: fields.name.value.trim(),
      description: fields.description.value,
      quantity: Number(fields.quantity.value || 0),
      price: Number(fields.price.value || 0),
    };
  }

  function resetForm() {
    form.reset();
    fields.id.value = "";
    $("form-title").textContent = "New item";
    $("submit-btn").textContent = "Add";
    $("cancel-btn").hidden = true;
    $("form-error").textContent = "";
    renderTable();
  }

  function startEdit(item) {
    fields.id.value = item.id;
    fields.name.value = item.name;
    fields.description.value = item.description;
    fields.quantity.value = item.quantity;
    fields.price.value = item.price;
    $("form-title").textContent = `Edit item #${item.id}`;
    $("submit-btn").textContent = "Save";
    $("cancel-btn").hidden = false;
    $("form-error").textContent = "";
    renderTable();
    fields.name.focus();
  }

  async function removeItem(item) {
    if (!confirm(`Delete "${item.name}"?`)) return;
    try {
      await api(`/api/items/${item.id}`, { method: "DELETE" });
      if (fields.id.value === String(item.id)) resetForm();
    } catch (e) {
      $("list-error").textContent = `Delete failed: ${e.message}`;
    }
    loadItems();
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const data = readForm();
    if (!data.name) {
      $("form-error").textContent = "Name is required.";
      return;
    }
    const id = fields.id.value;
    const submit = $("submit-btn");
    submit.disabled = true;
    try {
      await api(id ? `/api/items/${id}` : "/api/items", {
        method: id ? "PUT" : "POST",
        body: JSON.stringify(data),
      });
      resetForm();
      loadItems();
    } catch (e) {
      $("form-error").textContent = e.message;
    } finally {
      submit.disabled = false;
    }
  });

  $("cancel-btn").addEventListener("click", resetForm);
  $("search").addEventListener("input", renderTable);
  $("refresh-btn").addEventListener("click", () => {
    refreshHealth();
    loadItems();
  });
  $("clear-log").addEventListener("click", () => {
    $("log").innerHTML = '<li class="log-empty">Waiting for requests...</li>';
  });

  setCheck("check-front", "ok", location.host || "local file");
  refreshHealth();
  loadItems();
  setInterval(refreshHealth, 15000);
})();
