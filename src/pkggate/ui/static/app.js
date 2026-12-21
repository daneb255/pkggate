(() => {
  "use strict";

  const API_PATH = "/-/pkggate/ui/api/overview";
  const REFRESH_INTERVAL_MS = 5000;
  const { filterEvents, paginate } = window.PkggateActivity;
  const byId = (id) => document.getElementById(id);
  let refreshTimer = null;
  let refreshing = false;
  let recentEvents = [];
  let searchQuery = "";
  let currentPage = 1;
  let pageSize = 10;

  function setText(id, value) {
    const element = byId(id);
    const text = String(value);
    if (element.textContent !== text) element.textContent = text;
  }

  function setConnection(text, state) {
    byId("connection").dataset.state = state;
    setText("connection-text", text);
    const announcer = byId("announcer");
    if (state === "error") {
      announcer.textContent = text;
    } else if (announcer.textContent !== "") {
      announcer.textContent = "";
    }
  }

  function setBoolean(id, value, { warningWhenOff = false } = {}) {
    const element = byId(id);
    element.textContent = value ? "Enabled" : "Disabled";
    element.className = value ? "value-on" : warningWhenOff ? "value-warn" : "value-off";
  }

  function renderPolicy(policy) {
    setBoolean("policy-fail-closed", policy.fail_closed, { warningWhenOff: true });
    setBoolean("policy-malicious", policy.block_malicious, { warningWhenOff: true });
    setBoolean("policy-repository", policy.require_repository_url);
    setBoolean("policy-lifecycle", policy.deny_lifecycle_scripts);

    const age = byId("policy-age");
    age.textContent = policy.min_package_age_days > 0
      ? `${policy.min_package_age_days} days`
      : "Off";
    age.className = policy.min_package_age_days > 0 ? "value-on" : "value-off";

    const cvss = byId("policy-cvss");
    cvss.textContent = policy.max_cvss_score === null
      ? "Off"
      : `≥ ${policy.max_cvss_score}`;
    cvss.className = policy.max_cvss_score === null ? "value-off" : "value-on";
  }

  function renderProxy(proxy) {
    setBoolean("proxy-npm", proxy.npm);
    setBoolean("proxy-pypi", proxy.pypi);
    const mode = proxy.mirror
      ? proxy.live_fallback ? "Mirror + live fallback" : "Local mirror"
      : "Live OSV";
    setText("intel-mode", mode);
    byId("intel-mode").className = "value-on";
  }

  function renderMetrics(audit) {
    const rate = audit.total > 0 ? Math.round((audit.block / audit.total) * 100) : 0;
    setText("count-total", audit.total);
    setText("count-allow", audit.allow);
    setText("count-block", audit.block);
    setText("block-rate", `${rate}%`);
    byId("block-progress").value = rate;
  }

  function appendCell(row, value, className = "") {
    const cell = document.createElement("td");
    cell.textContent = String(value ?? "—");
    if (className) cell.className = className;
    row.appendChild(cell);
    return cell;
  }

  function formatTime(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function appendEmptyRow(message) {
    const row = document.createElement("tr");
    row.id = "activity-empty";
    const cell = appendCell(row, message, "empty-state");
    cell.colSpan = 7;
    byId("activity-body").appendChild(row);
  }

  function renderActivity() {
    const body = byId("activity-body");
    const filtered = filterEvents(recentEvents, searchQuery);
    const result = paginate(filtered, currentPage, pageSize);
    currentPage = result.page;
    pageSize = result.pageSize;
    body.replaceChildren();

    if (result.events.length === 0) {
      appendEmptyRow(recentEvents.length === 0
        ? "No audit events in this process yet."
        : "No decisions match the current search.");
    } else {
      for (const event of result.events) {
        const row = document.createElement("tr");
        appendCell(row, formatTime(event.ts));

        const decisionCell = document.createElement("td");
        const badge = document.createElement("span");
        const blocked = event.action === "block";
        badge.className = blocked ? "decision block" : "decision allow";
        badge.textContent = blocked ? "Blocked" : "Allowed";
        decisionCell.appendChild(badge);
        row.appendChild(decisionCell);

        appendCell(row, event.ecosystem);

        const packageCell = document.createElement("td");
        const packageName = document.createElement("span");
        packageName.className = "package-name";
        packageName.textContent = `${event.package}@${event.version}`;
        packageCell.appendChild(packageName);
        row.appendChild(packageCell);

        appendCell(row, event.rule, "rule-name");
        appendCell(row, event.reason || "—", "reason");
        appendCell(row, String(event.request_kind).replaceAll("_", " "));
        body.appendChild(row);
      }
    }

    const matching = searchQuery.trim() ? "matching " : "";
    const status = result.total === 0
      ? recentEvents.length === 0
        ? "No audit events in this process yet."
        : "No decisions match the current search."
      : `Page ${result.page} of ${result.pageCount} · Showing ${result.start}–${result.end} of ${result.total} ${matching}decisions (${recentEvents.length} loaded).`;
    setText("activity-status", status);
    setText("activity-page", `Page ${result.page} of ${result.pageCount}`);
    byId("activity-previous").disabled = result.page <= 1;
    byId("activity-next").disabled = result.page >= result.pageCount;
    byId("activity-clear").disabled = searchQuery.length === 0;
    byId("activity-page-size").value = String(result.pageSize);
  }

  function render(data) {
    setText("version", data.version);
    renderPolicy(data.policy);
    renderProxy(data.proxy);
    renderMetrics(data.audit);
    recentEvents = Array.isArray(data.audit.recent) ? data.audit.recent : [];
    renderActivity();
    setText("last-updated", `Updated ${new Date().toLocaleTimeString()}`);
  }

  async function refresh() {
    if (refreshing) return;
    refreshing = true;
    byId("refresh-button").disabled = true;
    setConnection("Refreshing", "pending");

    try {
      const response = await fetch(API_PATH, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (response.status === 401) {
        setConnection("Authentication required", "error");
        return;
      }
      if (response.status === 429) {
        setConnection("Rate limited", "error");
        return;
      }
      if (!response.ok) throw new Error("Overview request failed");
      const data = await response.json();
      render(data);
      setConnection("Live", "ok");
    } catch (_error) {
      setConnection("Update failed", "error");
    } finally {
      refreshing = false;
      byId("refresh-button").disabled = false;
    }
  }

  function syncRefreshTimer() {
    if (refreshTimer !== null) {
      window.clearInterval(refreshTimer);
      refreshTimer = null;
    }
    if (byId("auto-refresh").checked && !document.hidden) {
      refreshTimer = window.setInterval(refresh, REFRESH_INTERVAL_MS);
    }
  }

  byId("refresh-button").addEventListener("click", refresh);
  byId("auto-refresh").addEventListener("change", syncRefreshTimer);
  byId("activity-search").addEventListener("input", (event) => {
    searchQuery = event.target.value;
    currentPage = 1;
    renderActivity();
  });
  byId("activity-page-size").addEventListener("change", (event) => {
    pageSize = Number(event.target.value);
    currentPage = 1;
    renderActivity();
  });
  byId("activity-clear").addEventListener("click", () => {
    searchQuery = "";
    currentPage = 1;
    byId("activity-search").value = "";
    renderActivity();
    byId("activity-search").focus();
  });
  byId("activity-previous").addEventListener("click", () => {
    currentPage -= 1;
    renderActivity();
  });
  byId("activity-next").addEventListener("click", () => {
    currentPage += 1;
    renderActivity();
  });
  document.addEventListener("visibilitychange", () => {
    syncRefreshTimer();
    if (!document.hidden && byId("auto-refresh").checked) void refresh();
  });

  void refresh();
})();
