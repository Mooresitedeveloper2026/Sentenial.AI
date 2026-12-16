const state = {
  dashboard: null,
  analysis: null,
  sampleLoading: false,
  acknowledged: new Set(),
  reviewedFindings: new Set(),
  preferences: {
    refresh: true,
    compact: false,
    defaultSeverity: "all",
    priorityNotifications: true,
    weeklySummary: true
  }
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const escapeHTML = value => String(value ?? "").replace(/[&<>"']/g, char => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[char]));
let toastTimer;
let refreshTimer;

function toast(message, error = false) {
  const el = $("#toast");
  el.textContent = message;
  el.classList.toggle("error", error);
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3300);
}

async function api(url, options = {}) {
  const response = await fetch(url, options);
  const type = response.headers.get("content-type") || "";
  const body = type.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) throw new Error(body?.detail || body?.message || `Request failed (${response.status})`);
  return body;
}

function renderThreatChart(data) {
  const target = $("#threat-chart");
  const width = Math.max(360, target.clientWidth || 600);
  const height = 185;
  const left = 28, right = 8, top = 10, bottom = 25;
  const plotW = width - left - right, plotH = height - top - bottom;
  const values = data.map(d => d.blocked + d.investigating);
  const max = Math.max(80, ...values);
  const step = plotW / data.length;
  let svg = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Threat activity chart">`;
  for (let i = 0; i < 4; i++) {
    const y = top + (plotH / 3) * i;
    svg += `<line class="chart-grid" x1="${left}" y1="${y}" x2="${width - right}" y2="${y}"></line><text class="chart-label" x="0" y="${y + 3}">${Math.round(max * (3 - i) / 3)}</text>`;
  }
  data.forEach((point, index) => {
    const cx = left + step * (index + .5);
    const blockedH = point.blocked / max * plotH;
    const inspectH = point.investigating / max * plotH;
    const barW = Math.min(20, step * .32);
    const y = top + plotH - blockedH;
    svg += `<rect x="${cx - barW / 2}" y="${y}" width="${barW}" height="${blockedH}" rx="3" fill="#5a82e3"><title>${point.blocked} blocked</title></rect>`;
    svg += `<rect x="${cx - barW / 2}" y="${y - inspectH}" width="${barW}" height="${inspectH}" rx="3" fill="#c5bbf0"><title>${point.investigating} investigating</title></rect>`;
    svg += `<text class="chart-label" text-anchor="middle" x="${cx}" y="${height - 5}">${escapeHTML(point.label)}</text>`;
  });
  svg += "</svg>";
  target.innerHTML = svg;
}

function renderNetworkChart(data) {
  const target = $("#network-chart");
  const width = Math.max(300, target.clientWidth || 400);
  const height = 112, left = 1, right = 5, top = 8, bottom = 19;
  const plotW = width - left - right, plotH = height - top - bottom;
  const max = Math.max(100, ...data.flatMap(item => [item.inbound, item.outbound]));
  const points = key => data.map((item, index) => {
    const x = left + index / (data.length - 1) * plotW;
    const y = top + plotH - item[key] / max * plotH;
    return [x, y];
  });
  const line = coords => coords.map((point, index) => `${index ? "L" : "M"}${point[0]},${point[1]}`).join(" ");
  const inbound = points("inbound"), outbound = points("outbound");
  const area = `${line(inbound)} L${inbound.at(-1)[0]},${top + plotH} L${inbound[0][0]},${top + plotH} Z`;
  let svg = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Inbound and outbound network traffic chart"><defs><linearGradient id="netfill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#648be5" stop-opacity=".19"/><stop offset="1" stop-color="#648be5" stop-opacity="0"/></linearGradient></defs>`;
  [0, .5, 1].forEach(r => {
    const y = top + plotH * r;
    svg += `<line class="chart-grid" x1="0" y1="${y}" x2="${width}" y2="${y}"></line>`;
  });
  svg += `<path d="${area}" fill="url(#netfill)"></path><path d="${line(inbound)}" fill="none" stroke="#5d82dc" stroke-width="2"></path><path d="${line(outbound)}" fill="none" stroke="#7fc4da" stroke-width="2"></path>`;
  data.forEach((point, index) => {
    const x = left + index / (data.length - 1) * plotW;
    svg += `<text class="chart-label" text-anchor="${index === 0 ? "start" : index === data.length - 1 ? "end" : "middle"}" x="${x}" y="${height - 2}">${escapeHTML(point.label)}</text>`;
  });
  target.innerHTML = svg + "</svg>";
}

function severityClass(severity) {
  const safe = String(severity || "low").toLowerCase();
  return ["critical", "high", "medium", "low"].includes(safe) ? safe : "low";
}

function alertTableRows(alerts) {
  const query = ($("#global-search").value || "").trim().toLowerCase();
  const defaultSeverity = state.preferences.defaultSeverity;
  const filtered = alerts.filter(alert => !state.acknowledged.has(alert.id))
    .filter(alert => defaultSeverity === "all" || (defaultSeverity === "high" ? ["critical", "high"].includes(alert.severity) : alert.severity === defaultSeverity))
    .filter(alert => !query || Object.values(alert).join(" ").toLowerCase().includes(query));
  if (!filtered.length) return `<tr><td colspan="5" class="empty-table">${query ? "No alerts match your search." : "All alerts have been acknowledged."}</td></tr>`;
  return filtered.map(alert => `<tr>
    <td>${escapeHTML(alert.title)}<div class="finding-meta">${escapeHTML(alert.id)} · ${escapeHTML(alert.category)}</div></td>
    <td><span class="severity-chip ${severityClass(alert.severity)}-chip">${escapeHTML(alert.severity)}</span></td>
    <td>${escapeHTML(alert.source_ip)}</td><td>${escapeHTML(alert.time)}</td>
    <td><button class="row-action" data-ack="${escapeHTML(alert.id)}" title="Acknowledge alert" aria-label="Acknowledge ${escapeHTML(alert.id)}">✓</button></td></tr>`).join("");
}

function renderDashboard(dashboard) {
  state.dashboard = dashboard;
  const overview = dashboard.overview;
  $("#metric-risk").textContent = overview.risk_score;
  $("#metric-risk-change").textContent = `${overview.risk_change <= 0 ? "↓" : "↑"} ${Math.abs(overview.risk_change)}%`;
  $("#metric-risk-meter").style.width = `${Math.max(0, Math.min(100, Number(overview.risk_score)))}%`;
  $("#metric-blocked").textContent = Number(overview.threats_blocked).toLocaleString();
  $("#metric-blocked-change").textContent = `${overview.threats_change < 0 ? "↓" : "↑"} ${Math.abs(overview.threats_change)}%`;
  $("#metric-alerts").textContent = overview.active_alerts;
  $("#metric-alerts-change").textContent = `${overview.alerts_change < 0 ? "↓" : "↑"} ${Math.abs(overview.alerts_change)}`;
  $("#metric-endpoints").innerHTML = `${Number(overview.protected_endpoints).toFixed(1)}<span class="unit">%</span>`;
  $("#metric-endpoints-change").textContent = `${overview.endpoint_change < 0 ? "↓" : "↑"} ${Math.abs(overview.endpoint_change)}%`;
  $("#metric-endpoints-meter").style.width = `${Math.max(0, Math.min(100, Number(overview.protected_endpoints)))}%`;
  $("#metric-endpoints-note").textContent = `${Math.round(overview.protected_endpoints * 10)} of 1,000 devices protected`;
  const levels = ["critical", "high", "medium", "low"];
  const colors = { critical: "#e56b73", high: "#f1aa4f", medium: "#7697ed", low: "#53bd9b" };
  const total = levels.reduce((sum, level) => sum + Number(dashboard.severity[level] || 0), 0);
  let angle = 0;
  const stops = levels.map(level => {
    const start = angle;
    angle += total ? Number(dashboard.severity[level] || 0) / total * 360 : 0;
    $(`[data-severity-count="${level}"]`).textContent = dashboard.severity[level] || 0;
    return `${colors[level]} ${start}deg ${angle}deg`;
  });
  $("#severity-total").textContent = total;
  $(".donut").style.background = `conic-gradient(${stops.join(",")})`;
  $(".alerts-panel").classList.toggle("compact", state.preferences.compact);
  $("#alert-rows").innerHTML = alertTableRows(dashboard.alerts);
  $("#report-rows").innerHTML = dashboard.alerts.map(alert => `<tr>
    <td>${escapeHTML(alert.id)}</td><td>${escapeHTML(alert.title)}<div class="finding-meta">${escapeHTML(alert.detail)}</div></td>
    <td><span class="severity-chip ${severityClass(alert.severity)}-chip">${escapeHTML(alert.severity)}</span></td>
    <td>${escapeHTML(alert.category)}</td><td>${escapeHTML(alert.time)}</td></tr>`).join("");
  $("#login-list").innerHTML = dashboard.logins.map(login => `<div class="login-row">
    <div class="login-user"><span class="tiny-avatar">${escapeHTML(login.user.slice(0, 2).toUpperCase())}</span>${escapeHTML(login.user)}</div>
    <span class="login-location">${escapeHTML(login.location)}</span><span class="login-time">${escapeHTML(login.time)}</span>
    <span class="login-state ${escapeHTML(login.status)}">${escapeHTML(login.status)}</span></div>`).join("");
  $("#health-list").innerHTML = dashboard.health.map(item => `<div class="health-item ${item.value < 95 ? "monitoring" : ""}">
    <span>${escapeHTML(item.name)}</span><b>${escapeHTML(item.status)}</b><div class="health-track"><span style="width:${Number(item.value)}%"></span></div></div>`).join("");
  renderThreatChart(dashboard.threat_trend);
  renderNetworkChart(dashboard.network_activity);
}

function navigate(page) {
  const target = document.getElementById(`page-${page}`);
  if (!target) page = "dashboard";
  $$(".page").forEach(section => section.classList.toggle("active", section.id === `page-${page}`));
  $$(".nav-link[data-page]").forEach(link => link.classList.toggle("active", link.dataset.page === page));
  $("#crumb-title").textContent = document.getElementById(`page-${page}`).dataset.title;
  $("#sidebar").classList.remove("open");
  if (location.hash !== `#${page}`) history.replaceState(null, "", `#${page}`);
  if (page === "threat-analysis" && !state.analysis && !state.sampleLoading) analyzeSample(false);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setAnalysis(result) {
  state.analysis = result;
  state.reviewedFindings.clear();
  const counts = result.severity_counts || {};
  $("#analysis-metrics").innerHTML = [
    ["Records analyzed", result.scanned_records, "From uploaded security logs"],
    ["Critical findings", counts.critical || 0, "Immediate review recommended"],
    ["High priority", counts.high || 0, "Investigate the source and account"],
    ["Events flagged", result.findings_count, "Matched explainable rules"]
  ].map(([label, value, note]) => `<article class="metric-card"><div class="metric-label">${escapeHTML(label)}</div><div class="metric-main"><strong>${escapeHTML(value)}</strong></div><div class="metric-foot"><span class="muted">${escapeHTML(note)}</span></div></article>`).join("");
  $("#analysis-summary").textContent = `${result.summary} · Source: ${result.filename}`;
  renderFindings();
  if (result.findings?.length) $("#chat-messages").innerHTML = `<div class="chat-bubble assistant-bubble">Analysis complete. I found ${result.findings_count} event(s) to review. Ask me to explain the severity or suggest defensive next steps.</div>`;
}

function renderFindings() {
  if (!state.analysis) return;
  const filter = $("#severity-filter").value;
  const findings = state.analysis.findings.filter(item => !state.reviewedFindings.has(item.id) && (filter === "all" || item.severity === filter));
  const target = $("#finding-list");
  target.className = findings.length ? "finding-list" : "finding-list empty-state";
  if (!findings.length) {
    target.innerHTML = `<span class="empty-icon">✓</span><strong>${state.analysis.findings_count ? "No findings at this severity" : "No suspicious events identified"}</strong><p>${state.analysis.findings_count ? "Try another severity filter." : "The uploaded records did not match the built-in rules. Keep monitoring."}</p>`;
    return;
  }
  target.innerHTML = findings.map(item => `<article class="finding-card">
    <span class="severity-chip ${severityClass(item.severity)}-chip">${escapeHTML(item.severity)}</span>
    <div class="finding-body"><div class="finding-title">${escapeHTML(item.title)}</div>
      <div class="finding-meta">${escapeHTML(item.source_ip)} · ${escapeHTML(item.user)} · ${escapeHTML(item.timestamp)}</div>
      <div class="finding-reason"><strong>Why it was flagged:</strong> ${escapeHTML(item.reason)}</div>
      <div class="finding-action"><strong>Recommended action:</strong> ${escapeHTML(item.recommendation)}</div>
        <span class="finding-event" title="${escapeHTML(item.event)}">${escapeHTML(item.event)}</span>
      </div><button class="finding-toggle" data-finding="${escapeHTML(item.id)}" title="Mark finding reviewed" aria-label="Mark finding reviewed">✓</button></article>`).join("");
}

async function analyzeSample(showNotice = true) {
  state.sampleLoading = true;
  const buttons = [$("#run-scan"), $("#analysis-sample")].filter(Boolean);
  buttons.forEach(button => { button.disabled = true; button.dataset.original = button.innerHTML; button.innerHTML = "<span>⟳</span> Analyzing…"; });
  try {
    const result = await api("/api/analyze/sample", { method: "POST" });
    setAnalysis(result);
    if (showNotice) toast("Sample security activity analyzed.");
  } catch (error) { toast(error.message, true); }
  finally {
    state.sampleLoading = false;
    buttons.forEach(button => { button.disabled = false; if (button.dataset.original) button.innerHTML = button.dataset.original; });
  }
}

function showUploadResults(result) {
  const target = $("#log-results");
  target.hidden = false;
  target.innerHTML = `<div class="panel"><div class="panel-heading"><div><h2>Analysis results</h2><p>${escapeHTML(result.summary)}</p></div><span class="healthy-pill"><i></i> Complete</span></div><div id="upload-findings" class="finding-list"></div></div>`;
  setAnalysis(result);
  $("#upload-findings").innerHTML = result.findings.length ? result.findings.map(item => `<article class="finding-card">
    <span class="severity-chip ${severityClass(item.severity)}-chip">${escapeHTML(item.severity)}</span><div class="finding-body">
      <div class="finding-title">${escapeHTML(item.title)}</div><div class="finding-meta">${escapeHTML(item.source_ip)} · ${escapeHTML(item.user)} · ${escapeHTML(item.timestamp)}</div>
      <div class="finding-reason"><strong>Why it was flagged:</strong> ${escapeHTML(item.reason)}</div>
      <div class="finding-action"><strong>Recommended action:</strong> ${escapeHTML(item.recommendation)}</div>
      <span class="finding-event">${escapeHTML(item.event)}</span></div></article>`).join("") : `<div class="empty-state"><span class="empty-icon">✓</span><strong>No suspicious events identified</strong><p>Keep monitoring and validate log coverage.</p></div>`;
  navigate("log-analyzer");
  $("#log-results").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function analyzeFile(file) {
  if (!file) return;
  const progress = $("#upload-progress");
  progress.hidden = false;
  $("#upload-status").textContent = `Analyzing ${file.name}…`;
  $("#upload-percent").textContent = "25%";
  $("#upload-progress-bar").style.width = "25%";
  const data = new FormData();
  data.append("file", file);
  try {
    $("#upload-percent").textContent = "70%";
    $("#upload-progress-bar").style.width = "70%";
    const result = await api("/api/analyze", { method: "POST", body: data });
    $("#upload-status").textContent = "Analysis complete";
    $("#upload-percent").textContent = "100%";
    $("#upload-progress-bar").style.width = "100%";
    showUploadResults(result);
    toast(`${file.name}: ${result.findings_count} finding(s) identified.`);
  } catch (error) {
    $("#upload-status").textContent = "Analysis could not be completed";
    $("#upload-percent").textContent = "—";
    toast(error.message, true);
  } finally {
    setTimeout(() => { progress.hidden = true; }, 1200);
    $("#file-input").value = "";
  }
}

function addChatMessage(text, kind) {
  const el = document.createElement("div");
  el.className = `chat-bubble ${kind === "user" ? "user-bubble" : "assistant-bubble"}`;
  el.textContent = text;
  $("#chat-messages").append(el);
  el.scrollIntoView({ block: "nearest", behavior: "smooth" });
  return el;
}

async function sendChat(event) {
  event.preventDefault();
  const input = $("#chat-input");
  const question = input.value.trim();
  if (!question) return;
  input.value = "";
  addChatMessage(question, "user");
  const pending = addChatMessage("Thinking through the findings…", "assistant");
  $("#chat-form button").disabled = true;
  try {
    const response = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question, findings: state.analysis?.findings || [] })
    });
    pending.textContent = response.answer;
    if (response.notice) {
      const notice = document.createElement("small");
      notice.className = "chat-notice";
      notice.textContent = response.notice;
      pending.append(notice);
    }
  } catch (error) { pending.textContent = error.message; }
  finally { $("#chat-form button").disabled = false; }
}

async function loadHealth() {
  try {
    const health = await api("/api/health");
    const status = $("#ai-config-status"), value = $("#ai-config-value");
    status.textContent = health.ai_configured ? "Provider connected" : "Rule-based mode";
    status.classList.toggle("configured", health.ai_configured);
    value.textContent = health.ai_configured ? `AI · ${health.ai_model}` : "Built-in rules";
    $("#ai-mode-label").textContent = health.ai_configured ? `Connected · ${health.ai_model}` : "Available with rule-based guidance";
  } catch (error) {
    $("#ai-config-status").textContent = "Unavailable";
    $("#ai-config-value").textContent = "Backend unavailable";
    toast(`Could not check assistant status: ${error.message}`, true);
  }
}

function loadPreferences() {
  try {
    const saved = JSON.parse(localStorage.getItem("sentinel-preferences") || "{}");
    state.preferences = { ...state.preferences, ...saved };
  } catch {
    toast("Saved preferences could not be read. Default settings are active.", true);
  }
  $("#refresh-setting").checked = state.preferences.refresh;
  $("#compact-setting").checked = state.preferences.compact;
  $("#default-severity").value = state.preferences.defaultSeverity;
  $("#priority-notifications").checked = state.preferences.priorityNotifications;
  $("#weekly-summary").checked = state.preferences.weeklySummary;
}

function savePreferences() {
  state.preferences = {
    refresh: $("#refresh-setting").checked,
    compact: $("#compact-setting").checked,
    defaultSeverity: $("#default-severity").value,
    priorityNotifications: $("#priority-notifications").checked,
    weeklySummary: $("#weekly-summary").checked
  };
  try {
    localStorage.setItem("sentinel-preferences", JSON.stringify(state.preferences));
  } catch {
    toast("Preferences could not be saved in this browser.", true);
    return;
  }
  if (state.dashboard) {
    $(".alerts-panel").classList.toggle("compact", state.preferences.compact);
    $("#alert-rows").innerHTML = alertTableRows(state.dashboard.alerts);
  }
  clearInterval(refreshTimer);
  const saved = $("#settings-saved");
  saved.textContent = "Preferences saved in this browser.";
  saved.classList.add("saved");
  setTimeout(() => saved.classList.remove("saved"), 2500);
  toast("Your preferences have been saved.");
}

function bindEvents() {
  window.addEventListener("hashchange", () => navigate(location.hash.slice(1) || "dashboard"));
  $$("[data-page]").forEach(link => link.addEventListener("click", event => {
    event.preventDefault();
    navigate(link.dataset.page);
  }));
  $$("[data-navigate]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.navigate)));
  $("#mobile-menu").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
  $(".more-button").addEventListener("click", () => navigate("settings"));
  $("#open-assistant").addEventListener("click", () => { navigate("threat-analysis"); setTimeout(() => $("#chat-input").focus(), 200); });
  $("#notification-button").addEventListener("click", () => {
    const popover = $("#notifications-popover");
    const open = popover.hidden;
    if (open) {
      const priority = state.preferences.priorityNotifications
        ? (state.dashboard?.alerts || []).filter(alert => ["critical", "high"].includes(alert.severity)).slice(0, 3)
        : [];
      const items = priority.map(alert => `<button class="notification-item" data-notification-page="threat-analysis"><span class="severity-dot ${severityClass(alert.severity)}"></span><span><strong>${escapeHTML(alert.title)}</strong><small>${escapeHTML(alert.detail)} · ${escapeHTML(alert.time)}</small></span></button>`);
      if (state.preferences.weeklySummary) items.push(`<button class="notification-item" data-notification-page="reports"><span class="notification-report">▤</span><span><strong>Weekly security brief</strong><small>Your latest security report is ready to review.</small></span></button>`);
      popover.innerHTML = `<div class="notification-popover-head"><strong>Notifications</strong><span>${items.length} updates</span></div>${items.length ? items.join("") : `<p class="notification-empty">You’re all caught up. Enable alert or report updates in Settings to see notifications here.</p>`}`;
      popover.hidden = false;
      $("#notification-button").setAttribute("aria-expanded", "true");
      popover.querySelectorAll("[data-notification-page]").forEach(item => item.addEventListener("click", () => {
        popover.hidden = true;
        $("#notification-button").setAttribute("aria-expanded", "false");
        navigate(item.dataset.notificationPage);
      }));
    } else {
      popover.hidden = true;
      $("#notification-button").setAttribute("aria-expanded", "false");
    }
  });
  document.addEventListener("click", event => {
    if (!event.target.closest(".notification-wrap")) {
      $("#notifications-popover").hidden = true;
      $("#notification-button").setAttribute("aria-expanded", "false");
    }
  });
  $("#network-details").addEventListener("click", () => toast("Network chart shows relative inbound and outbound traffic volume across the last 24 hours."));
  $("#run-scan").addEventListener("click", () => analyzeSample());
  $("#analysis-sample").addEventListener("click", () => analyzeSample());
  $("#severity-filter").addEventListener("change", renderFindings);
  $("#global-search").addEventListener("input", () => { if (state.dashboard) $("#alert-rows").innerHTML = alertTableRows(state.dashboard.alerts); });
  $("#alert-rows").addEventListener("click", event => {
    const button = event.target.closest("[data-ack]");
    if (!button) return;
    state.acknowledged.add(button.dataset.ack);
    $("#alert-rows").innerHTML = alertTableRows(state.dashboard.alerts);
    toast(`${button.dataset.ack} acknowledged.`);
  });
  $("#finding-list").addEventListener("click", event => {
    const button = event.target.closest("[data-finding]");
    if (!button) return;
    state.reviewedFindings.add(button.dataset.finding);
    renderFindings();
    toast("Finding marked as reviewed.");
  });
  $("#browse-files").addEventListener("click", () => $("#file-input").click());
  $("#file-input").addEventListener("change", event => analyzeFile(event.target.files[0]));
  const zone = $("#upload-zone");
  zone.addEventListener("dragover", event => { event.preventDefault(); zone.classList.add("dragover"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));
  zone.addEventListener("drop", event => {
    event.preventDefault(); zone.classList.remove("dragover");
    const file = event.dataTransfer.files[0];
    if (file) analyzeFile(file);
  });
  $("#chat-form").addEventListener("submit", sendChat);
  $("#save-settings").addEventListener("click", savePreferences);
  if (state.preferences.refresh) {
    refreshTimer = setInterval(async () => {
      try { renderDashboard(await api("/api/dashboard")); }
      catch (error) { toast(`Dashboard refresh failed: ${error.message}`, true); }
    }, 60_000);
  }
  $("#trend-range").addEventListener("change", event => {
    const trend = state.dashboard.threat_trend;
    if (event.target.value === "Last 30 days") {
      const extended = Array.from({ length: 30 }, (_, index) => {
        const source = trend[index % trend.length];
        return { ...source, label: `${index + 1}` };
      });
      renderThreatChart(extended);
    } else renderThreatChart(trend);
  });
  $$(".settings-nav a").forEach(link => link.addEventListener("click", event => {
    event.preventDefault();
    $$(".settings-nav a").forEach(item => item.classList.remove("selected"));
    link.classList.add("selected");
    document.querySelector(link.getAttribute("href"))?.scrollIntoView({ behavior: "smooth", block: "start" });
  }));
  $(".banner-close").addEventListener("click", () => $(".banner").remove());
  document.addEventListener("keydown", event => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault(); $("#global-search").focus();
    }
    if (event.key === "Escape") $("#sidebar").classList.remove("open");
  });
  window.addEventListener("resize", () => {
    if (state.dashboard) { renderThreatChart(state.dashboard.threat_trend); renderNetworkChart(state.dashboard.network_activity); }
  });
}

async function init() {
  bindEvents();
  loadPreferences();
  if (state.preferences.refresh) {
    refreshTimer = setInterval(async () => {
      try { renderDashboard(await api("/api/dashboard")); }
      catch (error) { toast(`Dashboard refresh failed: ${error.message}`, true); }
    }, 60_000);
  }
  const initialPage = location.hash.slice(1) || "dashboard";
  navigate(initialPage);
  try { renderDashboard(await api("/api/dashboard")); }
  catch (error) { toast(`Dashboard could not load: ${error.message}`, true); }
  loadHealth();
}

document.addEventListener("DOMContentLoaded", init);
