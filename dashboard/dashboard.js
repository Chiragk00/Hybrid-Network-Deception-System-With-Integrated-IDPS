function deepClone(value) {
 return JSON.parse(JSON.stringify(value));
 }

 function parseJsonText(value, fallback) {
 try {
 return JSON.parse(value);
 } catch (error) {
 return fallback;
 }
 }

 function normalizeNumber(value) {
 const parsed = Number(value);
 return Number.isFinite(parsed) ? parsed : 0;
 }

 function textOrDash(value) {
 if (value === null || value === undefined || value === "") {
 return "-";
 }
 return String(value);
 }

 function formatLogTime(value) {
 const text = textOrDash(value).trim();
 if (text === "-") {
 return text;
 }

 return text
 .replace("T", " ")
 .replace(/(Z|[+-]\d{2}:?\d{2})$/, "")
 .replace(/\.\d+$/, "")
 .trim() || "-";
 }

 function formatCount(value) {
 return normalizeNumber(value).toLocaleString();
 }

 function formatSignedCount(value) {
 const normalized = normalizeNumber(value);
 if (!normalized) {
 return "0";
 }
 const absolute = Math.abs(normalized).toLocaleString();
 return normalized > 0 ? `+${absolute}` : `-${absolute}`;
 }

 function setText(id, value) {
 const element = document.getElementById(id);
 if (element) {
 element.textContent = value;
 }
 }

 // Default dashboard shape used when the page does not receive
 // a valid JSON payload from the template.
 const emptyDashboardData = {
 summary: {
 total_alerts: 0,
 total_redirected: 0,
 total_blocked: 0,
 total_cowrie: 0,
 overall_events: 0
 },
 timeline: [],
 attackers: [],
 signatures: [],
 activity_feed: [],
 latest_alerts: [],
 redirected: [],
 blocked: [],
 latest_cowrie: [],
 cowrie_diagnostics: {
 unique_source_ips: 0,
 duplicate_groups: 0,
 duplicate_rows: 0,
 ignored_empty_rows: 0
 }
 };

// Read and normalize the JSON payload that Flask embeds into the page.
function loadDashboardData() {
 const source = document.getElementById("dashboardDataJson");
 if (!source) {
 return deepClone(emptyDashboardData);
 }

 const raw = (source.textContent || "").trim();
 const unresolvedTemplateMarker = "{".repeat(2);
 if (!raw || raw.includes(unresolvedTemplateMarker)) {
 return deepClone(emptyDashboardData);
 }

 const parsed = parseJsonText(raw, null);
 if (!parsed || typeof parsed !== "object") {
 return deepClone(emptyDashboardData);
 }

 return parsed;
 }

const dashboardData = loadDashboardData();
const trendChart = document.getElementById("alertTrendChart");
let trendData = [];
 const blockedIpIntelCache = new Map();
 let activeBlockedIntelRow = null;
 // This keeps fast row clicks from showing stale VirusTotal data.
 // Only the latest request is allowed to update the panel.
 let blockedIntelRequestToken = 0;
 const reportKeys = {
 suricata: ["id", "timestamp", "src_ip", "dest_ip", "signature"],
 redirected: ["id", "ip", "reason", "sid", "attack_count", "action_time", "status"],
 blocked: ["id", "ip", "reason", "sid", "attack_count", "action_time", "status"],
 cowrie: ["id", "timestamp", "src_ip", "username", "password", "command"]
 };

 function normalizeRecord(item, keys) {
 const normalized = {};

 if (Array.isArray(item)) {
 keys.forEach((key, index) => {
 normalized[key] = index < item.length ? item[index] : "";
 });
 return normalized;
 }

 if (item && typeof item === "object") {
 keys.forEach(key => {
 normalized[key] = item[key] ?? "";
 });
 return normalized;
 }

 keys.forEach(key => {
 normalized[key] = "";
 });
 return normalized;
 }

 function normalizeRecordList(items, keys) {
 if (!Array.isArray(items)) {
 return [];
 }

 return items.map(item => normalizeRecord(item, keys));
 }

 function normalizeSummaryPayload(source) {
 const summary = source && typeof source.summary === "object" ? source.summary : {};
 return {
 total_alerts: summary.total_alerts ?? source.total_alerts ?? 0,
 total_redirected: summary.total_redirected ?? source.total_redirected ?? 0,
 total_blocked: summary.total_blocked ?? source.total_blocked ?? 0,
 total_cowrie: summary.total_cowrie ?? source.total_cowrie ?? 0,
 overall_events: summary.overall_events ?? source.overall_events ?? 0
 };
 }

 function normalizeSimpleList(items, defaults) {
 if (!Array.isArray(items)) {
 return [];
 }

 return items.map(item => {
 if (!item || typeof item !== "object" || Array.isArray(item)) {
 return { ...defaults };
 }

 return Object.keys(defaults).reduce((output, key) => {
 output[key] = item[key] ?? defaults[key];
 return output;
 }, {});
 });
 }

 function normalizeSimpleObject(item, defaults) {
 if (!item || typeof item !== "object" || Array.isArray(item)) {
 return { ...defaults };
 }

 return Object.keys(defaults).reduce((output, key) => {
 output[key] = item[key] ?? defaults[key];
 return output;
 }, {});
 }

 function normalizeDashboardPayload(data) {
 const source = data && typeof data === "object" ? data : {};
 return {
 summary: normalizeSummaryPayload(source),
 timeline: normalizeSimpleList(source.timeline, { label: "", count: 0, height: 0 }),
 attackers: normalizeSimpleList(source.attackers, { label: "", count: 0, width: 0 }),
 signatures: normalizeSimpleList(source.signatures, { label: "", count: 0, width: 0 }),
 activity_feed: normalizeSimpleList(source.activity_feed, { time: "", title: "", detail: "", level: "alert" }),
 latest_alerts: normalizeRecordList(source.latest_alerts, reportKeys.suricata),
 redirected: normalizeRecordList(source.redirected, reportKeys.redirected),
 blocked: normalizeRecordList(source.blocked, reportKeys.blocked),
 latest_cowrie: normalizeRecordList(source.latest_cowrie, reportKeys.cowrie),
 cowrie_diagnostics: normalizeSimpleObject(source.cowrie_diagnostics, {
 unique_source_ips: 0,
 duplicate_groups: 0,
 duplicate_rows: 0,
 ignored_empty_rows: 0
 })
 };
 }

 // Navigation helpers for switching tabs and scrolling to sections.
 function showTab(tabId) {
 const tabs = document.querySelectorAll(".tab-content");
 const buttons = document.querySelectorAll(".tab-btn");
 const activeTab = document.getElementById(tabId);
 const activeButton = document.getElementById("btn-" + tabId);

 if (!activeTab || !activeButton) {
 return;
 }

 tabs.forEach(tab => tab.classList.remove("active"));
 buttons.forEach(button => button.classList.remove("active"));

 activeTab.classList.add("active");
 activeButton.classList.add("active");
 }

 function filterTable(inputId, tableId) {
 const input = document.getElementById(inputId);
 const table = document.getElementById(tableId);
 if (!input || !table) {
 return;
 }

 const filter = input.value.toLowerCase();
 const rows = table.getElementsByTagName("tr");

 for (let index = 1; index < rows.length; index += 1) {
 const text = rows[index].textContent.toLowerCase();
 rows[index].style.display = text.includes(filter) ? "" : "none";
 }
 }

 function scrollToLogPanel() {
 const logPanel = document.getElementById("logPanel");
 if (logPanel) {
 logPanel.scrollIntoView({ behavior: "smooth", block: "start" });
 }
 }

 function openLogSection(tabId) {
 showTab(tabId);
 scrollToLogPanel();
 }

 function bindLogJumpCards() {
 const jumpCards = document.querySelectorAll("[data-log-target]");
 jumpCards.forEach(card => {
 card.addEventListener("click", event => {
 event.preventDefault();
 openLogSection(card.dataset.logTarget);
 });
 });
 }

 function bindSidebarLinks() {
 const sidebarLinks = document.querySelectorAll(".sidebar-link[href^='#']:not([data-log-target])");
 sidebarLinks.forEach(link => {
 link.addEventListener("click", event => {
 const target = document.querySelector(link.getAttribute("href"));
 if (!target) {
 return;
 }

 event.preventDefault();
 target.scrollIntoView({ behavior: "smooth", block: "start" });
 });
 });
 }

 // Modal and export helpers used by the topbar actions.
 function openModal(title, data) {
 document.getElementById("modalTitle").innerText = title;
 const body = document.getElementById("modalBody");
 body.innerHTML = "";

 Object.keys(data).forEach(key => {
 const keyDiv = document.createElement("div");
 keyDiv.className = "inspect-key";
 keyDiv.textContent = key;

 const valueDiv = document.createElement("div");
 valueDiv.className = "inspect-value";
 valueDiv.textContent = textOrDash(data[key]);

 body.appendChild(keyDiv);
 body.appendChild(valueDiv);
 });

 document.getElementById("inspectModal").style.display = "flex";
 }

 function closeModal() {
 document.getElementById("inspectModal").style.display = "none";
 }

 function closeExportMenu() {
 const exportMenu = document.getElementById("exportMenu");
 const exportToggle = document.getElementById("exportToggle");
 const exportPanel = document.getElementById("exportPanel");
 if (exportMenu) {
 exportMenu.classList.remove("open");
 }
 if (exportToggle) {
 exportToggle.setAttribute("aria-expanded", "false");
 }
 if (exportPanel) {
 exportPanel.hidden = true;
 }
 }

 function toggleExportMenu() {
 const exportMenu = document.getElementById("exportMenu");
 const exportToggle = document.getElementById("exportToggle");
 const exportPanel = document.getElementById("exportPanel");
 if (!exportMenu || !exportToggle || !exportPanel) {
 return;
 }

 const isOpen = exportMenu.classList.toggle("open");
 exportToggle.setAttribute("aria-expanded", String(isOpen));
 exportPanel.hidden = !isOpen;
 }

 function combineDateAndTime(dateValue, timeValue, defaultTime) {
 if (!dateValue) {
 return "";
 }
 return `${dateValue}T${timeValue || defaultTime}`;
 }

 function buildExportUrl(baseUrl) {
 const form = document.getElementById("exportForm");
 const url = new URL(baseUrl, window.location.origin);
 if (!form) {
 return url.toString();
 }

 const selectedReports = Array.from(form.querySelectorAll("input[name='reports']:checked"))
 .map(input => input.value);
 const startDate = form.querySelector("input[name='start_date']")?.value || "";
 const startTime = form.querySelector("input[name='start_time']")?.value || "00:00";
 const endDate = form.querySelector("input[name='end_date']")?.value || "";
 const endTime = form.querySelector("input[name='end_time']")?.value || "23:59";
 const startValue = combineDateAndTime(startDate, startTime, "00:00");
 const endValue = combineDateAndTime(endDate, endTime, "23:59");

 if (!selectedReports.length) {
 alert("Choose at least one report to export.");
 return "";
 }

 if (startValue && endValue && startValue > endValue) {
 alert("Choose an end date and time that is the same as or later than the start date and time.");
 return "";
 }

 selectedReports.forEach(report => {
 url.searchParams.append("reports", report);
 });

 if (startValue) {
 url.searchParams.set("start", startValue);
 }

 if (endValue) {
 url.searchParams.set("end", endValue);
 }

 return url.toString();
 }

 function bindExportButtons() {
 const exportToggle = document.getElementById("exportToggle");
 if (exportToggle) {
 exportToggle.addEventListener("click", event => {
 event.stopPropagation();
 toggleExportMenu();
 });
 }

 const buttons = document.querySelectorAll("[data-export-url]");
 buttons.forEach(button => {
 button.addEventListener("click", event => {
 event.preventDefault();
 const exportUrl = buildExportUrl(button.dataset.exportUrl);
 if (!exportUrl) {
 return;
 }

 closeExportMenu();
 window.location.assign(exportUrl);
 });
 });
 }

 function openLogoutModal() {
 const logoutModal = document.getElementById("logoutModal");
 if (logoutModal) {
 logoutModal.style.display = "flex";
 }
 }

 function closeLogoutModal() {
 const logoutModal = document.getElementById("logoutModal");
 if (logoutModal) {
 logoutModal.style.display = "none";
 }
 }

 function submitLogout() {
 const logoutForm = document.getElementById("logoutForm");
 if (logoutForm) {
 logoutForm.submit();
 }
 }

 // Chart and summary rendering for the analytics panels.
 function renderAlertTrendChart() {
 const svg = document.getElementById("alertTrendChart");
 if (!svg) {
 return;
 }

 svg.innerHTML = "";
 if (!trendData.length) {
 return;
 }

 const width = 640;
 const height = 280;
 const padding = { top: 20, right: 20, bottom: 34, left: 42 };
 const plotWidth = width - padding.left - padding.right;
 const plotHeight = height - padding.top - padding.bottom;
 const counts = trendData.map(point => normalizeNumber(point.count));
 const maxCount = Math.max(...counts, 1);

 const points = trendData.map((point, index) => {
 const x = trendData.length === 1
 ? padding.left + (plotWidth / 2)
 : padding.left + (index * plotWidth / (trendData.length - 1));
 const y = padding.top + plotHeight - (normalizeNumber(point.count) / maxCount) * plotHeight;
 return { x, y, count: normalizeNumber(point.count) };
 });

 const linePath = points.map((point, index) => `${index === 0 ? "M" : "L"} ${point.x} ${point.y}`).join(" ");
 const areaPath = `${linePath} L ${points[points.length - 1].x} ${padding.top + plotHeight} L ${points[0].x} ${padding.top + plotHeight} Z`;
 const gridValues = [...new Set([maxCount, Math.round(maxCount * 0.66), Math.round(maxCount * 0.33), 0])].sort((a, b) => b - a);
 const gridMarkup = gridValues.map(value => {
 const y = padding.top + plotHeight - (value / maxCount) * plotHeight;
 return `
 <line class="trend-grid-line" x1="${padding.left}" y1="${y}" x2="${width - padding.right}" y2="${y}"></line>
 <text class="trend-grid-label" x="${padding.left - 10}" y="${y + 4}" text-anchor="end">${value}</text>
 `;
 }).join("");

 const pointMarkup = points.map(point => `
 <circle class="trend-point" cx="${point.x}" cy="${point.y}" r="5"></circle>
 <text class="trend-point-count" x="${point.x}" y="${point.y - 12}" text-anchor="middle">${point.count}</text>
 `).join("");

 svg.innerHTML = `
 <defs>
 <linearGradient id="trendAreaFill" x1="0" y1="0" x2="0" y2="1">
 <stop offset="0%" stop-color="#93c5fd" stop-opacity="0.55"></stop>
 <stop offset="100%" stop-color="#dbeafe" stop-opacity="0.1"></stop>
 </linearGradient>
 </defs>
 ${gridMarkup}
 <path class="trend-area" d="${areaPath}"></path>
 <path class="trend-line" d="${linePath}"></path>
 ${pointMarkup}
 `;
 }

 function renderDistributionDonut() {
 const donut = document.getElementById("eventDistributionChart");
 if (!donut) {
 return;
 }

 const values = (donut.dataset.values || "")
 .split(",")
 .map(value => normalizeNumber(value.trim()));
 const colors = (donut.dataset.colors || "").split(",");
 const total = values.reduce((sum, value) => sum + value, 0);

 if (!total) {
 donut.style.background = "conic-gradient(#e2e8f0 0deg 360deg)";
 return;
 }

 let currentAngle = 0;
 const segments = values.map((value, index) => {
 const start = currentAngle;
 currentAngle += (value / total) * 360;
 return `${colors[index]} ${start}deg ${currentAngle}deg`;
 });

 donut.style.background = `conic-gradient(${segments.join(", ")})`;
 }

 function percentageText(value, total) {
 if (!total) {
 return "0% of all events";
 }
 const percentage = (value / total) * 100;
 if (!percentage) {
 return "0% of all events";
 }
 if (percentage < 0.1) {
 return "<0.1% of all events";
 }
 const displayValue = Number.isInteger(percentage)
 ? String(percentage)
 : percentage.toFixed(1);
 return `${displayValue}% of all events`;
 }

 function renderSummary(summary) {
 const normalized = {
 total_alerts: normalizeNumber(summary.total_alerts),
 total_redirected: normalizeNumber(summary.total_redirected),
 total_blocked: normalizeNumber(summary.total_blocked),
 total_cowrie: normalizeNumber(summary.total_cowrie)
 };

 normalized.overall_events = normalizeNumber(summary.overall_events)
 || normalized.total_alerts
 + normalized.total_redirected
 + normalized.total_blocked
 + normalized.total_cowrie;

 setText("totalAlertsValue", formatCount(normalized.total_alerts));
 setText("totalRedirectedValue", formatCount(normalized.total_redirected));
 setText("totalBlockedValue", formatCount(normalized.total_blocked));
 setText("totalCowrieValue", formatCount(normalized.total_cowrie));
 setText("overallEventsValue", formatCount(normalized.overall_events));
 setText("overallEventsDonut", formatCount(normalized.overall_events));
 setText("suricataCount", formatCount(normalized.total_alerts));
 setText("redirectCount", formatCount(normalized.total_redirected));
 setText("blockCount", formatCount(normalized.total_blocked));
 setText("cowrieCount", formatCount(normalized.total_cowrie));
 setText("suricataPercent", percentageText(normalized.total_alerts, normalized.overall_events));
 setText("redirectPercent", percentageText(normalized.total_redirected, normalized.overall_events));
 setText("blockPercent", percentageText(normalized.total_blocked, normalized.overall_events));
 setText("cowriePercent", percentageText(normalized.total_cowrie, normalized.overall_events));

 const donut = document.getElementById("eventDistributionChart");
 if (donut) {
 donut.dataset.values = [
 normalized.total_alerts,
 normalized.total_redirected,
 normalized.total_blocked,
 normalized.total_cowrie
 ].join(",");
 }

 renderDistributionDonut();
 }

function renderCowrieDiagnostics(diagnostics) {
 const source = diagnostics || {};
 setText("cowrieUniqueIpsValue", formatCount(source.unique_source_ips));
 setText("cowrieDuplicateGroupsValue", formatCount(source.duplicate_groups));
 setText("cowrieDuplicateRowsValue", formatCount(source.duplicate_rows));
 setText("cowrieIgnoredRowsValue", formatCount(source.ignored_empty_rows));
 }

 function renderTimeline(timeline) {
 const shell = document.getElementById("trendShell");
 const labels = document.getElementById("trendLabels");
 const empty = document.getElementById("timelineEmpty");

 trendData = Array.isArray(timeline)
 ? timeline.map(point => ({
 label: textOrDash(point.label),
 count: normalizeNumber(point.count)
 }))
 : [];

 if (!shell || !labels || !empty) {
 return;
 }

 labels.innerHTML = "";

 if (!trendData.length) {
 shell.hidden = true;
 empty.style.display = "block";
 renderAlertTrendChart();
 return;
 }

 trendData.forEach(point => {
 const label = document.createElement("span");
 label.textContent = point.label;
 labels.appendChild(label);
 });

 shell.hidden = false;
 empty.style.display = "none";
 renderAlertTrendChart();
 }

 // Feed, status, and helper functions for the blocked IP intel panel.
 function createEmptyMessage(message) {
 const element = document.createElement("p");
 element.className = "panel-sub";
 element.textContent = message;
 return element;
 }

 function renderBarList(containerId, items, fillClass, emptyMessage) {
 const container = document.getElementById(containerId);
 if (!container) {
 return;
 }

 container.innerHTML = "";
 const rows = Array.isArray(items) ? items : [];

 if (!rows.length) {
 container.appendChild(createEmptyMessage(emptyMessage));
 return;
 }

 const maxCount = Math.max(...rows.map(item => normalizeNumber(item.count)), 1);

 rows.forEach(item => {
 const row = document.createElement("div");
 row.className = "bar-row";

 const label = document.createElement("div");
 label.className = "bar-label";

 const labelText = document.createElement("span");
 labelText.textContent = textOrDash(item.label);

 const countText = document.createElement("span");
 countText.textContent = formatCount(item.count);

 label.appendChild(labelText);
 label.appendChild(countText);

 const background = document.createElement("div");
 background.className = "bar-bg";

 const fill = document.createElement("div");
 fill.className = fillClass;
 const width = item.width !== undefined
 ? normalizeNumber(item.width)
 : Math.round((normalizeNumber(item.count) / maxCount) * 100);
 fill.style.width = `${Math.min(width, 100)}%`;

 background.appendChild(fill);
 row.appendChild(label);
 row.appendChild(background);
 container.appendChild(row);
 });
 }

 function badgeClass(level) {
 if (level === "redirect") {
 return "badge-redirect";
 }
 if (level === "block") {
 return "badge-block";
 }
 return "badge-alert";
 }

 function badgeText(level) {
 if (level === "redirect") {
 return "Redirect";
 }
 if (level === "block") {
 return "Block";
 }
 return "Alert";
 }

 function renderActivityFeed(items) {
 const container = document.getElementById("activityFeedList");
 if (!container) {
 return;
 }

 container.innerHTML = "";
 const rows = Array.isArray(items) ? items : [];

 if (!rows.length) {
 container.appendChild(createEmptyMessage("No recent activity available."));
 return;
 }

 rows.forEach(item => {
 const wrapper = document.createElement("div");
 wrapper.className = "activity-item";

 const top = document.createElement("div");
 top.className = "activity-top";

 const title = document.createElement("div");
 title.className = "activity-title";
 title.textContent = textOrDash(item.title);

 const badge = document.createElement("span");
 badge.className = `badge ${badgeClass(item.level)}`;
 badge.textContent = badgeText(item.level);
 title.appendChild(document.createTextNode(" "));
 title.appendChild(badge);

 const time = document.createElement("div");
 time.className = "activity-time";
 time.textContent = formatLogTime(item.time);

 const detail = document.createElement("div");
 detail.className = "activity-detail";
 detail.textContent = textOrDash(item.detail);

 top.appendChild(title);
 top.appendChild(time);
 wrapper.appendChild(top);
 wrapper.appendChild(detail);
 container.appendChild(wrapper);
 });
 }

 function setBlockedIntelStatus(label, tone) {
 const chip = document.getElementById("blockedIntelStatus");
 if (!chip) {
 return;
 }

 chip.textContent = textOrDash(label);
 chip.className = "intel-chip";
 if (tone) {
 chip.classList.add(tone);
 }
 }

 function setBlockedIntelHint(message) {
 const hint = document.getElementById("blockedIntelHint");
 if (hint) {
 hint.textContent = textOrDash(message);
 }
 }

 function clearSelectedBlockedIntelRow() {
 if (activeBlockedIntelRow) {
 activeBlockedIntelRow.classList.remove("active-selection");
 }
 activeBlockedIntelRow = null;
 }

 function setSelectedBlockedIntelRow(row) {
 clearSelectedBlockedIntelRow();
 if (!row) {
 return;
 }

 activeBlockedIntelRow = row;
 activeBlockedIntelRow.classList.add("active-selection");
 }

 function createIntelSection(title) {
 const section = document.createElement("section");
 section.className = "intel-section";

 const heading = document.createElement("h4");
 heading.className = "intel-section-title";
 heading.textContent = title;

 section.appendChild(heading);
 return section;
 }

 function appendIntelField(container, label, value) {
 const field = document.createElement("div");
 field.className = "intel-field";

 const labelEl = document.createElement("span");
 labelEl.className = "intel-field-label";
 labelEl.textContent = textOrDash(label);

 const valueEl = document.createElement("strong");
 valueEl.className = "intel-field-value";
 valueEl.textContent = textOrDash(value);

 field.appendChild(labelEl);
 field.appendChild(valueEl);
 container.appendChild(field);
 }

 function appendIntelMetric(container, label, value) {
 const field = document.createElement("div");
 field.className = "intel-metric";

 const labelEl = document.createElement("span");
 labelEl.className = "intel-metric-label";
 labelEl.textContent = textOrDash(label);

 const valueEl = document.createElement("strong");
 valueEl.className = "intel-metric-value";
 valueEl.textContent = textOrDash(value);

 field.appendChild(labelEl);
 field.appendChild(valueEl);
 container.appendChild(field);
 }

// Build the record and enrichment sections shown in the intel panel.
function buildBlockedRecordSection(record) {
 const section = createIntelSection("Local Dashboard Record");
 const grid = document.createElement("div");
 grid.className = "intel-field-grid";

 [
 ["Time", formatLogTime(record.action_time)],
 ["Source IP", record.ip],
 ["Reason", record.reason],
 ["SID", record.sid],
 ["Status", record.status],
 ["Attack Count", record.attack_count],
 ["Record ID", record.id]
 ].forEach(([label, value]) => appendIntelField(grid, label, value));

 section.appendChild(grid);
 return section;
 }

 function buildBlockedIntelSummarySection(details) {
 const section = createIntelSection("VirusTotal External Threat Intelligence");
 const grid = document.createElement("div");
 grid.className = "intel-metric-grid";

 appendIntelMetric(grid, "Reputation", formatSignedCount(details.reputation));
 appendIntelMetric(grid, "Malicious", formatCount(details.stats?.malicious));
 appendIntelMetric(grid, "Suspicious", formatCount(details.stats?.suspicious));
 appendIntelMetric(grid, "Harmless", formatCount(details.stats?.harmless));
 appendIntelMetric(grid, "Undetected", formatCount(details.stats?.undetected));
 appendIntelMetric(grid, "Malicious Votes", formatCount(details.votes?.malicious));

 section.appendChild(grid);
 return section;
 }

 function buildBlockedIntelNetworkSection(details) {
 const section = createIntelSection("Network Context");
 const grid = document.createElement("div");
 grid.className = "intel-field-grid";

 [
 ["ASN", details.asn],
 ["AS Owner", details.as_owner],
 ["Country", details.country],
 ["Continent", details.continent],
 ["Network", details.network],
 ["Registry", details.regional_internet_registry],
 ["Last Analysis", details.last_analysis_date],
 ["Last Modified", details.last_modification_date]
 ].forEach(([label, value]) => appendIntelField(grid, label, value));

 section.appendChild(grid);
 return section;
 }

 function buildBlockedIntelTagSection(tags) {
 const cleanTags = Array.isArray(tags) ? tags.filter(tag => textOrDash(tag) !== "-") : [];
 if (!cleanTags.length) {
 return null;
 }

 const section = createIntelSection("Tags");
 const list = document.createElement("div");
 list.className = "intel-tag-list";

 cleanTags.forEach(tag => {
 const pill = document.createElement("span");
 pill.className = "intel-tag";
 pill.textContent = textOrDash(tag);
 list.appendChild(pill);
 });

 section.appendChild(list);
 return section;
 }

 function buildBlockedIntelDetectionSection(detections) {
 const rows = Array.isArray(detections) ? detections : [];
 if (!rows.length) {
 return null;
 }

 const section = createIntelSection("Engine Findings");
 const list = document.createElement("div");
 list.className = "intel-detection-list";

 rows.forEach(item => {
 const detection = document.createElement("div");
 detection.className = "intel-detection-item";

 const top = document.createElement("div");
 top.className = "intel-detection-top";

 const engine = document.createElement("div");
 engine.className = "intel-engine";
 engine.textContent = textOrDash(item.engine_name);

 const category = document.createElement("span");
 const categoryText = textOrDash(item.category).toLowerCase();
 category.className = `intel-category ${categoryText}`;
 category.textContent = categoryText;

 const result = document.createElement("div");
 result.className = "intel-result";
 result.textContent = textOrDash(item.result);

 top.appendChild(engine);
 top.appendChild(category);
 detection.appendChild(top);
 detection.appendChild(result);
 list.appendChild(detection);
 });

 section.appendChild(list);
 return section;
 }

// Render the main panel states: waiting, loading, local-only, error, and loaded.
function renderBlockedIntelEmpty(message, hintMessage) {
 const container = document.getElementById("blockedIntelContent");
 if (!container) {
 return;
 }

 container.innerHTML = "";
 const note = document.createElement("p");
 note.className = "intel-empty";
 note.textContent = textOrDash(message);
 container.appendChild(note);
 setBlockedIntelStatus("Waiting", "");
 setBlockedIntelHint(
 hintMessage
 || "This panel shows what your system already knows about the block event and what VirusTotal can add for public internet IPs."
 );
 }

 function renderBlockedIntelLoading(record) {
 const container = document.getElementById("blockedIntelContent");
 if (!container) {
 return;
 }

 container.innerHTML = "";
 container.appendChild(buildBlockedRecordSection(record));

 const message = document.createElement("p");
 message.className = "intel-message";
 message.textContent = "Looking up the selected IP on VirusTotal. This runs server-side so the API key stays out of the browser.";
 container.appendChild(message);

 setBlockedIntelStatus("Loading", "loading");
 setBlockedIntelHint(`Fetching VirusTotal context for ${textOrDash(record.ip)}.`);
 }

function renderBlockedIntelError(record, message) {
 const container = document.getElementById("blockedIntelContent");
 if (!container) {
 return;
 }

 container.innerHTML = "";
 if (record) {
 container.appendChild(buildBlockedRecordSection(record));
 }

 const errorNote = document.createElement("p");
 errorNote.className = "intel-message error";
 errorNote.textContent = textOrDash(message, "VirusTotal lookup failed.");
 container.appendChild(errorNote);

 setBlockedIntelStatus("Unavailable", "error");
 setBlockedIntelHint("The blocked record is still available, but VirusTotal details could not be loaded right now.");
 }

 function renderBlockedIntelInfo(record, message, hintMessage, statusLabel) {
 const container = document.getElementById("blockedIntelContent");
 if (!container) {
 return;
 }

 container.innerHTML = "";
 if (record) {
 container.appendChild(buildBlockedRecordSection(record));
 }

 const infoNote = document.createElement("p");
 infoNote.className = "intel-message info";
 infoNote.textContent = textOrDash(message);
 container.appendChild(infoNote);

 setBlockedIntelStatus(statusLabel || "Local IP", "info");
 setBlockedIntelHint(
 hintMessage
 || "VirusTotal provides external reputation for public internet IP addresses only."
 );
 }

 function isPrivateOrSpecialIp(ipAddress) {
 const value = textOrDash(ipAddress).trim().toLowerCase();
 if (!value || value === "-") {
 return false;
 }

 if (value.includes(":")) {
 return (
 value === "::1"
 || value.startsWith("fc")
 || value.startsWith("fd")
 || value.startsWith("fe80:")
 || value.startsWith("::ffff:127.")
 );
 }

 const octets = value.split(".");
 if (octets.length !== 4) {
 return false;
 }

 const numbers = octets.map(part => Number(part));
 if (numbers.some(part => !Number.isInteger(part) || part < 0 || part > 255)) {
 return false;
 }

 return (
 numbers[0] === 10
 || numbers[0] === 127
 || numbers[0] === 0
 || (numbers[0] === 169 && numbers[1] === 254)
 || (numbers[0] === 172 && numbers[1] >= 16 && numbers[1] <= 31)
 || (numbers[0] === 192 && numbers[1] === 168)
 );
 }

 function isDnsLookupFailure(message) {
 const text = textOrDash(message).toLowerCase();
 return text.includes("name resolution") || text.includes("temporary failure");
 }

 function isNonPublicIpError(message, errorType) {
 if (errorType === "non_public_ip") {
 return true;
 }
 return textOrDash(message).toLowerCase().includes("public ip addresses");
 }

 function renderBlockedIntelLoaded(record, details, cached) {
 const container = document.getElementById("blockedIntelContent");
 if (!container) {
 return;
 }

 container.innerHTML = "";
 container.appendChild(buildBlockedRecordSection(record));
 container.appendChild(buildBlockedIntelSummarySection(details));
 container.appendChild(buildBlockedIntelNetworkSection(details));

 const tagSection = buildBlockedIntelTagSection(details.tags);
 if (tagSection) {
 container.appendChild(tagSection);
 }

 const detectionSection = buildBlockedIntelDetectionSection(details.detections);
 if (detectionSection) {
 container.appendChild(detectionSection);
 }

 if (details.permalink && details.permalink !== "-") {
 const link = document.createElement("a");
 link.className = "intel-link";
 link.href = details.permalink;
 link.target = "_blank";
 link.rel = "noopener noreferrer";
 link.textContent = "Open full VirusTotal report";
 container.appendChild(link);
 }

 setBlockedIntelStatus(cached ? "Cached" : "Loaded", "ready");
 if (cached) {
 setBlockedIntelHint(`Showing cached VirusTotal context for ${textOrDash(details.ip)} to avoid extra API calls.`);
 return;
 }

 setBlockedIntelHint(`Showing VirusTotal context for ${textOrDash(details.ip)}. Last analysis: ${textOrDash(details.last_analysis_date)}.`);
 }

// Fetch VirusTotal data only for public IPs and keep the latest row selection in sync.
async function loadBlockedIpIntel(record, row) {
 setSelectedBlockedIntelRow(row);

 const selectedIp = textOrDash(record?.ip).trim();
 if (selectedIp === "-") {
 renderBlockedIntelError(record, "This blocked record does not contain a usable source IP.");
 return;
 }

 // Private or local lab IPs do not have public reputation data on
 // VirusTotal, so the panel shows a local-only note instead.
 if (isPrivateOrSpecialIp(selectedIp)) {
 renderBlockedIntelInfo(
 record,
 `${selectedIp} is a private or local lab IP address. VirusTotal only provides external reputation for public internet IPs, so no external reputation data is available for this record.`,
 "This block record is valid, but the source IP belongs to your internal lab or local network rather than the public internet.",
 "Local IP"
 );
 return;
 }

 if (blockedIpIntelCache.has(selectedIp)) {
 renderBlockedIntelLoaded(record, blockedIpIntelCache.get(selectedIp), true);
 return;
 }

 const requestToken = ++blockedIntelRequestToken;
 renderBlockedIntelLoading(record);

 try {
 const response = await fetch(`/api/virustotal/ip?ip=${encodeURIComponent(selectedIp)}`, {
 headers: {
 "Accept": "application/json"
 }
 });
 const payload = await response.json().catch(() => null);

 if (requestToken !== blockedIntelRequestToken) {
 return;
 }

 if (!response.ok || !payload || !payload.ok || !payload.details) {
 const errorMessage = payload?.error || "VirusTotal lookup failed.";
 const errorType = payload?.error_type || "";

 if (isNonPublicIpError(errorMessage, errorType)) {
 renderBlockedIntelInfo(
 record,
 errorMessage,
 "VirusTotal only returns external threat context for public internet IP addresses.",
 "Local IP"
 );
 return;
 }

 if (isDnsLookupFailure(errorMessage)) {
 renderBlockedIntelError(
 record,
 "The dashboard server could not reach VirusTotal because DNS or internet access is currently unavailable on the Ubuntu VM."
 );
 setBlockedIntelHint("Check the VM network connection and DNS settings, then try the VirusTotal lookup again.");
 return;
 }

 throw new Error(errorMessage);
 }

 blockedIpIntelCache.set(selectedIp, payload.details);
 renderBlockedIntelLoaded(record, payload.details, Boolean(payload.cached));
 } catch (error) {
 if (requestToken !== blockedIntelRequestToken) {
 return;
 }

 const errorMessage = error?.message || "VirusTotal lookup failed.";
 if (isDnsLookupFailure(errorMessage)) {
 renderBlockedIntelError(
 record,
 "The dashboard server could not reach VirusTotal because DNS or internet access is currently unavailable on the Ubuntu VM."
 );
 setBlockedIntelHint("Check the VM network connection and DNS settings, then try the VirusTotal lookup again.");
 return;
 }

 renderBlockedIntelError(record, errorMessage);
 }
 }

 // Table renderers populate each log tab and attach drill-down behavior.
 function appendTextCell(row, value) {
 const cell = document.createElement("td");
 cell.textContent = textOrDash(value);
 row.appendChild(cell);
 }

 function appendTimeCell(row, value) {
 appendTextCell(row, formatLogTime(value));
 }

 function appendBadgeCell(row, value, badgeType) {
 const cell = document.createElement("td");
 const badge = document.createElement("span");
 badge.className = `badge ${badgeType}`;
 badge.textContent = textOrDash(value);
 cell.appendChild(badge);
 row.appendChild(cell);
 }

 function appendEmptyTableRow(tbody, colspan, message) {
 const row = document.createElement("tr");
 const cell = document.createElement("td");
 cell.colSpan = colspan;
 cell.textContent = message;
 row.appendChild(cell);
 tbody.appendChild(row);
 }

 function renderSuricataTable(rows) {
 const tbody = document.getElementById("suricataTableBody");
 if (!tbody) {
 return;
 }

 tbody.innerHTML = "";
 const items = Array.isArray(rows) ? rows : [];

 if (!items.length) {
 appendEmptyTableRow(tbody, 4, "No Suricata alerts available.");
 return;
 }

 items.forEach(item => {
 const row = document.createElement("tr");
 row.className = "clickable-row";
 appendTimeCell(row, item.timestamp);
 appendTextCell(row, item.src_ip);
 appendTextCell(row, item.dest_ip);
 appendTextCell(row, item.signature);
 row.addEventListener("click", () => {
 openModal("Suricata Alert", {
 Time: formatLogTime(item.timestamp),
 "Source IP": item.src_ip,
 "Destination IP": item.dest_ip,
 Signature: item.signature,
 ID: item.id
 });
 });
 tbody.appendChild(row);
 });
 }

 function renderRedirectTable(rows) {
 const tbody = document.getElementById("redirectTableBody");
 if (!tbody) {
 return;
 }

 tbody.innerHTML = "";
 const items = Array.isArray(rows) ? rows : [];

 if (!items.length) {
 appendEmptyTableRow(tbody, 5, "No redirect records available.");
 return;
 }

 items.forEach(item => {
 const row = document.createElement("tr");
 row.className = "clickable-row";
 appendTimeCell(row, item.action_time);
 appendTextCell(row, item.ip);
 appendTextCell(row, item.reason);
 appendTextCell(row, item.sid);
 appendBadgeCell(row, item.status, "badge-redirect");
 row.addEventListener("click", () => {
 openModal("Redirect Record", {
 Time: formatLogTime(item.action_time),
 "Source IP": item.ip,
 Reason: item.reason,
 SID: item.sid,
 Status: item.status,
 "Attack Count": item.attack_count,
 ID: item.id
 });
 });
 tbody.appendChild(row);
 });
 }

 function renderBlockTable(rows) {
 const tbody = document.getElementById("blockTableBody");
 if (!tbody) {
 return;
 }

 tbody.innerHTML = "";
 const items = Array.isArray(rows) ? rows : [];

 if (!items.length) {
 clearSelectedBlockedIntelRow();
 renderBlockedIntelEmpty("No blocked IPs available yet.", "Blocked IP details will appear here when firewall block events are available.");
 appendEmptyTableRow(tbody, 5, "No block records available.");
 return;
 }

 items.forEach(item => {
 const row = document.createElement("tr");
 row.className = "clickable-row";
 row.tabIndex = 0;
 row.title = "Click to load VirusTotal IP details";
 appendTimeCell(row, item.action_time);
 appendTextCell(row, item.ip);
 appendTextCell(row, item.reason);
 appendTextCell(row, item.sid);
 appendBadgeCell(row, item.status, "badge-block");
 row.addEventListener("click", () => loadBlockedIpIntel(item, row));
 row.addEventListener("keydown", event => {
 if (event.key === "Enter" || event.key === " ") {
 event.preventDefault();
 loadBlockedIpIntel(item, row);
 }
 });
 tbody.appendChild(row);
 });
 }

 function renderCowrieTable(rows) {
 const tbody = document.getElementById("cowrieTableBody");
 if (!tbody) {
 return;
 }

 tbody.innerHTML = "";
 const items = Array.isArray(rows) ? rows : [];

 if (!items.length) {
 appendEmptyTableRow(tbody, 5, "No Cowrie logs available.");
 return;
 }

 items.forEach(item => {
 const row = document.createElement("tr");
 row.className = "clickable-row";
 appendTimeCell(row, item.timestamp);
 appendTextCell(row, item.src_ip);
 appendTextCell(row, item.username);
 appendTextCell(row, item.password);
 appendTextCell(row, item.command);
 row.addEventListener("click", () => {
 openModal("Cowrie Log", {
 Time: formatLogTime(item.timestamp),
 "Source IP": item.src_ip,
 Username: item.username,
 Password: item.password,
 Command: item.command,
 ID: item.id
 });
 });
 tbody.appendChild(row);
 });
 }

// Final page render plus shared event wiring.
function renderDashboard(data) {
 const source = normalizeDashboardPayload(data);
 renderSummary(source.summary || {});
 renderTimeline(source.timeline || []);
 renderBarList("attackersList", source.attackers || [], "bar-fill-blue", "No attacker data available.");
 renderBarList("signaturesList", source.signatures || [], "bar-fill-purple", "No signature data available.");
 renderActivityFeed(source.activity_feed || []);
 renderCowrieDiagnostics(source.cowrie_diagnostics || {});
 renderSuricataTable(source.latest_alerts || []);
 renderRedirectTable(source.redirected || []);
 renderBlockTable(source.blocked || []);
 renderCowrieTable(source.latest_cowrie || []);
 }

 renderDashboard(dashboardData);
bindLogJumpCards();
bindSidebarLinks();
bindExportButtons();

 window.onclick = function(event) {
 const modal = document.getElementById("inspectModal");
 const logoutModal = document.getElementById("logoutModal");
 if (event.target === modal) {
 closeModal();
 }

 if (event.target === logoutModal) {
 closeLogoutModal();
 }

 const exportMenu = document.getElementById("exportMenu");
 if (exportMenu && !exportMenu.contains(event.target)) {
 closeExportMenu();
 }
 };


