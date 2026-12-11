"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  session: null, job: null, report: null, view: "overview", page: 0, flowPage: 0,
  selected: null, reviewed: new Map(), running: false, editable: false,
};
const PAGE_SIZE = 8;
const names = {
  "missing-log": "Missing failure log",
  "silent-exception": "Silent exception",
  "insufficient-context": "Insufficient log context",
  "wrong-level": "Inappropriate log level",
  "sensitive-log": "Potential sensitive log",
  "duplicate-log": "Duplicate failure log",
};
const views = {
  overview: ["Overview", "Logging coverage", "Trace failures across your codebase and find where logs fall short."],
  findings: ["Findings", "Logging findings", "Review the evidence, compare changes, and approve validated fixes."],
  flows: ["Call graph", "Execution flows", "Inspect resolved call edges and the failure paths that inform coverage."],
};
const text = (id, value) => { $(id).textContent = value; };
const percent = (number) => number === null ? "—" : `${Number(number.toFixed(1))}%`;
const title = (value) => value[0].toUpperCase() + value.slice(1);

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (className) node.className = className;
  return node;
}

async function api(path, data) {
  const options = data === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-LogGuard-CSRF": state.session.csrf },
    body: JSON.stringify(data),
  };
  const response = await fetch(path, options);
  if (!response.ok) {
    const failure = await response.json().catch(() => ({}));
    throw new Error(typeof failure.detail === "string" ? failure.detail : `Request failed (${response.status}).`);
  }
  return response.json();
}

function setNotice(message, kind = "", action = null) {
  const target = $("notice");
  target.replaceChildren(document.createTextNode(message));
  target.className = `notice ${kind}`;
  target.hidden = !message;
  if (action) {
    const button = element("button", action.title, "button ghost compact");
    button.addEventListener("click", action.run);
    target.append(button);
  }
}

function setStatus(label, status, progress = null) {
  $("run-state").dataset.state = status;
  $("run-state").lastElementChild.textContent = label;
  $("progress").hidden = progress === null;
  $("progress").value = progress ?? 0;
}

function setView(view) {
  state.view = view;
  for (const button of document.querySelectorAll("[data-view]")) {
    if (button.dataset.view === view) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  const [crumb, heading, subtitle] = views[view];
  text("breadcrumb", crumb);
  text("heading", heading);
  text("subtitle", subtitle);
  $("overview").hidden = view !== "overview";
  $("finding-section").hidden = view === "flows";
  $("flow-section").hidden = view !== "flows";
  if (view === "flows") renderFlows();
}

function makeBar(label, value, max, valueText, className = "") {
  const row = element("div", undefined, `bar ${className}`);
  const meter = element("meter");
  meter.min = 0;
  meter.max = Math.max(1, max);
  meter.value = value;
  meter.setAttribute("aria-label", `${label}: ${valueText}`);
  row.append(element("label", label), meter, element("span", valueText));
  return row;
}

function renderMetrics() {
  const report = state.report;
  const issues = report?.issues ?? [];
  const counts = Object.fromEntries(["high", "medium", "low"].map(
    (severity) => [severity, issues.filter((issue) => issue.severity === severity).length],
  ));
  $("severity-bars").replaceChildren(...Object.entries(counts).map(([severity, count]) =>
    makeBar(title(severity), count, issues.length, String(count), severity)));
  if (!report) {
    for (const id of ["coverage-value", "points-value", "issues-value", "fixes-value"]) text(id, "—");
    text("coverage-note", "Measured failure paths");
    text("points-note", "Across the call graph");
    text("issues-note", "Across all severities");
    text("nav-count", "");
    $("language-bars").replaceChildren(element("p", "Language coverage appears after analysis.", "empty"));
    return;
  }
  const { coverage, stats, architecture } = report;
  text("repo-name", report.repository);
  text("repo-langs", Object.entries(architecture.languages).map(([lang, n]) => `${lang} · ${n}`).join("   /   "));
  text("coverage-value", percent(coverage.percent));
  text("coverage-note", `${coverage.covered} of ${coverage.total} failure points covered`);
  text("points-value", coverage.total);
  text("points-note", `${stats.call_edges} resolved calls · ${stats.functions} functions`);
  text("issues-value", issues.length);
  text("issues-note", `${counts.high} high · ${counts.medium} medium · ${counts.low} low`);
  text("fixes-value", issues.filter((issue) => issue.patch).length);
  text("nav-count", issues.length);
  const languageBars = Object.entries(coverage.by_language).map(([lang, value]) =>
    makeBar(lang === "TSX" ? "TypeScript JSX" : lang, value.covered, value.total, percent(100 * value.covered / value.total)));
  $("language-bars").replaceChildren(...(languageBars.length ? languageBars : [element("p", "No failure points measured.", "empty")]));
  const languages = [...new Set(issues.map((issue) => issue.language))].sort();
  $("language-filter").replaceChildren(new Option("All languages", ""), ...languages.map((lang) => new Option(lang, lang)));
  text("scan-stats", `${stats.parsed_files}/${stats.files} files parsed · ${stats.elapsed_ms} ms`);
}

function renderFindings() {
  const issues = state.report?.issues ?? [];
  const query = $("file-filter").value.trim().toLowerCase();
  const severity = $("severity-filter").value;
  const language = $("language-filter").value;
  const confidence = Number($("confidence-filter").value);
  const filtered = issues.filter((issue) =>
    (!query || `${issue.path} ${issue.function} ${names[issue.rule]}`.toLowerCase().includes(query)) &&
    (!severity || issue.severity === severity) && (!language || issue.language === language) &&
    issue.confidence >= confidence);
  const rows = filtered.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE).map((issue) => {
    const row = element("tr");
    const subject = element("td");
    const label = element("button", names[issue.rule], "issue-title");
    label.addEventListener("click", () => showIssue(issue));
    const status = state.reviewed.get(issue.id);
    subject.append(label, element("span", `${title(issue.category)}${status ? " · " + title(status) : ""}`, "issue-category"));
    const rating = element("td");
    rating.append(element("span", issue.severity, `badge ${issue.severity}`));
    const open = element("td");
    const button = element("button", "›", "icon-button");
    button.setAttribute("aria-label", `Open ${names[issue.rule]} in ${issue.path}`);
    button.addEventListener("click", () => showIssue(issue));
    open.append(button);
    row.append(subject, rating, element("td", `${issue.path}:${issue.line}`, "location"),
      element("td", percent(issue.confidence * 100), "confidence"), open);
    return row;
  });
  if (!rows.length) {
    const empty = element("tr");
    const cell = element("td", state.report ? "No findings match these filters." : "Findings will appear after the first scan.", "empty");
    cell.colSpan = 5;
    empty.append(cell);
    rows.push(empty);
  }
  $("finding-rows").replaceChildren(...rows);
  const from = state.page * PAGE_SIZE;
  text("table-count", filtered.length ? `${from + 1}–${Math.min(from + PAGE_SIZE, filtered.length)} of ${filtered.length}` : "0 findings");
  $("previous").disabled = state.page === 0;
  $("next").disabled = (state.page + 1) * PAGE_SIZE >= filtered.length;
  const approved = [...state.reviewed.values()].filter((status) => status === "approved").length;
  $("apply").hidden = !state.editable || !approved;
  text("apply", `Apply ${approved} approved`);
  if (state.report) text("finding-summary", `${issues.length} detected issues · select a finding to inspect its execution path.`);
}

function renderFlows() {
  const report = state.report;
  if (!report) {
    for (const id of ["flow-list", "point-list"]) $(id).replaceChildren();
    for (const id of ["flow-count", "flow-page"]) text(id, "");
    return;
  }
  const query = $("flow-filter").value.toLowerCase().trim();
  const nodes = new Map(report.call_graph.nodes.map((node) => [node.id, node]));
  const matching = (value) => !query || value.toLowerCase().includes(query);
  const edges = report.call_graph.edges.map((edge) => {
    const target = nodes.get(edge.to);
    const source = nodes.get(edge.from);
    return `${source.path}:${edge.line} ${source.function} → ${target.path}:${target.line} ${target.function}`;
  }).filter(matching);
  const edgeList = edges.slice(state.flowPage * PAGE_SIZE, (state.flowPage + 1) * PAGE_SIZE)
    .map((edge) => element("p", edge, "flow-item"));
  $("flow-list").replaceChildren(...(edgeList.length ? edgeList : [element("p", "No resolved calls on this page.", "empty")]));
  const points = report.failure_points.filter((point) => matching(`${point.path} ${point.function} ${point.category}`));
  const pointList = points.slice(state.flowPage * PAGE_SIZE, (state.flowPage + 1) * PAGE_SIZE).map((point) => {
    const detail = element("details", undefined, "flow-item");
    detail.append(element("summary", `${point.path}:${point.line} · ${title(point.category)} · ${point.covered ? "Covered" : "Gap"}`));
    for (const flow of point.execution_flows) detail.append(element("p", flow.join(" → ")));
    return detail;
  });
  $("point-list").replaceChildren(...(pointList.length ? pointList : [element("p", "No failure points on this page.", "empty")]));
  text("flow-count", `${points.length} failure points · ${edges.length} resolved calls matching the filter`);
  text("flow-page", `Page ${state.flowPage + 1}`);
  $("flow-previous").disabled = state.flowPage === 0;
  $("flow-next").disabled = (state.flowPage + 1) * PAGE_SIZE >= Math.max(points.length, edges.length);
}

function showIssue(issue) {
  state.selected = issue;
  text("detail-label", `${issue.severity.toUpperCase()} SEVERITY · ${percent(issue.confidence * 100)} CONFIDENCE`);
  text("detail-title", names[issue.rule]);
  text("detail-location", `${issue.path}:${issue.line} · ${issue.function}`);
  text("detail-description", issue.failure);
  text("detail-reason", issue.reason);
  text("detail-original", issue.original_code || "No source excerpt at this location.");
  text("detail-suggested", issue.suggested_code);
  text("detail-benefit", issue.benefit);
  text("detail-ai", issue.ai_advice ?? "");
  $("detail-flows").replaceChildren(...issue.execution_flows.map(
    (flow) => element("p", flow.join(" → "), "flow-item")));
  $("detail-diff").hidden = !issue.patch;
  $("detail-diff").open = false;
  text("diff-code", issue.patch?.diff ?? "");
  const reviewable = issue.patch && state.reviewed.get(issue.id) !== "applied";
  $("approve").hidden = !reviewable || !state.editable;
  $("reject").hidden = !reviewable;
  $("detail-dialog").showModal();
}

function review(status) {
  state.reviewed.set(state.selected.id, status);
  $("detail-dialog").close();
  renderFindings();
}

async function applyApproved() {
  const approved = [...state.reviewed].filter(([, status]) => status === "approved").map(([id]) => id);
  if (!approved.length) return;
  const job = state.job;
  $("apply").disabled = true;
  try {
    const result = await api(`/api/jobs/${job}/apply`, { approved });
    if (state.job === job) {
      for (const id of approved) state.reviewed.set(id, "applied");
      renderFindings();
    }
    setNotice(`Applied ${approved.length} approved ${approved.length === 1 ? "patch" : "patches"} in ${result.files.length} ${result.files.length === 1 ? "file" : "files"}. Scan again to refresh coverage.`, "", {
      title: "Roll back",
      run: async (event) => {
        event.currentTarget.disabled = true;
        try {
          await api(`/api/jobs/${job}/rollback`, { transaction: result.transaction });
          if (state.job === job) {
            for (const id of approved) state.reviewed.delete(id);
            renderFindings();
          }
          setNotice("Original files restored.");
        } catch (error) {
          setNotice(error.message, "error");
        }
      },
    });
  } catch (error) {
    setNotice(error.message, "error");
  } finally {
    $("apply").disabled = false;
  }
}

async function startScan(repository, ai = false) {
  if (state.running) return;
  state.running = true;
  $("new-scan").disabled = true;
  setNotice("");
  setStatus("Submitting scan", "running", 0);
  try {
    const created = await api("/api/jobs", { repository, ai });
    state.job = created.id;
    state.report = null;
    state.editable = false;
    state.reviewed.clear();
    $("export").disabled = true;
    renderMetrics();
    renderFindings();
    renderFlows();
    text("repo-name", repository);
    text("repo-langs", "Analysis in progress");
    for (;;) {
      const result = await api(`/api/jobs/${state.job}`);
      if (result.state === "failed") throw new Error(result.error);
      if (result.state === "complete") {
        state.report = result.report;
        state.editable = result.fixes_enabled;
        state.page = 0;
        state.flowPage = 0;
        $("export").disabled = false;
        for (const [kind, id] of [["json", "export-json"], ["markdown", "export-md"]]) {
          $(id).href = `/api/jobs/${state.job}/export/${kind}`;
        }
        setStatus("Analysis complete", "complete");
        renderMetrics();
        renderFindings();
        renderFlows();
        const skipped = result.report.stats.skipped;
        const flags = ["repository_limit_reached", "failure_point_limit_reached", "parse_error", "parser_limit"];
        const notices = [];
        if (skipped.scope_excluded) notices.push(`Repository scope excluded ${skipped.scope_excluded} entries via .logguardignore.`);
        if (flags.some((flag) => skipped[flag])) notices.push("Some source could not be analyzed. See analysis limits in the exported report.");
        if (notices.length) setNotice(notices.join(" "));
        break;
      }
      setStatus(result.stage, "running", result.progress);
      await new Promise((resolve) => setTimeout(resolve, 350));
    }
  } catch (error) {
    setStatus("Scan failed", "failed");
    setNotice(error.message, "error");
  } finally {
    state.running = false;
    $("new-scan").disabled = false;
  }
}

for (const button of document.querySelectorAll("[data-view]")) button.addEventListener("click", () => setView(button.dataset.view));
for (const button of document.querySelectorAll("[data-close]")) button.addEventListener("click", () => $(button.dataset.close).close());
for (const id of ["file-filter", "severity-filter", "confidence-filter", "language-filter"]) {
  $(id).addEventListener("input", () => { state.page = 0; renderFindings(); });
}
$("previous").addEventListener("click", () => { state.page--; renderFindings(); });
$("next").addEventListener("click", () => { state.page++; renderFindings(); });
$("flow-filter").addEventListener("input", () => { state.flowPage = 0; renderFlows(); });
$("flow-previous").addEventListener("click", () => { state.flowPage--; renderFlows(); });
$("flow-next").addEventListener("click", () => { state.flowPage++; renderFlows(); });
$("new-scan").addEventListener("click", () => $("scan-dialog").showModal());
$("export").addEventListener("click", () => $("export-dialog").showModal());
$("approve").addEventListener("click", () => review("approved"));
$("reject").addEventListener("click", () => review("rejected"));
$("apply").addEventListener("click", applyApproved);
$("demo").addEventListener("click", () => { $("repository-input").value = state.session.demo; });
$("scan-form").addEventListener("submit", (event) => {
  event.preventDefault();
  $("scan-dialog").close();
  startScan($("repository-input").value.trim(), $("ai-input").checked);
});

async function initialize() {
  renderMetrics();
  renderFindings();
  try {
    state.session = await api("/api/session");
    $("demo").hidden = !state.session.demo;
    $("source-download").hidden = !state.session.release_available;
    $("mobile-source-download").hidden = !state.session.release_available;
    if (state.session.demo) await startScan(state.session.demo);
  } catch (error) {
    setNotice(error.message, "error");
    $("new-scan").disabled = true;
  }
}

initialize();
