"use strict";
// All untrusted text is written with textContent / createElement only.

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const POLL_MS = 3000;
const POLL_MAX_MS = 10 * 60 * 1000;
const URL_HINT = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const $ = (id) => document.getElementById(id);
let timer = null;
let pollStart = 0;
let currentId = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function showMessage(text) {
  const m = $("message");
  m.textContent = text || "";
  m.hidden = !text;
}

function stopPolling() {
  if (timer) clearTimeout(timer);
  timer = null;
}

async function readError(res) {
  try {
    const body = await res.json();
    if (body && typeof body.error === "string") return body.error;
  } catch (e) { /* fall through */ }
  return "Request failed (HTTP " + res.status + ")";
}

async function submitJob(url) {
  showMessage("");
  let res;
  try {
    res = await fetch("/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo_url: url }),
    });
  } catch (e) {
    showMessage("Network error: could not reach the API.");
    return;
  }
  if (!res.ok) {
    showMessage(await readError(res));
    return;
  }
  const data = await res.json();
  history.pushState(null, "", "/?job=" + encodeURIComponent(data.job_id));
  startPolling(data.job_id);
}

function startPolling(id) {
  stopPolling();
  currentId = id;
  pollStart = Date.now();
  poll();
}

function isSettled(job) {
  const finished = job.status === "completed" || job.status === "failed";
  const ai = job.ai_status;
  return finished && ai !== "pending" && ai !== "running";
}

async function poll() {
  const id = currentId;
  let job = null;
  try {
    const res = await fetch("/jobs/" + encodeURIComponent(id));
    if (res.ok) {
      job = await res.json();
    } else {
      showMessage(await readError(res));
      if (res.status === 404 || res.status === 422) return;
    }
  } catch (e) {
    showMessage("Network error while polling; retrying.");
  }
  if (id !== currentId) return;
  if (job) {
    showMessage("");
    render(job);
    if (isSettled(job)) return;
  }
  if (Date.now() - pollStart >= POLL_MAX_MS) {
    showMessage("Stopped polling after 10 minutes. Reload the page to check again.");
    return;
  }
  timer = setTimeout(poll, POLL_MS);
}

function render(job) {
  $("job").hidden = false;
  const status = $("status");
  status.textContent = job.status;
  status.className = "badge " + (["queued", "running", "completed", "failed"].includes(job.status) ? job.status : "");
  $("repo").textContent = job.repo_url;

  const times = $("times");
  times.replaceChildren();
  [["Created", job.created_at], ["Started", job.started_at], ["Finished", job.finished_at]].forEach(([k, v]) => {
    times.append(el("dt", k), el("dd", v || "-"));
  });

  const err = $("job-error");
  err.textContent = job.error ? "Error: " + job.error : "";
  err.hidden = !job.error;

  const finished = job.status === "completed" || job.status === "failed";
  $("downloads").hidden = !finished;
  if (finished) {
    const base = "/jobs/" + encodeURIComponent(job.job_id);
    $("dl-html").href = base + "/report.html";
    $("dl-json").href = base + "/report.json";
  }

  renderSummary(job.findings_summary || {});
  $("truncated").hidden = !job.findings_truncated;
  const findings = sortedFindings(job.findings || []);
  renderFindings(findings.map((x) => x.f));
  renderAi(job, job.findings || []);
}

function renderSummary(summary) {
  const box = $("summary");
  box.replaceChildren();
  SEVERITIES.forEach((s) => {
    const card = el("div", null, "card " + s);
    card.append(el("div", summary[s] || 0, "count"), el("div", s));
    box.append(card);
  });
}

function sevRank(s) {
  const i = SEVERITIES.indexOf(s);
  return i === -1 ? SEVERITIES.length : i;
}

function sortedFindings(list) {
  return list
    .map((f, i) => ({ f, i }))
    .sort((a, b) => sevRank(a.f.severity) - sevRank(b.f.severity) || a.i - b.i);
}

function where(f) {
  return f.line === null || f.line === undefined ? f.file : f.file + ":" + f.line;
}

function renderFindings(list) {
  const body = document.querySelector("#findings tbody");
  body.replaceChildren();
  list.forEach((f) => {
    const tr = document.createElement("tr");
    const sev = el("td", f.severity, SEVERITIES.includes(f.severity) ? "sev-" + f.severity : "");
    tr.append(el("td", f.tool), sev, el("td", where(f)), el("td", f.rule), el("td", f.message));
    body.append(tr);
  });
  $("findings").hidden = list.length === 0;
  $("no-findings").hidden = list.length !== 0;
}

function renderAi(job, findings) {
  const meta = $("ai-meta");
  const box = $("ai-items");
  box.replaceChildren();
  const st = job.ai_status;

  if (job.ai && st === "done") {
    meta.textContent = "Model: " + job.ai.model + " | cached: " + (job.ai.cached ? "yes" : "no");
    const items = job.ai.items.slice().sort((a, b) => a.rank - b.rank);
    items.forEach((it) => box.append(aiItem(it, findings[it.finding_index])));
    if (items.length === 0) box.append(el("p", "No ranked items.", "hint"));
  } else if (st === "pending" || st === "running") {
    meta.textContent = "AI triage in progress...";
  } else if (st === "failed" || st === "skipped") {
    meta.textContent = "AI triage " + st + (job.ai_error ? ": " + job.ai_error : "");
  } else {
    meta.textContent = "No AI triage available yet.";
  }
}

function aiItem(it, f) {
  const wrap = el("div", null, "ai-item");
  const title = f
    ? "#" + it.rank + " [" + f.severity + "] " + f.rule + " (" + where(f) + ")"
    : "#" + it.rank + " (finding " + it.finding_index + " not available)";
  wrap.append(el("h3", title), el("p", it.explanation));
  if (it.diff !== null && it.diff !== undefined) wrap.append(el("pre", it.diff));
  return wrap;
}

$("scan-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  submitJob($("repo-url").value.trim());
});

$("repo-url").addEventListener("input", () => {
  const v = $("repo-url").value.trim();
  const hint = $("hint");
  const bad = v !== "" && !URL_HINT.test(v);
  hint.textContent = bad ? "Expected format: https://github.com/owner/repo (the server makes the final check)." : "";
  hint.hidden = !bad;
});

window.addEventListener("popstate", () => resume());

function resume() {
  const id = new URLSearchParams(window.location.search).get("job");
  if (id) startPolling(id);
}

resume();
