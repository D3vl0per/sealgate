// SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
// sealgate test UI. No framework, no build step. Server data goes into the DOM with
// textContent only (never markup parsing), because ids and names are not trusted.

const TOKEN_KEY = "sealgate.token";

export const state = {
  config: { authMode: "token", authHeader: "Authorization", apiBase: "../" },
  info: null, // GET /v1/info once a token works
};

// ---------------------------------------------------------------- small helpers

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "onclick") node.addEventListener("click", v);
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c);
  return node;
}

export const $ = (id) => document.getElementById(id);

export function clear(node) {
  node.replaceChildren();
}

export function hasScope(scope) {
  return state.info !== null && state.info.token.scopes.includes(scope);
}

function readToken() {
  try {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

function writeToken(value) {
  try {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // storage blocked: the token then lives for this page load only (see memToken)
  }
  memToken = value;
}

let memToken = readToken();

export function showError(message) {
  const b = $("banner");
  b.textContent = message;
  b.hidden = !message;
}

// ---------------------------------------------------------------- api client

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// api("GET", "v1/templates") -> parsed JSON. Options: body, contentType, accept, text (return text).
export async function api(method, path, opts = {}) {
  const headers = {};
  if (memToken) {
    const bearer = state.config.authHeader.toLowerCase() === "authorization";
    headers[state.config.authHeader] = bearer ? `Bearer ${memToken}` : memToken;
  }
  if (opts.accept) headers.Accept = opts.accept;
  if (opts.contentType) headers["Content-Type"] = opts.contentType;
  const res = await fetch(state.config.apiBase + path, {
    method,
    headers,
    body: opts.body,
    cache: "no-store",
  });
  if (!res.ok) {
    let code = "http_error";
    let message = `HTTP ${res.status}`;
    try {
      const err = (await res.json()).error;
      code = err.code;
      message = `${err.code}: ${err.message}`;
    } catch {
      // not a JSON error body
    }
    throw new ApiError(res.status, code, message);
  }
  if (res.status === 204) return null;
  const data = await (opts.text ? res.text() : res.json());
  return opts.headers ? { data, headers: res.headers } : data;
}

// ---------------------------------------------------------------- tabs

// Each tab: { panel, onShow }. Later sections replace the placeholder panel content and
// set onShow (called every time the tab is opened and after the identity changes).
export const tabs = {
  samples: { panel: "panel-samples", onShow: null },
  templates: { panel: "panel-templates", onShow: () => templatesShow() },
  test: { panel: "panel-test", onShow: null }, // set by testInit
};
let current = "templates";

export function selectTab(name) {
  current = name;
  for (const [key, tab] of Object.entries(tabs)) {
    const btn = $(`tab-${key}`);
    btn.setAttribute("aria-selected", String(key === name));
    $(tab.panel).hidden = key !== name;
  }
  showError("");
  if (tabs[name].onShow) tabs[name].onShow();
}

// ---------------------------------------------------------------- identity

async function refreshIdentity() {
  state.info = null;
  $("who").textContent = "";
  if (state.config.authMode === "token" && !memToken) {
    $("who").textContent = "Enter an API token to begin.";
  } else {
    try {
      state.info = await api("GET", "v1/info");
      $("who").textContent = `Token ${state.info.token.id}: ${state.info.token.scopes.join(", ")}`;
    } catch (e) {
      showError(e.status === 401 ? "Token not accepted." : `Cannot reach the API: ${e.message}`);
    }
  }
  if (tabs[current].onShow) tabs[current].onShow();
}

// ---------------------------------------------------------------- templates tab

let selectedId = null;

function templatesShow() {
  if (!state.info) {
    clear($("tpl-list"));
    $("tpl-detail").hidden = true;
    $("tpl-empty").hidden = true;
    return;
  }
  if (!hasScope("templates:read")) {
    showError("This token cannot read templates (needs templates:read).");
    return;
  }
  loadList();
}

async function loadList() {
  try {
    const { templates } = await api("GET", "v1/templates");
    const list = $("tpl-list");
    clear(list);
    $("tpl-empty").hidden = templates.length > 0;
    for (const t of templates) {
      const pending = t.versions.filter((v) => v.status === "pending").length;
      const label = pending ? `${t.id} (${pending} pending)` : t.id;
      const btn = el("button", { type: "button", "data-id": t.id }, label);
      btn.addEventListener("click", () => openTemplate(t.id));
      if (t.id === selectedId) btn.setAttribute("aria-current", "true");
      list.append(el("li", {}, btn));
    }
    if (selectedId && templates.some((t) => t.id === selectedId)) await openTemplate(selectedId);
    else $("tpl-detail").hidden = true;
  } catch (e) {
    showError(e.message);
  }
}

function cell(text) {
  return el("td", {}, text);
}

function matcherLabel(m) {
  if (typeof m === "string") return m;
  return m ? "(inline)" : "";
}

// Pending candidates are reviewed as the version route shows them: the fields and policy on
// screen come from that response, and an approval sends back exactly the digest shown.
let reviews = {}; // version id -> digest, from the view the user is looking at
let approving = null; // { tid, cand, digest } while the approve form is open

let openSeq = 0; // bumped on every openTemplate call; a load that is no longer the latest stops

async function openTemplate(id) {
  const seq = ++openSeq;
  const current = () => seq === openSeq && selectedId === id;
  selectedId = id;
  for (const b of $("tpl-list").querySelectorAll("button")) {
    if (b.dataset.id === id) b.setAttribute("aria-current", "true");
    else b.removeAttribute("aria-current");
  }
  showError("");
  approving = null;
  reviews = {};
  $("approve-form").hidden = true;
  $("tpl-status").textContent = "";
  $("tpl-detail").setAttribute("aria-busy", "true"); // until the review view is complete
  try {
    const path = `v1/templates/${encodeURIComponent(id)}`;
    const tpl = await api("GET", path);
    if (!current()) return;
    const yaml = await api("GET", path, { accept: "application/yaml", text: true });
    if (!current()) return;
    const digests = {};
    let policy = tpl;
    for (const v of (tpl.versions || []).filter((x) => x.status === "pending")) {
      const view = await api("GET", `${path}/versions/${encodeURIComponent(v.id)}`);
      if (!current()) return;
      digests[v.id] = view.digest;
      policy = view.policy;
    }
    reviews = digests;
    $("tpl-title").textContent = tpl.id;
    $("tpl-desc").textContent = tpl.description || "";
    renderPolicy(policy);
    renderVersions(tpl);
    $("tpl-yaml").value = yaml;
    $("tpl-yaml").readOnly = !hasScope("templates:write");
    $("tpl-save").disabled = !hasScope("templates:write");
    $("tpl-detail").hidden = false;
  } catch (e) {
    if (current()) showError(e.message);
  } finally {
    if (seq === openSeq) $("tpl-detail").setAttribute("aria-busy", "false");
  }
}

function renderPolicy(policy) {
  const fields = $("tpl-fields").tBodies[0];
  clear(fields);
  for (const f of policy.fields || []) {
    fields.append(
      el("tr", {}, cell(f.name), cell(JSON.stringify(f.rect || [])), cell(matcherLabel(f.matcher)), cell(f.required ? "yes" : "no")),
    );
  }
  const list = (k) => (policy[k] || []).join(", ") || "none";
  $("tpl-policy").textContent =
    `Field checks: ${policy.fieldChecks === false ? "off" : "on"}. ` +
    `Encrypted files: ${policy.allowEncrypted ? "allowed" : "refused"}. ` +
    `Allowed raw keywords: ${list("allowedRawKeywords")}. Allowed risk paths: ${list("allowedRiskPaths")}.`;
}

function renderVersions(tpl) {
  const body = $("tpl-versions").tBodies[0];
  clear(body);
  const canApprove = hasScope("templates:approve");
  for (const v of tpl.versions || []) {
    const act = el("td");
    if (v.status === "pending") {
      const btn = el("button", { type: "button" }, "Approve");
      btn.disabled = !canApprove;
      if (!canApprove) btn.title = "needs templates:approve";
      btn.addEventListener("click", () => startApprove(tpl.id, v.id));
      act.append(btn);
    }
    const ap = v.approval || {};
    body.append(el("tr", {}, cell(v.id), cell(v.status), cell(ap.by || ""), cell(ap.at || ""), act));
  }
}

// Approve: send back the digest of the view that was opened, never one fetched later.
function startApprove(tid, cand) {
  showError("");
  const digest = reviews[cand];
  if (!digest) {
    showError("This candidate was not part of the view you opened; reload the template.");
    return;
  }
  approving = { tid, cand, digest };
  $("approve-cand").textContent = cand;
  $("approve-digest").textContent = digest.slice(0, 16) + "...";
  $("approve-form").hidden = false;
  $("approve-as").focus();
}

export const CHANGED_MESSAGE = "The template changed since you opened it. Reload it and review again.";

async function submitApprove(ev) {
  ev.preventDefault();
  if (!approving) return;
  const { tid, cand, digest } = approving;
  try {
    await api("POST", `v1/templates/${encodeURIComponent(tid)}/versions/${encodeURIComponent(cand)}/approve`, {
      contentType: "application/json",
      body: JSON.stringify({ as: $("approve-as").value.trim(), by: $("approve-by").value.trim(), digest }),
    });
    approving = null;
    $("approve-form").hidden = true;
    $("approve-as").value = "";
    await loadList();
    $("tpl-status").textContent = "Approved.";
  } catch (e) {
    showError(e.code === "digest_mismatch" ? CHANGED_MESSAGE : e.message);
  }
}

async function saveTemplate() {
  if (!selectedId) return;
  $("tpl-status").textContent = "";
  try {
    await api("PUT", `v1/templates/${encodeURIComponent(selectedId)}`, {
      contentType: "application/yaml",
      body: $("tpl-yaml").value,
    });
    await loadList();
    $("tpl-status").textContent = "Saved.";
  } catch (e) {
    showError(e.message);
  }
}


// ---------------------------------------------------------------- samples tab

const smp = { files: [], draft: null, report: null };
const SVG_NS = "http://www.w3.org/2000/svg";

function fmtBytes(n) {
  return n >= 1048576 ? `${(n / 1048576).toFixed(1)} MiB` : `${Math.ceil(n / 1024)} KiB`;
}

function smpLimits() {
  const l = state.info ? state.info.limits : null;
  return { maxBytes: l ? l.max_upload_bytes : Infinity, maxCount: l ? l.max_samples_per_request : Infinity };
}

// Client-side checks; returns a message or "" when the selection is acceptable.
export function checkSamples(files, limits) {
  if (files.some((f) => !f.name.toLowerCase().endsWith(".pdf"))) return "Only .pdf files are accepted.";
  if (files.length > limits.maxCount) return `Too many files: ${files.length} (the server accepts ${limits.maxCount}).`;
  const total = files.reduce((s, f) => s + f.size, 0);
  if (total > limits.maxBytes) {
    return `Total size ${fmtBytes(total)} is over the request limit of ${fmtBytes(limits.maxBytes)} (all samples together).`;
  }
  return "";
}

function smpShow() {
  const note = $("smp-limits");
  if (!state.info) {
    note.textContent = "Enter an API token to begin.";
    return;
  }
  const { maxBytes, maxCount } = smpLimits();
  note.textContent = `Up to ${maxCount} PDF files, ${fmtBytes(maxBytes)} in total. Use genuine samples of one layout.`;
  const ok = hasScope("templates:write");
  $("smp-generate").disabled = !ok || !smp.files.length;
  if (!ok) showError("This token cannot generate templates (needs templates:write).");
  smpRenderChosen();
}

function smpSetFiles(list) {
  smp.files = [...list];
  smpHideResult();
  smpRenderChosen();
}

function smpRenderChosen() {
  const ul = $("smp-chosen");
  clear(ul);
  for (const f of smp.files) ul.append(el("li", {}, `${f.name} (${fmtBytes(f.size)})`));
  const msg = checkSamples(smp.files, smpLimits());
  $("smp-check").textContent = msg;
  $("smp-generate").disabled = !smp.files.length || !!msg || !hasScope("templates:write");
}

function smpHideResult() {
  smp.draft = null;
  $("smp-result").hidden = true;
  $("smp-largest").hidden = true;
  $("smp-error").hidden = true;
  $("smp-confirm").hidden = true;
  $("smp-warn").hidden = true;
  $("smp-skipped").firstChild.textContent = "";
  $("smp-status").textContent = "";
}

function smpError(text) {
  const b = $("smp-error");
  b.textContent = text;
  b.hidden = !text;
}

const INDUCE_MESSAGES = {
  too_few_samples: "Too few samples: add more genuine files of the same layout.",
  mixed_layouts: "The samples do not share one layout.",
  no_variable_regions: "No variable regions found: the samples look identical, so there is nothing to learn.",
  unreadable_sample: "A sample could not be read as a PDF.",
};

function smpFormData(largest) {
  const fd = new FormData();
  fd.append("id", $("smp-id").value.trim());
  if (largest) fd.append("largest_group", "true");
  for (const f of smp.files) fd.append("samples[]", f, f.name);
  return fd;
}

async function smpGenerate(largest) {
  smpHideResult();
  smp.largest = largest;
  $("smp-generate").disabled = true;
  try {
    const res = await api("POST", "v1/templates/induce", { body: smpFormData(largest) });
    smp.draft = res.template;
    $("smp-draft-id").textContent = res.template.id;
    $("smp-groups").textContent = `${res.groups} layout group(s) found.`;
    smpRenderReport(res.report);
    smpRenderSketch(res.report);
    $("smp-warn").hidden = !largest;
    $("smp-warn").textContent = "Largest group only: samples from other layouts will be skipped when learning.";
    $("smp-result").hidden = false;
  } catch (e) {
    const base = INDUCE_MESSAGES[e.code];
    smpError(base ? `${base} (${e.message})` : e.message);
    if (e.code === "mixed_layouts") $("smp-largest").hidden = false;
  } finally {
    smpRenderChosen();
  }
}

function smpRenderReport(report) {
  const body = $("smp-report").tBodies[0];
  clear(body);
  for (const r of report) {
    body.append(
      el("tr", {}, cell(r.name), cell(`${Math.round(r.coverage * 100)}%`), cell(r.matcher || "(none)"), cell(r.required ? "yes" : "no")),
    );
  }
}

function svgEl(tag, attrs, text) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  if (text !== undefined) n.textContent = text;
  return n;
}

// Field rects are [x, y, w, h] in PDF points, origin bottom-left. The induce response has no
// page size, so the page box is approximated from the rects' extent plus a margin.
export function smpRenderSketch(report) {
  const svg = $("smp-sketch");
  clear(svg);
  $("smp-sketch-note").textContent = "Approximate: the page size is not reported, so the box is the field extent plus a margin.";
  if (!report.length) return;
  const x0 = Math.min(...report.map((r) => r.rect[0]));
  const y0 = Math.min(...report.map((r) => r.rect[1]));
  const x1 = Math.max(...report.map((r) => r.rect[0] + r.rect[2]));
  const y1 = Math.max(...report.map((r) => r.rect[1] + r.rect[3]));
  const m = 0.08 * Math.max(x1 - x0, y1 - y0, 1);
  const w = x1 - x0 + 2 * m;
  const h = y1 - y0 + 2 * m;
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.append(svgEl("rect", { class: "page", x: 0, y: 0, width: w, height: h }));
  const fs = Math.max(h / 45, 4);
  for (const r of report) {
    const x = r.rect[0] - x0 + m;
    const y = h - (r.rect[1] - y0 + m) - r.rect[3]; // flip: PDF y grows upward
    svg.append(svgEl("rect", { class: "box", x, y, width: r.rect[2], height: r.rect[3] }));
    svg.append(svgEl("text", { x: x + 2, y: Math.max(y - m / 8, fs), "font-size": fs }, r.name));
  }
}

// Save guard: the server's PUT replaces a template that has only pending versions and refuses
// nothing for pending-only bodies, so the UI checks the stored template first.
async function smpSaveAndLearn() {
  if (!smp.draft) return;
  const id = smp.draft.id;
  smpError("");
  $("smp-confirm").hidden = true;
  $("smp-save").disabled = true;
  try {
    // the list endpoint, not GET by id: a 404 would show as a console error
    const { templates } = await api("GET", "v1/templates");
    const listed = templates.find((t) => t.id === id);
    const existing = listed ? { versions: listed.versions } : null;
    if (!existing) {
      await smpDoSave();
      return;
    }
    const versions = existing.versions || [];
    if (versions.some((v) => v.status === "approved")) {
      smpError(`Template "${id}" already exists with approved versions. Use another id, or edit it in the Templates tab.`);
    } else {
      $("smp-confirm-text").textContent = `Template "${id}" already exists with ${versions.length} pending version(s). Saving replaces it and drops them.`;
      $("smp-confirm").hidden = false;
    }
  } catch (e) {
    smpError(e.message);
  } finally {
    $("smp-save").disabled = false;
  }
}

async function smpDoSave() {
  const id = smp.draft.id;
  const path = `v1/templates/${encodeURIComponent(id)}`;
  $("smp-save").disabled = true;
  $("smp-confirm-yes").disabled = true;
  try {
    await api("PUT", path, { contentType: "application/json", body: JSON.stringify(smp.draft) });
    const fd = new FormData();
    for (const f of smp.files) fd.append("samples[]", f, f.name);
    const res = await api("POST", `${path}/learn`, { body: fd });
    $("smp-confirm").hidden = true;
    $("smp-status").textContent = `Saved. Added candidates: ${res.added.join(", ") || "none"}.`;
    $("smp-skipped").firstChild.textContent = `Skipped samples: ${res.skipped}`;
    selectedId = id;
    selectTab("templates");
    $("tpl-status").textContent = `Learned from samples: ${res.added.length} candidate(s) added, ${res.skipped} skipped.`;
  } catch (e) {
    smpError(e.message);
  } finally {
    $("smp-save").disabled = false;
    $("smp-confirm-yes").disabled = false;
  }
}

function smpInit() {
  const input = $("smp-files");
  const drop = $("smp-drop");
  drop.addEventListener("click", () => input.click());
  drop.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      input.click();
    }
  });
  input.addEventListener("change", () => smpSetFiles(input.files));
  drop.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    drop.classList.add("over");
  });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (ev) => {
    ev.preventDefault();
    drop.classList.remove("over");
    smpSetFiles(ev.dataTransfer.files);
  });
  $("smp-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    smpGenerate(false);
  });
  $("smp-largest").addEventListener("click", () => smpGenerate(true));
  $("smp-reset").addEventListener("click", () => {
    input.value = "";
    smpSetFiles([]);
  });
  $("smp-save").addEventListener("click", smpSaveAndLearn);
  $("smp-confirm-yes").addEventListener("click", smpDoSave);
  $("smp-confirm-no").addEventListener("click", () => {
    $("smp-confirm").hidden = true;
  });
  tabs.samples.onShow = smpShow;
}

// ---------------------------------------------------------------- test file tab

const SEVERITY_ORDER = ["REJECT", "QUARANTINE", "WARN", "INFO"];
const tst = { raw: "" };

export function sortFindings(findings) {
  const rank = (s) => {
    const i = SEVERITY_ORDER.indexOf(s);
    return i < 0 ? SEVERITY_ORDER.length : i;
  };
  return [...findings].sort((a, b) => rank(a.severity) - rank(b.severity) || a.code.localeCompare(b.code));
}

// Field findings (check "fields") carry the field name first: "name" or "name (why)";
// EXPECTED_MISSING carries a comma list of names. BOILERPLATE_MISMATCH has no field.
export function fieldResults(findings) {
  const out = new Map();
  for (const f of findings) {
    if (f.check !== "fields" || f.code === "BOILERPLATE_MISMATCH") continue;
    const names = f.code === "EXPECTED_MISSING" ? String(f.detail || "").split(",") : [String(f.detail || "").split(" (")[0]];
    for (const n of names.map((x) => x.trim()).filter(Boolean)) {
      if (!out.has(n)) out.set(n, []);
      out.get(n).push(f.code);
    }
  }
  return out;
}

// The response is the verdict, or {verdict, attestation?, inventory?}.
export function splitResponse(body) {
  if (body && body.verdict && typeof body.verdict === "object" && !body.status) {
    return { verdict: body.verdict, attestation: body.attestation, inventory: body.inventory };
  }
  return { verdict: body, attestation: undefined, inventory: undefined };
}

function tstShow() {
  const ok = state.info && hasScope("verify");
  $("tst-run").disabled = !ok;
  if (state.info && !ok) showError("This token cannot verify files (needs verify).");
  $("tst-rules-box").hidden = !(state.info && state.info.inlineRules && hasScope("verify:inline-rules"));
  $("tst-attest-box").hidden = !(state.info && state.info.integrity);
  if (!state.info || !hasScope("templates:read")) return;
  api("GET", "v1/templates")
    .then(({ templates }) => {
      const sel = $("tst-template");
      const keep = sel.value;
      sel.replaceChildren(el("option", { value: "" }, "all templates"));
      for (const t of templates) sel.append(el("option", { value: t.id }, t.id));
      sel.value = templates.some((t) => t.id === keep) ? keep : "";
    })
    .catch((e) => showError(e.message));
}

function tstError(text) {
  const b = $("tst-error");
  b.textContent = text;
  b.hidden = !text;
}

async function tstRun(ev) {
  ev.preventDefault();
  tstError("");
  $("tst-result").hidden = true;
  const file = $("tst-file").files[0];
  if (!file) return tstError("Choose a PDF file first.");
  const expected = $("tst-expected").value.trim();
  if (expected) {
    try {
      const parsed = JSON.parse(expected);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
    } catch {
      return tstError("Expected values must be a JSON object.");
    }
  }
  const fd = new FormData();
  fd.append("file", file, file.name);
  if ($("tst-template").value) fd.append("template_id", $("tst-template").value);
  if (expected) fd.append("expected", expected);
  const rules = $("tst-rules").value.trim();
  if (rules && !$("tst-rules-box").hidden) fd.append("rules", rules);
  if (!$("tst-attest-box").hidden && $("tst-attest").checked) fd.append("attest", "true");
  if ($("tst-inventory").checked) fd.append("inventory", "true");
  $("tst-run").disabled = true;
  $("tst-status").textContent = "Evaluating...";
  try {
    const { data, headers } = await api("POST", "v1/verify", { body: fd, headers: true });
    await tstRender(splitResponse(data), headers.has("signature"));
  } catch (e) {
    tstError(e.message);
  } finally {
    $("tst-status").textContent = "";
    $("tst-run").disabled = !hasScope("verify");
  }
}

function fact(dl, label, value) {
  dl.append(el("dt", {}, label), el("dd", {}, value));
}

async function tstRender({ verdict: v, attestation, inventory }, signed) {
  const badge = $("tst-badge");
  badge.textContent = v.status;
  badge.className = `badge ${String(v.status).toLowerCase()}`;
  const src = $("tst-rules-src");
  src.textContent = `rules: ${v.rulesSource}`;
  src.className = v.rulesSource === "inline" ? "tag inline" : "tag";
  src.hidden = !v.rulesSource;
  $("tst-signed").hidden = !signed;
  const dl = $("tst-summary");
  clear(dl);
  const sig = v.signal || {};
  fact(dl, "Signal", `${sig.level || "none"}, handling ${sig.handling || "none"}`);
  fact(dl, "Categories", (sig.categories || []).join(", ") || "none");
  fact(dl, "Template", v.templateId ? `${v.templateId} (version ${v.templateVersion})` : "no match");
  fact(dl, "TLSH distance", v.tlshDistance === null || v.tlshDistance === undefined ? "n/a" : String(v.tlshDistance));
  fact(dl, "Size", `${v.size} bytes`);
  fact(dl, "SHA-256", v.sha256 || "");

  const findings = sortFindings(v.findings || []);
  $("tst-nofindings").hidden = findings.length > 0;
  const fb = $("tst-findings").tBodies[0];
  clear(fb);
  for (const f of findings) {
    const sev = el("td", { class: `sev-${String(f.severity).toLowerCase()}` }, f.severity);
    fb.append(el("tr", {}, cell(f.code), sev, cell(f.check), cell(f.detail || "")));
  }
  await tstRenderFields(v, findings);
  tstRenderDurations(v.durationsMs || {});
  tst.raw = JSON.stringify(v, null, 2);
  $("tst-raw").textContent = tst.raw;
  $("tst-copied").textContent = "";
  for (const [id, data] of [["tst-attestation", attestation], ["tst-inventory-out", inventory]]) {
    const box = $(id);
    box.hidden = data === undefined;
    if (data !== undefined) box.querySelector("pre").textContent = JSON.stringify(data, null, 2);
  }
  $("tst-result").hidden = false;
}

// Passing fields are shown only when the fields check ran (durationsMs.fields is present) and
// the matched template's current field list is readable. Otherwise nothing is called a pass.
async function tstRenderFields(v, findings) {
  const failed = fieldResults(findings);
  const ran = v.durationsMs !== undefined && v.durationsMs !== null && "fields" in v.durationsMs;
  let names = [];
  if (ran && v.templateId && hasScope("templates:read")) {
    try {
      const tpl = await api("GET", `v1/templates/${encodeURIComponent(v.templateId)}`);
      names = (tpl.fields || []).map((f) => f.name);
    } catch {
      names = [];
    }
  }
  const body = $("tst-fields").tBodies[0];
  clear(body);
  const all = [...new Set([...names, ...failed.keys()])];
  if (!ran) $("tst-fields-note").textContent = "Fields were not checked in this run.";
  else if (names.length) $("tst-fields-note").textContent = "Derived from the findings and the current field list of the matched template (it may have changed since the run).";
  else $("tst-fields-note").textContent = "No template field list: only fields with findings are shown.";
  for (const n of all) {
    const codes = failed.get(n) || [];
    body.append(el("tr", {}, cell(n), el("td", { class: codes.length ? "sev-reject" : "" }, codes.length ? "fail" : "pass"), cell(codes.join(", "))));
  }
}

// Bars are SVG rects: width is a viewBox unit, so no style attributes are needed.
function tstRenderDurations(durations) {
  const svg = $("tst-durations");
  clear(svg);
  const rows = Object.entries(durations);
  const max = Math.max(1, ...rows.map(([, ms]) => ms));
  const rowH = 8;
  svg.setAttribute("viewBox", `0 0 100 ${Math.max(rows.length, 1) * rowH + 2}`);
  rows.forEach(([name, ms], i) => {
    const y = 1 + i * rowH;
    svg.append(svgEl("text", { x: 1, y: y + 5 }, name));
    svg.append(svgEl("rect", { x: 28, y: y + 1, width: Math.max((ms / max) * 50, 0.5), height: 5 }));
    svg.append(svgEl("text", { x: 80, y: y + 5 }, `${ms} ms`));
  });
}

async function tstCopy() {
  try {
    await navigator.clipboard.writeText(tst.raw);
    $("tst-copied").textContent = "Copied.";
  } catch {
    const range = document.createRange();
    range.selectNodeContents($("tst-raw"));
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    $("tst-copied").textContent = "Copy is blocked here: the text is selected, press Ctrl+C.";
  }
}

function tstInit() {
  $("tst-form").addEventListener("submit", tstRun);
  $("tst-copy").addEventListener("click", tstCopy);
  tabs.test.onShow = tstShow;
}

// ---------------------------------------------------------------- start

async function start() {
  try {
    const res = await fetch("config.json", { cache: "no-store" });
    if (res.ok) state.config = { ...state.config, ...(await res.json()) };
  } catch {
    // keep the defaults
  }
  for (const key of Object.keys(tabs)) $(`tab-${key}`).addEventListener("click", () => selectTab(key));
  $("token-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    writeToken($("token-input").value.trim());
    $("token-input").value = "";
    refreshIdentity();
  });
  $("token-clear").addEventListener("click", () => {
    writeToken("");
    refreshIdentity();
  });
  $("tpl-refresh").addEventListener("click", loadList);
  $("tpl-save").addEventListener("click", saveTemplate);
  $("approve-form").addEventListener("submit", submitApprove);
  $("approve-cancel").addEventListener("click", () => {
    approving = null;
    $("approve-form").hidden = true;
  });
  smpInit();
  tstInit();
  selectTab("templates");
  await refreshIdentity();
}

start();
