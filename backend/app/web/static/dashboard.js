"use strict";

// Discard the spent authorization code and state from this history entry.
if (window.location.pathname === "/auth/callback") {
  window.history.replaceState(null, "", "/");
}

const byId = id => document.getElementById(id);
const logout = byId("logout");
const notice = byId("notice");
const timer = byId("time");
const csrf = document.querySelector('meta[name="ztx-csrf-token"]').content;
const paths = {records: "/a/records", items: "/b/items"};
const icon = document.createElement("link");
icon.rel = "icon";
icon.href = "/static/ztx.svg";
document.head.append(icon);

let busy = false;
let ended = false;

// Enhance navigation without changing the initial disabled request controls.
function navigationButton(element, label, action) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = element.className;
  button.setAttribute("aria-label", label);
  button.append(...element.childNodes);
  element.replaceWith(button);
  button.addEventListener("click", action);
  return button;
}

const skip = document.createElement("a");
skip.className = "skip";
skip.href = "#workspace";
skip.textContent = "Skip to content";
document.body.prepend(skip);
skip.addEventListener("click", event => {
  event.preventDefault();
  if (mobile.matches) setMenu(false);
  byId("workspace").focus({preventScroll: true});
  window.scrollTo(0, 0);
});

const mobile = window.matchMedia("(max-width: 760px)");
const sidebar = byId("sidebar");
const menu = navigationButton(document.querySelector(".menu"), "Toggle navigation",
  () => {
    setMenu(sidebar.hidden);
    if (!sidebar.hidden) sidebar.querySelector("[aria-current]").focus();
  });
menu.setAttribute("aria-controls", "sidebar");

function setMenu(open) {
  sidebar.hidden = !open;
  if (open && mobile.matches) window.scrollTo(0, 0);
  document.body.classList.toggle("expanded", open);
  menu.setAttribute("aria-expanded", String(open));
}

function navigate(view) {
  for (const button of document.querySelectorAll("nav button[data-view]")) {
    const active = button.dataset.view === view;
    byId(button.dataset.view).hidden = !active;
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  if (mobile.matches) setMenu(false);
  byId(view).querySelector("h1").focus({preventScroll: true});
  window.scrollTo(0, 0);
}

for (const element of document.querySelectorAll("[data-view]")) {
  const view = element.dataset.view;
  const button = navigationButton(element, element.textContent, () => navigate(view));
  button.dataset.view = view;
  button.setAttribute("aria-controls", view);
  if (view === "overview") button.setAttribute("aria-current", "page");
}
for (const element of document.querySelectorAll("[data-service]")) {
  const key = element.dataset.service;
  navigationButton(element, "Open " + element.querySelector("span").firstChild.textContent, () => {
    navigate("services");
    byId(key + "-method").focus();
  });
}

const username = document.querySelector("#session bdi").textContent;
document.querySelector(".profile bdi").textContent = username;
navigationButton(document.querySelector(".profile"), "View session details", () => navigate("session"));
if (username !== "Unavailable") byId("greeting").textContent = ", " + username;
byId("trust-copy").textContent = document.querySelector("#session div:last-child dd").textContent;
if (byId("trust-copy").textContent === "Trusted") {
  byId("mark").setAttribute("d", "M8 12l3 3 5-6");
} else {
  document.querySelector(".seal").classList.add("neutral");
}
setMenu(!mobile.matches);
mobile.addEventListener("change", () => {
  if (mobile.matches && sidebar.contains(document.activeElement)) menu.focus();
  setMenu(!mobile.matches);
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !byId("confirm-write").open && !sidebar.hidden &&
      (mobile.matches || sidebar.contains(event.target) || event.target === menu)) {
    setMenu(false);
    menu.focus();
  }
});

const examples = document.querySelector(".examples");
if (examples) {
  const demo = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = "Demo mode · " + examples.querySelector("[aria-current]").textContent;
  demo.append(summary, examples);
  document.querySelector("main").prepend(demo);
  document.querySelector(".kicker").hidden = true;
}

function controls() {
  for (const id of Object.keys(paths)) {
    byId(id).disabled = byId(id + "-method").disabled = busy || ended;
  }
  logout.disabled = busy;
}

function message(text) {
  if (mobile.matches) setMenu(false);
  notice.hidden = false;
  notice.textContent = text;
}

function sessionAlert(title, help) {
  byId("session-title").textContent = title;
  byId("session-help").textContent = help;
  byId("session-alert").hidden = false;
}

function endSession(title) {
  ended = true;
  if (writeDialog.open) writeDialog.close("cancel");
  timer.textContent = "Ended";
  timer.dataset.state = "ended";
  sessionAlert(title, "Requests are disabled. Sign out, then sign in again to continue.");
  controls();
}

function tick() {
  if (ended || !timer.dataset.expiry) return;
  const seconds = Math.ceil(Number(timer.dataset.expiry) - Date.now() / 1000);
  if (seconds <= 0) return endSession("Session expired");
  if (seconds <= 30 && !timer.dataset.state) {
    timer.dataset.state = "warning";
    sessionAlert("Session ending soon", "You have 30 seconds or less. Sign in again after expiry.");
  }
  timer.textContent = [Math.floor(seconds / 60), seconds % 60]
    .map(n => String(n).padStart(2, "0")).join(":");
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) tick();
});

const guidance = {
  "csrf validation failed": "Sign out and start a fresh session before sending another write.",
  "unknown resource or method": "Check the selected service and operation.",
  "untrusted device": "Use a registered lab device and sign in again.",
  "outside access window": "Request access during the permitted hours.",
  "no rule grants this action (deny by default)": "Ask the administrator to review your role for this operation.",
  "identity service unavailable": "The gateway could not verify your identity. Try later.",
  "policy engine unavailable": "The policy service is unavailable. Try later.",
  "policy evaluation error": "Ask the administrator to check the policy using the request ID.",
  "audit storage unavailable": "The audit write was not confirmed. The gateway stopped forwarding.",
  "upstream connection error": "Check the service and its logs before repeating a write.",
  "upstream timeout": "The service did not respond in time. Verify the outcome before repeating a write."
};

const reasons = {
  400: ["csrf validation failed"],
  401: ["missing token", "invalid token", "token expired", "session not active"],
  403: ["unknown resource or method", "untrusted device", "outside access window",
        "no rule grants this action (deny by default)"],
  502: ["upstream connection error"],
  503: ["policy evaluation error", "identity service unavailable",
        "policy engine unavailable", "audit storage unavailable"],
  504: ["upstream timeout"]
};

async function classify(response, id) {
  if (response.ok) return ["pass", "Request succeeded", "The service returned a successful response."];
  const type = response.headers.get("Content-Type") || "";
  if (id && /^application\/json(?:;|$)/i.test(type)) {
    let body;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    if (body?.verdict === "DENY" && body.request_id === id &&
        Object.keys(body).length === 3 && reasons[response.status]?.includes(body.reason)) {
      const title = {
        400: "CSRF check failed", 401: "Authentication required", 403: "Access denied",
        502: "Upstream connection failed", 503: "Gateway unavailable", 504: "Upstream timeout"
      };
      if (response.status === 401) {
        endSession(body.reason === "token expired" ? "Session expired" : "Sign-in required");
      }
      return [response.status === 403 ? "deny" : "error", title[response.status], body.reason];
    }
  }
  return ["error", "HTTP error", "The HTTP status alone does not identify the policy decision."];
}

const services = {records: "Service A", items: "Service B"};
const writeDialog = byId("confirm-write");
const ist = new Intl.DateTimeFormat("en-IN", {
  timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", second: "2-digit",
  hourCycle: "h23"
});

function actionButton(text, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = text;
  button.addEventListener("click", handler);
  return button;
}

const cancel = actionButton("Cancel", () => writeDialog.close("cancel"));
cancel.autofocus = true;
byId("write-actions").append(cancel, actionButton("Send write", () => writeDialog.close("send")));

function confirmWrite(key, body) {
  if (typeof writeDialog.showModal !== "function") {
    message("This browser cannot display the confirmation. No request was sent.");
    return false;
  }
  byId("write-service").textContent = services[key];
  byId("write-path").textContent = paths[key];
  byId("write-body").textContent = body;
  // Escape leaves returnValue unchanged, so reset it before every prompt.
  writeDialog.returnValue = "cancel";
  writeDialog.showModal();
  return new Promise(resolve => {
    writeDialog.addEventListener("close", () => resolve(writeDialog.returnValue === "send"),
      {once: true});
  });
}

function traceRow(id) {
  const row = document.createElement("div");
  row.className = "trace-row";
  if (!id) {
    row.textContent = "Request ID unavailable";
    return row;
  }
  const label = document.createElement("small");
  label.textContent = "Request ID";
  const value = document.createElement("code");
  value.textContent = id;
  const feedback = document.createElement("span");
  feedback.setAttribute("role", "status");
  const copy = actionButton("Copy ID", async () => {
    try {
      await navigator.clipboard.writeText(id);
      feedback.textContent = "Copied";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(value);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      feedback.textContent = "Copy the selected ID manually.";
    }
    setTimeout(() => { feedback.textContent = ""; }, 3500);
  });
  copy.setAttribute("aria-label", "Copy ID ending in " + id.slice(-6));
  row.append(label, value, copy, feedback);
  return row;
}

function showResult(key, method, elapsed, status, id, [kind, label, detail]) {
  const operation = method + " " + paths[key];
  const time = new Date();
  byId("request-service").textContent = services[key];
  byId("request-operation").textContent = operation;
  byId("request-duration").textContent = elapsed + " ms";
  byId("request-time").textContent = ist.format(time);
  byId("request-time").title = time.toISOString();
  byId("request-info").hidden = false;
  byId("status").dataset.kind = kind;
  byId("status").textContent = status;
  byId("outcome").textContent = label;
  byId("outcome").dataset.kind = kind;
  byId("result").textContent = operation + " · " + detail;
  byId("trace").replaceChildren(traceRow(id));
  const hint = guidance[detail] || "";
  byId("advice").textContent = hint;
  byId("advice").hidden = !hint;
  const row = document.createElement("li");
  for (const value of [operation, label, status]) {
    const cell = document.createElement("span");
    cell.textContent = value;
    row.append(cell);
  }
  const stamp = document.createElement("time");
  stamp.dateTime = time.toISOString();
  stamp.textContent = ist.format(time);
  const info = document.createElement("small");
  info.textContent = detail + " · " + elapsed + " ms";
  row.append(stamp, info, traceRow(id));
  row.dataset.kind = kind;
  byId("empty").hidden = true;
  byId("snapshot").textContent = operation + " · " + label + " · " + status;
  byId("snapshot").dataset.kind = kind;
  const list = byId("entries");
  list.prepend(row);
  if (list.children.length > 5) list.lastChild.remove();
  byId("history").hidden = false;
  if (mobile.matches && !byId("services").hidden && sidebar.hidden) {
    byId("last").closest(".panel").scrollIntoView({block: "start"});
  }
}

async function check(key) {
  tick();
  if (busy || ended || writeDialog.open) return;
  const path = paths[key];
  const method = byId(key + "-method").value;
  if (!["GET", "POST"].includes(method)) return;
  const operation = method + " " + path;
  const options = {method, mode: "same-origin", credentials: "same-origin",
                   cache: "no-store", redirect: "error"};
  if (method === "POST") {
    const body = JSON.stringify({message: "ZeroTrustX demo"});
    if (!await confirmWrite(key, body)) return;
    tick();
    if (ended || busy) return;
    options.body = body;
    options.headers = {"X-CSRF-Token": csrf, "Content-Type": "application/json"};
  }
  busy = true;
  controls();
  byId("advice").hidden = true;
  byId("request-info").hidden = true;
  byId("status").dataset.kind = "";
  byId("status").textContent = "Pending";
  byId("outcome").dataset.kind = "";
  byId("outcome").textContent = "Checking access…";
  byId("trace").textContent = "";
  byId("result").textContent = operation;
  const start = performance.now();
  const elapsed = () => Math.round(performance.now() - start);
  try {
    options.signal = AbortSignal.timeout(15000);
    const response = await fetch(path, options);
    const raw = response.headers.get("X-Request-ID");
    const id = /^[a-f0-9]{32}$/.test(raw) ? raw : "";
    const result = await classify(response, id);
    showResult(key, method, elapsed(), "HTTP " + response.status, id, result);
  } catch {
    showResult(key, method, elapsed(), "Unknown", "", ["error", "Response unavailable",
      "The outcome is unknown. Check the service before repeating a write."]);
  } finally {
    busy = false;
    controls();
  }
}

logout.addEventListener("click", async () => {
  if (busy) return;
  notice.hidden = true;
  busy = true;
  controls();
  try {
    const response = await fetch("/auth/logout", {
      method: "POST", credentials: "same-origin", redirect: "error",
      headers: {"X-CSRF-Token": csrf}, signal: AbortSignal.timeout(15000)
    });
    if (response.status === 401) {
      endSession("Local session unavailable");
      message("Local logout could not be confirmed. Continue to Keycloak to sign out.");
      const link = document.createElement("a");
      link.href = logout.dataset.url;
      link.textContent = "Open Keycloak sign-out";
      link.rel = "noreferrer";
      notice.append(" ", link);
      busy = false;
      controls();
      return;
    }
    if (response.status !== 204) throw new Error();
    ended = true;
    sessionAlert("Gateway session closed", "Continue to Keycloak to finish signing out.");
    window.location.replace(logout.dataset.url);
  } catch {
    message("Sign-out was not confirmed. Please try again.");
    busy = false;
    controls();
  }
});

for (const id of Object.keys(paths)) {
  byId(id).addEventListener("click", () => check(id));
}
window.addEventListener("pageshow", event => {
  if (event.persisted) window.location.replace("/");
});
tick();
controls();
setInterval(tick, 1000);
