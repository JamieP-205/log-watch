// The Live page. Every 2.5 seconds it asks /api/state for the latest
// numbers and redraws the page with them. Start and Stop send a small
// JSON message to /api/start and /api/stop.

const form = document.getElementById("sites-form");
const toggle = document.getElementById("toggle");
let running = false;
let seenAlerts = 0;

// Build an element with some text in it. textContent is used on purpose:
// paths and user agents come from strangers, so they must never be read as HTML.
function make(tag, className, text) {
  const element = document.createElement(tag);
  if (className) {
    element.className = className;
  }
  if (text !== undefined) {
    element.textContent = text;
  }
  return element;
}

function showSites(sites) {
  let biggest = 1;
  for (const site of sites) {
    biggest = Math.max(biggest, site.requests);
  }
  for (const site of sites) {
    document.querySelector(`[data-count="${site.worker}"]`).textContent = site.requests;
    document.querySelector(`[data-bar="${site.worker}"]`).style.width = (site.requests / biggest * 100) + "%";
    const box = form.querySelector(`input[value="${site.worker}"]`);
    box.disabled = running;
    if (running) {
      box.checked = site.watching;
    }
  }
}

function showAlerts(alerts) {
  const list = document.getElementById("alert-list");
  document.getElementById("alerts-empty").hidden = alerts.length > 0;
  document.getElementById("alert-count").textContent = alerts.length > 0 ? alerts.length : "";
  const newOnes = alerts.length - seenAlerts;
  list.replaceChildren();
  alerts.forEach(function (alert, index) {
    const item = make("li", "alert");
    item.dataset.rule = alert.rule;
    if (index < newOnes && seenAlerts > 0) {
      item.classList.add("fresh");   // shaded until the next refresh
    }
    item.append(make("span", "alert-time num", alert.time));
    const body = make("div");
    const head = make("div", "alert-head");
    head.append(make("span", "alert-rule", alert.rule));
    head.append(make("span", "num", alert.ip));
    head.append(make("span", "alert-site", alert.site));
    body.append(head);
    body.append(make("p", "alert-detail", alert.detail));
    item.append(body);
    list.append(item);
  });
  seenAlerts = alerts.length;
}

function showRequests(recent) {
  document.getElementById("request-table").hidden = recent.length === 0;
  document.getElementById("requests-empty").hidden = recent.length > 0;
  const rows = document.getElementById("request-rows");
  rows.replaceChildren();
  for (const entry of recent) {
    const row = make("tr");
    row.append(make("td", "num", entry.time));
    row.append(make("td", "", entry.site));
    row.append(make("td", "path", entry.method + " " + entry.path));
    row.append(make("td", "n num status-" + String(entry.status)[0], entry.status));
    row.append(make("td", "num", entry.ip));
    rows.append(row);
  }
}

function show(state) {
  running = state.running;
  const status = document.getElementById("status");
  const watching = state.sites.filter(site => site.watching).length;
  if (running) {
    status.textContent = `Watching ${watching} ${watching === 1 ? "site" : "sites"} since ${state.started}`;
  } else {
    status.textContent = "Not watching";
  }
  status.classList.toggle("on", running);

  toggle.textContent = running ? "Stop watching" : "Start watching";
  toggle.classList.toggle("primary", !running);
  toggle.classList.toggle("stop", running);

  document.getElementById("checked").textContent = state.checked;
  const message = document.getElementById("message");
  message.textContent = state.message;
  message.hidden = state.message === "";

  showSites(state.sites);
  showAlerts(state.alerts);
  showRequests(state.recent);
}

async function refresh() {
  try {
    const response = await fetch("/api/state");
    show(await response.json());
  } catch (error) {
    const message = document.getElementById("message");
    message.textContent = "Lost touch with the dashboard. Is dashboard.py still running?";
    message.hidden = false;
  }
}

async function send(address, data) {
  const response = await fetch(address, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  const answer = await response.json();
  if (answer.error) {
    const message = document.getElementById("message");
    message.textContent = answer.error;
    message.hidden = false;
  }
}

form.addEventListener("submit", async function (event) {
  event.preventDefault();
  toggle.disabled = true;
  if (running) {
    await send("/api/stop", {});
  } else {
    const workers = [];
    for (const box of form.querySelectorAll("input[name=workers]:checked")) {
      workers.push(box.value);
    }
    seenAlerts = 0;
    await send("/api/start", { workers: workers });
  }
  toggle.disabled = false;
  refresh();
});

refresh();
setInterval(refresh, 2500);
