// log-watch dashboard: the small amount of JavaScript the pages need.
// Every change is sent as JSON with fetch, then the page reloads to show it.

function post(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  }).then(function (response) {
    return response.json().then(function (data) {
      if (!response.ok) { throw new Error(data.error || "That did not work (" + response.status + ")"); }
      return data;
    });
  });
}

function say(text) {
  var notice = document.getElementById("notice");
  notice.textContent = text;
  notice.classList.add("shown");
  clearTimeout(say.timer);
  say.timer = setTimeout(function () { notice.classList.remove("shown"); }, 4000);
}

function thenReload(promise, message) {
  promise.then(function () {
    if (message) { sessionStorage.setItem("notice", message); }
    location.reload();
  }).catch(function (error) { say(error.message); });
}

// Show a message saved before the last reload, such as "Acknowledged"
if (sessionStorage.getItem("notice")) {
  say(sessionStorage.getItem("notice"));
  sessionStorage.removeItem("notice");
}

// Light and dark theme
document.getElementById("theme").addEventListener("click", function () {
  var next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("theme", next);
});

document.addEventListener("click", function (event) {
  var button = event.target.closest("button");
  if (!button) { return; }

  if (button.dataset.pause) {
    var pausing = button.dataset.pause === "true";
    thenReload(post("/api/pause", { paused: pausing }), pausing ? "Paused. Nothing is being watched." : "Watching again.");
  }
  if (button.dataset.action) {
    var names = { acknowledge: "Acknowledged", resolve: "Resolved", ignore: "Ignored",
                  snooze: "Snoozed until it gets worse", reopen: "Reopened" };
    button.disabled = true;
    thenReload(post("/api/incidents/" + button.dataset.id + "/" + button.dataset.action), names[button.dataset.action]);
  }
  if (button.dataset.expectIp) {
    thenReload(post("/api/expected", { kind: "ip", value: button.dataset.expectIp, label: button.dataset.label }),
               button.dataset.expectIp + " is now expected. New requests from it will not raise incidents.");
  }
  if (button.dataset.deleteRule) {
    thenReload(post("/api/expected/" + button.dataset.deleteRule + "/delete"), "Rule removed");
  }
  if (button.hasAttribute("data-test-notification")) {
    button.disabled = true;
    post("/api/test-notification").then(function (data) {
      sessionStorage.setItem("notice", "Test sent as a " + data.method + ". It should appear in the bottom-right corner.");
      location.reload();
    }).catch(function (error) { say(error.message); button.disabled = false; });
  }
});

document.addEventListener("submit", function (event) {
  var form = event.target;
  if (form.hasAttribute("data-settings")) {
    event.preventDefault();
    var body = {};
    Array.prototype.forEach.call(form.elements, function (field) {
      if (!field.name) { return; }
      body[field.name] = field.type === "checkbox" ? field.checked : field.value;
    });
    thenReload(post("/api/settings", body), "Saved");
  }
  if (form.hasAttribute("data-add-rule")) {
    event.preventDefault();
    var data = {};
    new FormData(form).forEach(function (value, key) { data[key] = value; });
    thenReload(post("/api/expected", data), "Rule added");
  }
});

// Keep the page current. The Overview, Incidents and Sites pages swap in a fresh copy
// every 15 seconds, but never while you are using something on the page.
var live = ["overview", "incidents", "sites"].indexOf(document.body.dataset.page) !== -1;
function refresh() {
  var main = document.getElementById("main");
  var busy = document.hidden || (document.activeElement && main.contains(document.activeElement) && document.activeElement !== main);
  if (!live || busy) { return; }
  fetch(location.href).then(function (response) { return response.text(); }).then(function (html) {
    var fresh = new DOMParser().parseFromString(html, "text/html");
    main.innerHTML = fresh.getElementById("main").innerHTML;
    document.title = fresh.title;
    var badge = fresh.getElementById("nav-attention");
    var mine = document.getElementById("nav-attention");
    mine.textContent = badge.textContent;
    mine.hidden = badge.hidden;
  }).catch(function () {});
}
setInterval(refresh, 15000);
