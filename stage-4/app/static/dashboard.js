"use strict";
(function () {
  var PAGE = 50;
  var els = {
    form: document.getElementById("controls"),
    token: document.getElementById("token"),
    ecosystem: document.getElementById("ecosystem"),
    open: document.getElementById("open"),
    refresh: document.getElementById("refresh"),
    status: document.getElementById("status"),
    error: document.getElementById("error"),
    fleet: document.getElementById("fleet"),
    list: document.getElementById("exposures"),
    empty: document.getElementById("empty"),
    more: document.getElementById("more")
  };
  var SUMMARY = {
    day: "summary-day", open_exposures: "summary-open-exposures", overdue: "summary-overdue",
    exploited_open: "summary-exploited-open", risk: "summary-risk"
  };
  var latest = 0;   // the newest request; older answers are ignored

  function setStatus(text) { els.status.textContent = text; }

  function hideFleet() {
    els.fleet.hidden = true;
    els.list.textContent = "";
  }

  function showError(text) {
    hideFleet();
    els.error.textContent = text;
    els.error.hidden = false;
  }

  function clearError() {
    els.error.hidden = true;
    els.error.textContent = "";
  }

  function busy(on) {
    els.open.disabled = on;
    els.refresh.disabled = on;
  }

  function get(path, token) {
    return fetch(path, { headers: { Authorization: "Bearer " + token } });
  }

  function state(row) {
    return row.exploited ? "exploited" : row.overdue ? "overdue" : "open";
  }

  function cell(row, suffix, text, label, className) {
    var span = document.createElement("span");
    if (suffix) {
      span.setAttribute("data-testid", "exposure-" + row.deployment_id + "/" +
                        row.advisory_id + "-" + suffix);
    }
    if (label) { span.setAttribute("data-label", label); }
    if (className) { span.className = className; }
    span.textContent = text;
    return span;
  }

  function renderRow(row) {
    var node = document.createElement("div");
    node.className = "row";
    node.setAttribute("role", "row");
    node.setAttribute("data-testid", "exposure-" + row.deployment_id + "/" + row.advisory_id);
    var title = document.createElement("span");
    title.textContent = row.deployment_id + " / " + row.advisory_id;
    node.appendChild(title);
    node.appendChild(cell(row, "package", row.ecosystem + " " + row.package, "Package"));
    node.appendChild(cell(row, "version", row.version, "Version"));
    node.appendChild(cell(row, "due", String(row.fix_by), "Fix by day"));
    var s = state(row);
    node.appendChild(cell(row, "state", s, "State", "badge " + s));
    return node;
  }

  function render(summary, page) {
    Object.keys(SUMMARY).forEach(function (field) {
      document.querySelector('[data-testid="' + SUMMARY[field] + '"]').textContent =
        String(summary[field]);
    });
    els.list.textContent = "";
    page.exposures.slice(0, PAGE).forEach(function (row) {
      els.list.appendChild(renderRow(row));
    });
    els.empty.hidden = page.exposures.length > 0;
    els.more.hidden = !(page.has_more || page.exposures.length > PAGE);
    els.fleet.hidden = false;
  }

  function load() {
    var token = els.token.value.trim();
    var ticket = ++latest;
    if (!token) {
      showError("Enter the ops token to open the fleet.");
      setStatus("");
      return;
    }
    var query = "?limit=" + PAGE + (els.ecosystem.value ? "&ecosystem=" + els.ecosystem.value : "");
    busy(true);
    setStatus("Loading the fleet…");
    Promise.all([get("/summary", token), get("/exposures" + query, token)])
      .then(function (answers) {
        if (ticket !== latest) { return null; }
        var rejected = answers.some(function (a) { return a.status === 401 || a.status === 403; });
        if (rejected) {
          showError("That token is not the ops token, so the fleet is not shown.");
          setStatus("");
          return null;
        }
        if (!answers.every(function (a) { return a.ok; })) {
          throw new Error("The service answered " + answers.map(function (a) { return a.status; }).join(", ") + ".");
        }
        return Promise.all(answers.map(function (a) { return a.json(); }));
      })
      .then(function (data) {
        if (!data || ticket !== latest) { return; }
        clearError();
        render(data[0], data[1]);
        setStatus("Showing the fleet as of day " + data[0].day + ".");
      })
      .catch(function (problem) {
        if (ticket !== latest) { return; }
        hideFleet();
        clearError();
        setStatus("Could not load the fleet: " + problem.message + " Try Refresh.");
      })
      .then(function () { if (ticket === latest) { busy(false); } });
  }

  els.form.addEventListener("submit", function (event) { event.preventDefault(); load(); });
  els.refresh.addEventListener("click", load);
  els.ecosystem.addEventListener("change", function () {
    if (!els.fleet.hidden) { load(); }
  });
})();
