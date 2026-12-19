// Toasts: the server sends `HX-Trigger: {"toast": {"text", "kind", "undo": {"url", "values", "target"}}}`.
(function () {
  "use strict";
  var SHOW_MS = 8000;
  function show(d) {
    var region = document.getElementById("toasts");
    if (!region || typeof d.text !== "string") {
      return;
    }
    var el = document.createElement("div");
    el.className = "toast " + (d.kind === "error" ? "error" : "ok");
    var text = document.createElement("span");
    text.textContent = d.text;
    el.appendChild(text);
    var timer = null;
    function close() {
      window.clearTimeout(timer);
      el.remove();
    }
    if (d.undo && typeof d.undo.url === "string" && window.htmx) {
      var undo = document.createElement("button");
      undo.type = "button";
      undo.className = "btn ghost";
      undo.textContent = typeof d.undo.label === "string" ? d.undo.label : "Undo";
      undo.addEventListener("click", function () {
        window.htmx.ajax("POST", d.undo.url, {
          target: d.undo.target || "#main",
          swap: "outerHTML",
          values: d.undo.values || {},
        });
        close();
      });
      el.appendChild(undo);
    }
    region.appendChild(el);
    timer = window.setTimeout(close, SHOW_MS);
  }
  document.addEventListener("toast", function (event) {
    show(event.detail || {});
  });
  // The server could not be reached at all: no response, so no responseError.
  document.addEventListener("htmx:sendError", function () {
    show({ text: "No connection to asn-blocker. Nothing was saved.", kind: "error" });
  });
  document.addEventListener("htmx:timeout", function () {
    show({ text: "asn-blocker did not answer in time.", kind: "error" });
  });
  // A failed request without a toast of its own (CSRF, sign-in, server error) still tells the user.
  document.addEventListener("htmx:responseError", function (event) {
    var xhr = event.detail.xhr;
    if (xhr.getResponseHeader("HX-Trigger")) {
      return;
    }
    var text = (xhr.responseText || "").trim().slice(0, 200);
    show({ text: text || "The request failed (" + xhr.status + ").", kind: "error" });
  });
})();
