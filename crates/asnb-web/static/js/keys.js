// Keyboard help for pages: arrow keys move between rows of a table, Escape closes a server-sent dialog, and after
// a link to another page the focus goes to the page heading.
(function () {
  "use strict";
  var FOCUSABLE = "input:not([type=hidden]), button, a[href], select, textarea";

  function cellTarget(cell, index) {
    var items = cell ? cell.querySelectorAll(FOCUSABLE) : [];
    return items.length === 0 ? null : items[Math.min(index, items.length - 1)];
  }

  document.addEventListener("keydown", function (event) {
    var key = event.key;
    var t = event.target;
    if (key === "Escape") {
      var open = document.querySelector("#dialog dialog[open]");
      if (open) {
        open.remove();
      }
      return;
    }
    if ((key !== "ArrowDown" && key !== "ArrowUp") || event.altKey || event.ctrlKey || event.metaKey) {
      return;
    }
    if (!t.closest || t.matches("select, textarea, input[type=number], input[type=search]") || t.closest("dialog")) {
      return;
    }
    var cell = t.closest("td");
    var row = cell && cell.parentElement;
    var table = row && row.closest("table");
    if (!table || !table.matches(":not(.why)")) {
      return;
    }
    var cells = Array.prototype.indexOf.call(row.children, cell);
    var index = Array.prototype.indexOf.call(cell.querySelectorAll(FOCUSABLE), t);
    var rows = Array.prototype.filter.call(table.querySelectorAll("tbody > tr"), function (r) {
      return cellTarget(r.children[cells], 0) !== null;
    });
    var at = rows.indexOf(row) + (key === "ArrowDown" ? 1 : -1);
    if (at < 0 || at >= rows.length) {
      return;
    }
    event.preventDefault();
    cellTarget(rows[at].children[cells], Math.max(index, 0)).focus();
  });

  // A dialog that the server sent takes the focus: the button marked autofocus (Cancel or Close), else the first control.
  document.addEventListener("htmx:afterSettle", function (event) {
    var host = event.target;
    if (!host || host.id !== "dialog") {
      return;
    }
    var target = host.querySelector("dialog[open] [autofocus]") || host.querySelector("dialog[open] " + FOCUSABLE);
    if (target) {
      target.focus();
      // a closing native dialog (the palette) hands focus back to where it came from; take it again afterwards
      window.setTimeout(function () {
        if (target.isConnected && !host.contains(document.activeElement)) {
          target.focus();
        }
      }, 0);
    }
  });

  // The apply bar links to the running run; on that run's own page it is redundant, so it hides itself there.
  function markHere() {
    var host = document.getElementById("apply-bar");
    var link = host && host.querySelector("a[href^='/runs/']");
    if (host) {
      host.setAttribute("data-here", link && link.getAttribute("href") === window.location.pathname ? "true" : "false");
    }
  }
  document.addEventListener("DOMContentLoaded", markHere);
  document.addEventListener("htmx:afterSettle", markHere);
  document.addEventListener("htmx:sseMessage", markHere);

  // Not on a reload, back or the first visit: a reader who has just followed a link starts at the heading.
  document.addEventListener("DOMContentLoaded", function () {
    var nav = window.performance && performance.getEntriesByType ? performance.getEntriesByType("navigation")[0] : null;
    var same = document.referrer && new URL(document.referrer).origin === window.location.origin;
    if (!same || (nav && nav.type !== "navigate")) {
      return;
    }
    var h1 = document.querySelector("#main h1");
    if (h1) {
      h1.setAttribute("tabindex", "-1");
      h1.focus({ preventScroll: true });
    }
  });
})();
