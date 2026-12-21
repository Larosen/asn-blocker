// Command palette: Ctrl+K or Cmd+K opens it, typing filters the server-rendered list and asks the server for matching
// networks, Enter runs the selected entry.
(function () {
  "use strict";
  var IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  var IPV6 = /^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$/;
  var dlg;
  var input;
  var list;
  var dynamic;
  var none;
  var current = -1;
  var timer = null;
  var asked = 0;

  function options() {
    return Array.prototype.filter.call(list.querySelectorAll('[role="option"]'), function (el) {
      return !el.hidden;
    });
  }

  // Every entry has an id, so the input can name the selected one.
  function prepare() {
    Array.prototype.forEach.call(list.querySelectorAll('[role="option"]'), function (el, i) {
      el.id = "cmdk-opt-" + i;
    });
  }

  function dropNetworks() {
    Array.prototype.forEach.call(list.querySelectorAll("[data-network]"), function (el) {
      el.remove();
    });
  }

  function tellNone() {
    none.hidden = options().length > 0 || timer !== null;
  }

  // The networks go under the pages, so an entry that is already selected stays where it is.
  function lookUp(q) {
    asked += 1;
    var mine = asked;
    window.clearTimeout(timer);
    timer = null;
    dropNetworks();
    if (q.length < 2 || IPV4.test(q) || IPV6.test(q)) {
      return;
    }
    timer = window.setTimeout(function () {
      fetch("/palette?q=" + encodeURIComponent(q), { credentials: "same-origin" })
        .then(function (r) {
          return r.ok ? r.text() : "";
        })
        .catch(function () {
          return "";
        })
        .then(function (html) {
          if (mine !== asked) {
            return;
          }
          timer = null;
          var box = document.createElement("ul");
          box.innerHTML = html;
          Array.prototype.slice.call(box.children).forEach(function (el) {
            el.setAttribute("data-network", "");
            list.appendChild(el);
          });
          prepare();
          select(Math.max(current, 0));
          tellNone();
        });
    }, 150);
  }

  function select(index) {
    var items = options();
    items.forEach(function (el) {
      el.setAttribute("aria-selected", "false");
    });
    current = items.length === 0 ? -1 : (index + items.length) % items.length;
    if (current >= 0) {
      items[current].setAttribute("aria-selected", "true");
      items[current].scrollIntoView({ block: "nearest" });
      input.setAttribute("aria-activedescendant", items[current].id);
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  function filter() {
    var q = input.value.trim().toLowerCase();
    var isIp = IPV4.test(q) || IPV6.test(q);
    dynamic.hidden = !isIp;
    dynamic.textContent = "Check IP " + input.value.trim();
    dynamic.dataset.get = "/check?ip=" + encodeURIComponent(input.value.trim());
    Array.prototype.forEach.call(list.querySelectorAll('[role="option"]'), function (el) {
      if (el === dynamic || el.hasAttribute("data-network")) {
        return;
      }
      el.hidden = isIp || (q !== "" && el.textContent.toLowerCase().indexOf(q) === -1);
    });
    var group = null;
    var shown = 0;
    Array.prototype.forEach.call(list.children, function (el) {
      if (el.classList.contains("cmdk-group")) {
        if (group) {
          group.hidden = shown === 0;
        }
        group = el;
        shown = 0;
      } else if (!el.hidden) {
        shown += 1;
      }
    });
    if (group) {
      group.hidden = shown === 0;
    }
    lookUp(q);
    select(0);
    tellNone();
  }

  function open() {
    if (!dlg || dlg.open) {
      return;
    }
    input.value = "";
    filter();
    dlg.showModal();
    input.focus();
  }

  function run(el) {
    if (!el) {
      return;
    }
    dlg.close();
    if (el.dataset.href) {
      window.location.assign(el.dataset.href);
    } else if (el.dataset.get && window.htmx) {
      window.htmx.ajax("GET", el.dataset.get, { target: "#dialog", swap: "innerHTML" });
    } else if (el.dataset.theme) {
      var select = document.getElementById("theme");
      if (select) {
        select.value = el.dataset.theme;
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    dlg = document.getElementById("cmdk");
    if (!dlg) {
      return;
    }
    input = document.getElementById("cmdk-input");
    list = document.getElementById("cmdk-list");
    dynamic = document.createElement("li");
    dynamic.setAttribute("role", "option");
    dynamic.hidden = true;
    list.insertBefore(dynamic, list.firstChild);
    none = document.getElementById("cmdk-none");
    prepare();
    input.addEventListener("input", filter);
    input.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        select(current + 1);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        select(current - 1);
      } else if (event.key === "Enter") {
        event.preventDefault();
        run(options()[current]);
      }
    });
    list.addEventListener("click", function (event) {
      var el = event.target.closest('[role="option"]');
      if (el) {
        run(el);
      }
    });
    dlg.addEventListener("click", function (event) {
      if (event.target === dlg) {
        dlg.close();
      }
    });
    var button = document.querySelector(".palette-open");
    if (button) {
      button.addEventListener("click", open);
    }
  });

  document.addEventListener("keydown", function (event) {
    if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "k") {
      event.preventDefault();
      open();
    }
  });
})();
