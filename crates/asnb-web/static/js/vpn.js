// VPN provider page: a country filter, a select-all toggle per continent, and a live "n selected" count.
(function () {
  "use strict";

  function countSelected(form) {
    var n = form.querySelectorAll('input[name="country"][type="checkbox"]:checked').length;
    var extra = form.querySelectorAll('input[name="country"][type="hidden"]').length;
    var status = form.querySelector('[role="status"]');
    if (status) {
      status.textContent = n + extra + " selected";
    }
    Array.prototype.forEach.call(form.querySelectorAll("fieldset.continent"), function (set) {
      var boxes = set.querySelectorAll('input[type="checkbox"]');
      var on = set.querySelectorAll('input[type="checkbox"]:checked').length;
      var hint = set.querySelector("legend .muted");
      if (hint) {
        hint.textContent = on + " of " + boxes.length;
      }
    });
  }

  function visibleBoxes(set) {
    return Array.prototype.filter.call(set.querySelectorAll('input[type="checkbox"]'), function (box) {
      return !box.closest("label").hidden;
    });
  }

  function enhance(form) {
    if (form.dataset.enhanced) {
      return;
    }
    form.dataset.enhanced = "true";
    var first = form.querySelector("fieldset.continent");
    if (!first) {
      return;
    }
    var label = document.createElement("label");
    label.className = "vpn-filter";
    label.textContent = "Filter countries ";
    var input = document.createElement("input");
    input.type = "search";
    input.setAttribute("autocomplete", "off");
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      Array.prototype.forEach.call(form.querySelectorAll(".countries label"), function (l) {
        l.hidden = q !== "" && l.textContent.toLowerCase().indexOf(q) === -1;
      });
      Array.prototype.forEach.call(form.querySelectorAll("fieldset.continent"), function (set) {
        set.hidden = visibleBoxes(set).length === 0;
      });
    });
    input.addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
      }
    });
    label.appendChild(input);
    first.parentNode.insertBefore(label, first);
    Array.prototype.forEach.call(form.querySelectorAll("fieldset.continent"), function (set) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "btn ghost";
      button.textContent = "Toggle all";
      button.setAttribute("aria-label", "Toggle all countries of " + set.querySelector("legend").firstChild.textContent.trim());
      button.addEventListener("click", function () {
        var boxes = visibleBoxes(set);
        var all = boxes.every(function (box) {
          return box.checked;
        });
        boxes.forEach(function (box) {
          box.checked = !all;
        });
        countSelected(form);
      });
      set.querySelector("legend").appendChild(button);
    });
  }

  function scan() {
    var form = document.getElementById("vpn-countries");
    if (form && form.tagName === "FORM") {
      enhance(form);
    }
  }

  document.addEventListener("DOMContentLoaded", scan);
  document.addEventListener("htmx:afterSettle", scan);
  document.addEventListener("change", function (event) {
    var form = event.target.closest && event.target.closest("#vpn-countries");
    if (form && event.target.name === "country") {
      countSelected(form);
    }
  });
})();
