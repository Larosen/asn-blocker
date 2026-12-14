// Sets the theme before first paint and wires the theme select. "auto" follows the system.
(function () {
  "use strict";
  var KEY = "asnb-theme";
  var root = document.documentElement;
  var saved = null;
  try {
    saved = window.localStorage.getItem(KEY);
  } catch (e) {
    saved = null;
  }
  function apply(value) {
    if (value === "light" || value === "dark" || value === "oled") {
      root.setAttribute("data-theme", value);
    } else {
      root.removeAttribute("data-theme");
    }
    document.dispatchEvent(new CustomEvent("asnb-theme"));
  }
  apply(saved);
  document.addEventListener("DOMContentLoaded", function () {
    var select = document.getElementById("theme");
    if (!select) {
      return;
    }
    select.value = saved === "light" || saved === "dark" || saved === "oled" ? saved : "auto";
    select.addEventListener("change", function () {
      try {
        window.localStorage.setItem(KEY, select.value);
      } catch (e) {
        // Storage can be blocked; the theme still changes for this page.
      }
      apply(select.value);
    });
  });
})();
