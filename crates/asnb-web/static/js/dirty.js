// Marks forms with data-watch as changed on input, shows their "Unsaved changes" note, and warns before the page is left.
(function () {
  "use strict";
  function note(form, on) {
    var el = form.querySelector(".unsaved");
    if (el) {
      el.hidden = !on;
    }
  }
  document.addEventListener("input", function (event) {
    var form = event.target.closest && event.target.closest("form[data-watch]");
    if (form) {
      form.dataset.changed = "true";
      note(form, true);
    }
  });
  // A form that is being sent is not lost; a failed save keeps the mark.
  document.addEventListener("submit", function (event) {
    if (event.target.matches && event.target.matches("form[data-watch]")) {
      event.target.dataset.saving = "true";
    }
  });
  document.addEventListener("htmx:afterRequest", function (event) {
    var form = event.target.closest && event.target.closest("form[data-watch]");
    if (form) {
      delete form.dataset.saving;
    }
  });
  window.addEventListener("beforeunload", function (event) {
    if (document.querySelector('form[data-watch][data-changed="true"]:not([data-saving])')) {
      event.preventDefault();
      event.returnValue = "";
    }
  });
})();
