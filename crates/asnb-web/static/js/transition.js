// Pages fade into each other (@view-transition in base.css). The browser drops the fade when the next page is on
// screen first, for example on a busy machine, and reports that as an unhandled error of the new page. No event of
// that page carries the transition then, so this is the only place to catch it. The page itself is fine.
(function () {
  "use strict";
  window.addEventListener("unhandledrejection", function (e) {
    var r = e.reason;
    if (r instanceof DOMException && r.name === "InvalidStateError" && /^Transition was aborted/.test(r.message)) {
      e.preventDefault();
    }
  });
})();
