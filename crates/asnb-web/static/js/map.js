// The IPv4 map: 16 by 16 tiles, one per /8, in the order of a Hilbert curve, so neighbouring networks stay neighbours.
// A tile opens to the 256 /16 networks inside it. The server sends 65,536 ban bytes then 65,536 captcha bytes
// (coverage 0-255), indexed by /16 number.
(function () {
  "use strict";
  var canvas = document.getElementById("map");
  if (!canvas) {
    return;
  }
  var N = 16;
  var BLOCKS = 65536;
  var SIZE = canvas.width;
  var STEP = SIZE / N;
  var GAP = 6;
  // How strong the smallest share is painted, so that a single address still shows. Same value as .ramp in base.css.
  var FAINT = 0.14;
  // A captcha disc is small, so it starts stronger.
  var FAINT_DISC = 0.5;
  // Special-purpose ranges: first octet, second octet, prefix length (as asnb-net RESERVED_V4).
  var RESERVED = [[0, 0, 8], [10, 0, 8], [100, 64, 10], [127, 0, 8], [169, 254, 16], [172, 16, 12],
    [192, 168, 16], [198, 18, 15], [224, 0, 3]];
  var readout = document.getElementById("readout");
  var ctx = canvas.getContext("2d");
  var still = window.matchMedia("(prefers-reduced-motion: reduce)");
  var own = canvas.hasAttribute("data-own") ? Number(canvas.getAttribute("data-own")) : null;
  var data = null;
  var reserved = new Uint8Array(BLOCKS);
  // The /8 that is open, or null for the whole space, and the tile under the pointer or the keyboard.
  var open = null;
  var cursor = null;
  var frame = 0;

  RESERVED.forEach(function (r) {
    var start = r[0] * 256 + r[1];
    reserved.fill(1, start, start + (1 << (16 - r[2])));
  });

  // Position of a number 0-255 on the curve, and back.
  var place = [];
  var number = [];
  for (var d = 0; d < N * N; d++) {
    var x = 0;
    var y = 0;
    var t = d;
    for (var s = 1; s < N; s *= 2) {
      var rx = 1 & (t >> 1);
      var ry = 1 & (t ^ rx);
      if (ry === 0) {
        if (rx === 1) {
          x = s - 1 - x;
          y = s - 1 - y;
        }
        var swap = x;
        x = y;
        y = swap;
      }
      x += s * rx;
      y += s * ry;
      t >>= 2;
    }
    place[d] = [x, y];
    number[y * N + x] = d;
  }

  function color(name) {
    return getComputedStyle(canvas).getPropertyValue(name).trim();
  }

  // What tile `i` stands for in the current view: the first /16, how many, and the shares.
  function tile(i) {
    var first = open === null ? i * 256 : open * 256 + i;
    var count = open === null ? 256 : 1;
    var ban = 0;
    var captcha = 0;
    var off = 0;
    for (var k = first; k < first + count; k++) {
      ban += data ? data[k] : 0;
      captcha += data ? data[BLOCKS + k] : 0;
      off += reserved[k];
    }
    return {
      first: first,
      ban: ban / count / 255,
      captcha: captcha / count / 255,
      reserved: off === count,
      own: own !== null && own >= first && own < first + count,
    };
  }

  // Without steps, up to 100 %. The square root spreads the small shares, where most /8 networks are, and keeps full
  // colour for tiles that are blocked as a whole. The legend places its labels on the same curve.
  function strength(share, faint) {
    return share <= 0 ? 0 : faint + (1 - faint) * Math.sqrt(Math.min(1, share));
  }

  function box(px, py, inset) {
    ctx.beginPath();
    ctx.roundRect(px * STEP + inset, py * STEP + inset, STEP - 2 * inset, STEP - 2 * inset, 8);
  }

  function disc(px, py, radius) {
    ctx.beginPath();
    ctx.arc((px + 0.5) * STEP, (py + 0.5) * STEP, radius, 0, 2 * Math.PI);
  }

  function paint() {
    var ink = { surface: color("--surface"), empty: color("--tile"), line: color("--line"), ban: color("--block"),
      captcha: color("--captcha"), own: color("--accent"), text: color("--text") };
    ctx.clearRect(0, 0, SIZE, SIZE);
    for (var i = 0; i < N * N; i++) {
      var px = place[i][0];
      var py = place[i][1];
      var t = tile(i);
      box(px, py, GAP / 2);
      if (t.reserved) {
        ctx.strokeStyle = ink.line;
        ctx.lineWidth = 2;
        ctx.stroke();
      } else {
        ctx.fillStyle = ink.empty;
        ctx.fill();
      }
      if (t.ban > 0) {
        ctx.globalAlpha = strength(t.ban, FAINT);
        ctx.fillStyle = ink.ban;
        ctx.fill();
        ctx.globalAlpha = 1;
      }
      // Captcha is a disc, so it does not depend on telling red from amber.
      if (t.captcha > 0) {
        disc(px, py, STEP * 0.27);
        ctx.fillStyle = ink.surface;
        ctx.fill();
        disc(px, py, STEP * 0.2);
        ctx.globalAlpha = strength(t.captcha, FAINT_DISC);
        ctx.fillStyle = ink.captcha;
        ctx.fill();
        ctx.globalAlpha = 1;
      }
      if (t.own) {
        box(px, py, GAP / 2 + 2);
        ctx.strokeStyle = ink.own;
        ctx.lineWidth = 5;
        ctx.stroke();
      }
    }
    if (cursor) {
      box(cursor[0], cursor[1], 1);
      ctx.strokeStyle = ink.text;
      ctx.lineWidth = 5;
      ctx.stroke();
    }
  }

  // Opening a tile grows it to the whole map, closing does the reverse.
  function morph(at, opening) {
    window.cancelAnimationFrame(frame);
    if (still.matches) {
      paint();
      return;
    }
    paint();
    var begin = null;
    function step(now) {
      begin = begin === null ? now : begin;
      var p = Math.min(1, (now - begin) / 180);
      var e = 1 - Math.pow(1 - p, 3);
      var scale = opening ? 1 / N + (1 - 1 / N) * e : 1.6 - 0.6 * e;
      var ox = (at[0] + 0.5) * STEP;
      var oy = (at[1] + 0.5) * STEP;
      canvas.style.transformOrigin = (ox / SIZE) * 100 + "% " + (oy / SIZE) * 100 + "%";
      canvas.style.transform = p < 1 ? "scale(" + scale + ")" : "";
      if (p < 1) {
        frame = window.requestAnimationFrame(step);
      }
    }
    frame = window.requestAnimationFrame(step);
  }

  function percent(share) {
    // The smallest byte of a /16 stands for anything down to a single address.
    if (open !== null && share <= 1 / 255) {
      return "under 0.4 %";
    }
    var p = share * 100;
    return p < 0.01 ? "under 0.01 %" : (p < 1 ? p.toFixed(2) : p.toFixed(p < 10 ? 1 : 0)) + " %";
  }

  function name(first) {
    return open === null ? (first >> 8) + ".0.0.0/8" : (first >> 8) + "." + (first & 255) + ".0.0/16";
  }

  function current() {
    return number[cursor[1] * N + cursor[0]];
  }

  function say() {
    if (!cursor || !readout) {
      return;
    }
    var t = tile(current());
    var parts = [];
    if (t.ban > 0) {
      parts.push(percent(t.ban) + " blocked");
    }
    if (t.captcha > 0) {
      parts.push(percent(t.captcha) + " captcha");
    }
    readout.textContent = name(t.first) + ": " + (parts.join(", ") || (t.reserved ? "reserved" : "nothing blocked")) +
      (t.own ? ". Your address is here." : "");
  }

  function moveTo(px, py) {
    var next = [Math.max(0, Math.min(N - 1, px)), Math.max(0, Math.min(N - 1, py))];
    if (cursor && cursor[0] === next[0] && cursor[1] === next[1]) {
      return;
    }
    cursor = next;
    paint();
    say();
  }

  function point(e) {
    var r = canvas.getBoundingClientRect();
    moveTo(Math.floor(((e.clientX - r.left) / r.width) * N), Math.floor(((e.clientY - r.top) / r.height) * N));
  }

  // The tile of the open /8 with the most in it, so the outline starts on something worth reading.
  function busiest() {
    var best = 0;
    var most = -1;
    for (var i = 0; i < N * N; i++) {
      var t = tile(i);
      if (t.ban + t.captcha > most) {
        most = t.ban + t.captcha;
        best = i;
      }
    }
    return place[best].slice();
  }

  // The first step opens the tile, the second picks a /16 inside it. Both list the applied ranges beside the map.
  function choose() {
    if (!cursor || !window.htmx) {
      return;
    }
    var first = tile(current()).first;
    var size = open === null ? 8 : 16;
    if (open === null) {
      var from = cursor;
      open = first >> 8;
      cursor = busiest();
      morph(from, true);
      say();
    }
    window.htmx.ajax("GET", "/overview/cell/" + first + "?len=" + size, { target: "#cell", swap: "innerHTML" })
      .then(function () {
        // on a phone the list is below the map
        document.getElementById("cell").scrollIntoView({ block: "nearest" });
      });
  }

  function back() {
    if (open === null) {
      return;
    }
    cursor = place[open].slice();
    open = null;
    document.getElementById("cell").textContent = "";
    morph(cursor, false);
    say();
  }

  document.addEventListener("click", function (e) {
    if (e.target.closest && e.target.closest("[data-map-back]")) {
      back();
      canvas.focus();
    }
  });
  canvas.addEventListener("mousemove", point);
  canvas.addEventListener("click", function (e) {
    point(e);
    choose();
  });
  canvas.addEventListener("focus", function () {
    if (!cursor) {
      moveTo(0, 0);
    }
  });
  canvas.addEventListener("keydown", function (e) {
    var c = cursor || [0, 0];
    var moves = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
    if (moves[e.key]) {
      e.preventDefault();
      moveTo(c[0] + moves[e.key][0], c[1] + moves[e.key][1]);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      choose();
    } else if (e.key === "Escape" && open !== null && !document.querySelector("#dialog dialog[open]")) {
      e.preventDefault();
      back();
    }
  });
  document.addEventListener("asnb-theme", paint);
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", paint);

  paint();
  fetch(canvas.getAttribute("data-src"), { credentials: "same-origin" })
    .then(function (r) {
      if (!r.ok) {
        throw new Error("status " + r.status);
      }
      return r.arrayBuffer();
    })
    .then(function (buf) {
      if (buf.byteLength !== 2 * BLOCKS) {
        throw new Error("unexpected size");
      }
      data = new Uint8Array(buf);
      paint();
      say();
    })
    .catch(function () {
      if (readout) {
        readout.textContent = "The map could not be loaded.";
      }
    });
})();
