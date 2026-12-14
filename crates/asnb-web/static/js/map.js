// Paints the IPv4 map: one cell per /16 on an order-8 Hilbert curve. The server sends 65,536 ban bytes then
// 65,536 captcha bytes (coverage 0-255), indexed by /16 number.
(function () {
  "use strict";
  var canvas = document.getElementById("map");
  if (!canvas) {
    return;
  }
  var N = 256;
  var BLOCKS = N * N;
  // Special-purpose ranges: first octet, second octet, prefix length (as asnb-net RESERVED_V4).
  var RESERVED = [[0, 0, 8], [10, 0, 8], [100, 64, 10], [127, 0, 8], [169, 254, 16], [172, 16, 12],
    [192, 168, 16], [198, 18, 15], [224, 0, 3]];
  var readout = document.getElementById("readout");
  var ctx = canvas.getContext("2d");
  var base = document.createElement("canvas");
  base.width = N;
  base.height = N;
  var data = null;
  var cursor = null;
  var xs = new Uint8Array(BLOCKS);
  var ys = new Uint8Array(BLOCKS);
  var cell = new Uint16Array(BLOCKS);

  function d2xy(d) {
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
        var tmp = x;
        x = y;
        y = tmp;
      }
      x += s * rx;
      y += s * ry;
      t >>= 2;
    }
    return [x, y];
  }
  for (var d = 0; d < BLOCKS; d++) {
    var p = d2xy(d);
    xs[d] = p[0];
    ys[d] = p[1];
    cell[p[1] * N + p[0]] = d;
  }

  function color(name) {
    return getComputedStyle(canvas).getPropertyValue(name).trim();
  }

  function paintBase() {
    var b = base.getContext("2d");
    b.globalAlpha = 1;
    b.fillStyle = color("--surface");
    b.fillRect(0, 0, N, N);
    b.fillStyle = color("--line");
    RESERVED.forEach(function (r) {
      var start = r[0] * 256 + r[1];
      var end = start + (1 << (16 - r[2]));
      for (var i = start; i < end && i < BLOCKS; i++) {
        b.fillRect(xs[i], ys[i], 1, 1);
      }
    });
    if (!data) {
      return;
    }
    [["--captcha", BLOCKS], ["--block", 0]].forEach(function (layer) {
      b.fillStyle = color(layer[0]);
      for (var i = 0; i < BLOCKS; i++) {
        var f = data[layer[1] + i];
        if (f > 0) {
          b.globalAlpha = 0.3 + 0.7 * (f / 255);
          b.fillRect(xs[i], ys[i], 1, 1);
        }
      }
    });
    b.globalAlpha = 1;
  }

  function draw() {
    paintBase();
    ctx.drawImage(base, 0, 0);
    if (cursor) {
      ctx.strokeStyle = color("--accent");
      ctx.lineWidth = 1;
      ctx.strokeRect(cursor[0] - 1.5, cursor[1] - 1.5, 4, 4);
    }
  }

  function percent(v) {
    return Math.round((v / 255) * 100) + " %";
  }

  function say() {
    if (!cursor || !readout) {
      return;
    }
    var d = cell[cursor[1] * N + cursor[0]];
    var text = (d >> 8) + "." + (d & 255) + ".0.0/16";
    text += data ? " · blocked " + percent(data[d]) + " · captcha " + percent(data[BLOCKS + d]) : "";
    readout.textContent = text;
  }

  function moveTo(x, y) {
    cursor = [Math.max(0, Math.min(N - 1, x)), Math.max(0, Math.min(N - 1, y))];
    draw();
    say();
  }

  canvas.addEventListener("mousemove", function (e) {
    var r = canvas.getBoundingClientRect();
    moveTo(Math.floor(((e.clientX - r.left) / r.width) * N), Math.floor(((e.clientY - r.top) / r.height) * N));
  });
  canvas.addEventListener("focus", function () {
    moveTo(cursor ? cursor[0] : 0, cursor ? cursor[1] : 0);
  });
  canvas.addEventListener("keydown", function (e) {
    var step = e.shiftKey ? 8 : 1;
    var c = cursor || [0, 0];
    var moves = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
    if (moves[e.key]) {
      e.preventDefault();
      moveTo(c[0] + moves[e.key][0], c[1] + moves[e.key][1]);
    }
  });
  document.addEventListener("asnb-theme", draw);
  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", draw);
  }

  draw();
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
      draw();
      say();
    })
    .catch(function () {
      if (readout) {
        readout.textContent = "The map could not be loaded.";
      }
    });
})();
