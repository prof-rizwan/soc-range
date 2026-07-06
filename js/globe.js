/* SOC Range :: globe.js
 * The launcher's "wow-factor" threat visualizer. Vanilla canvas, no libraries.
 * Two views the student can toggle between (choice is remembered):
 *   - Globe: a rotating dotted Earth with attack arcs converging on the BVHN
 *     SOC in Houston, flanked by a live threat feed and origin/status HUD.
 *   - Map: a full-width flat world attack map with a scrolling event ticker.
 * All traffic is simulated and decorative. Honors prefers-reduced-motion.
 */
(function () {
  "use strict";
  var wrap = document.querySelector(".globe-wrap");
  var canvas = document.getElementById("globe");
  if (!wrap || !canvas || !canvas.getContext) return;
  var ctx = canvas.getContext("2d");
  var reduce = false;
  try { reduce = matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) {}

  var MODE = "globe";
  try { var sv = localStorage.getItem("soc.threatview"); if (sv === "map" || sv === "globe") MODE = sv; } catch (e) {}

  var HOME = { lat: 29.76, lon: -95.37 }; // Houston
  var SOURCES = [
    { c: "Russia", city: "Moscow", lat: 55.75, lon: 37.62 },
    { c: "China", city: "Beijing", lat: 39.90, lon: 116.40 },
    { c: "North Korea", city: "Pyongyang", lat: 39.03, lon: 125.75 },
    { c: "Iran", city: "Tehran", lat: 35.69, lon: 51.39 },
    { c: "Nigeria", city: "Lagos", lat: 6.52, lon: 3.37 },
    { c: "Brazil", city: "Sao Paulo", lat: -23.55, lon: -46.63 },
    { c: "Ukraine", city: "Kyiv", lat: 50.45, lon: 30.52 },
    { c: "Netherlands", city: "Amsterdam", lat: 52.37, lon: 4.90 },
    { c: "Singapore", city: "Singapore", lat: 1.35, lon: 103.82 },
    { c: "India", city: "Mumbai", lat: 19.08, lon: 72.88 },
    { c: "United Kingdom", city: "London", lat: 51.51, lon: -0.12 },
    { c: "Japan", city: "Tokyo", lat: 35.68, lon: 139.69 },
    { c: "Vietnam", city: "Hanoi", lat: 21.03, lon: 105.85 },
    { c: "Romania", city: "Bucharest", lat: 44.43, lon: 26.10 },
    { c: "Turkey", city: "Istanbul", lat: 41.01, lon: 28.98 },
    { c: "South Africa", city: "Johannesburg", lat: -26.20, lon: 28.04 }
  ];
  var ATTACKS = ["Brute force", "Port scan", "Malware C2", "Phishing kit", "SQL injection",
    "DDoS flood", "Credential stuffing", "Exploit attempt", "Data exfiltration",
    "Ransomware beacon", "Web shell", "DNS tunneling"];
  var ACTIONS = ["BLOCKED", "BLOCKED", "DETECTED", "QUARANTINED"];
  var SEVCOLORS = { crit: "#fb5071", high: "#f5a623", med: "#34d5e6", low: "#7f93a6" };

  // Coarse continent silhouettes ([lon,lat] polygons) unioned to read as Earth.
  var CONT = [
    [[-165,68],[-95,72],[-60,68],[-52,55],[-66,44],[-81,26],[-100,15],[-108,25],[-125,40],[-140,60],[-165,68]],
    [[-50,60],[-18,70],[-30,83],[-55,75],[-52,64],[-50,60]],
    [[-80,10],[-52,2],[-35,-6],[-45,-22],[-58,-34],[-70,-53],[-73,-33],[-80,-10],[-82,2],[-80,10]],
    [[-17,22],[0,35],[12,36],[24,33],[35,31],[52,12],[45,2],[41,-4],[40,-16],[30,-30],[19,-35],[12,-24],[9,2],[6,6],[-9,10],[-17,22]],
    [[-10,36],[3,44],[20,42],[30,45],[42,48],[42,62],[24,60],[8,58],[-4,52],[-10,44],[-10,36]],
    [[40,52],[80,72],[130,74],[180,70],[180,60],[160,60],[140,52],[128,45],[100,50],[62,52],[40,52]],
    [[42,30],[60,26],[70,26],[78,8],[90,22],[95,8],[108,20],[122,30],[126,42],[100,46],[72,42],[46,40],[42,30]],
    [[95,-9],[120,7],[140,-8],[150,-4],[122,9],[100,6],[95,-9]],
    [[114,-22],[134,-11],[145,-12],[153,-26],[151,-39],[120,-37],[114,-27],[114,-22]],
    [[33,31],[48,30],[60,25],[57,13],[43,12],[35,22],[33,31]],
    [[130,31],[142,36],[141,42],[133,34],[130,31]]
  ];
  function pip(lon, lat, poly) {
    var inside = false, n = poly.length;
    for (var i = 0, j = n - 1; i < n; j = i++) {
      var xi = poly[i][0], yi = poly[i][1], xj = poly[j][0], yj = poly[j][1];
      if (((yi > lat) !== (yj > lat)) && (lon < (xj - xi) * (lat - yi) / (yj - yi) + xi)) inside = !inside;
    }
    return inside;
  }
  function isLand(lon, lat) {
    if (lat < -62) return true;
    for (var i = 0; i < CONT.length; i++) if (pip(lon, lat, CONT[i])) return true;
    return false;
  }
  var DOTS = [];
  for (var la = -80; la <= 82; la += 4) {
    for (var lo = -180; lo < 180; lo += 4) DOTS.push({ lat: la, lon: lo, land: isLand(lo, la) });
  }
  var STARS = [];
  for (var sN = 0; sN < 90; sN++) STARS.push({ x: Math.random(), y: Math.random(), r: 0.4 + Math.random() * 0.9, a: 0.06 + Math.random() * 0.16 });

  // ---------- DOM overlays ----------
  var elFeed, elOrigins, elStats, elTrack;
  function ce(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
  function buildUI() {
    var toggle = ce("div", "gv-toggle");
    var bG = ce("button", null, "Globe"); bG.setAttribute("data-m", "globe");
    var bM = ce("button", null, "Map"); bM.setAttribute("data-m", "map");
    toggle.appendChild(bG); toggle.appendChild(bM);
    toggle.addEventListener("click", function (ev) {
      var m = ev.target && ev.target.getAttribute("data-m"); if (!m) return;
      setMode(m);
    });
    wrap.appendChild(toggle);

    wrap.appendChild(ce("div", "globe-title", "Global threat activity · simulated"));

    var left = ce("div", "gv-side gv-left");
    left.appendChild(ce("div", "gv-h", "Live threat feed"));
    elFeed = ce("ul", "gv-feed"); left.appendChild(elFeed);
    wrap.appendChild(left);

    var right = ce("div", "gv-side gv-right");
    right.appendChild(ce("div", "gv-h", "Top origins"));
    elOrigins = ce("ul", "gv-origins"); right.appendChild(elOrigins);
    right.appendChild(ce("div", "gv-h", "Status"));
    elStats = ce("div", "gv-stats"); right.appendChild(elStats);
    wrap.appendChild(right);

    wrap.appendChild(ce("div", "gv-legend",
      '<span><i class="d-atk"></i>inbound attack</span><span><i class="d-home"></i>BVHN SOC · Houston</span>'));

    var ticker = ce("div", "gv-ticker");
    elTrack = ce("div", "gv-track"); ticker.appendChild(elTrack);
    wrap.appendChild(ticker);

    setToggle();
  }
  function setToggle() {
    var btns = wrap.querySelectorAll(".gv-toggle button");
    for (var i = 0; i < btns.length; i++) btns[i].className = (btns[i].getAttribute("data-m") === MODE ? "on" : "");
  }
  function setMode(m) {
    if (m === MODE) return;
    MODE = m;
    try { localStorage.setItem("soc.threatview", m); } catch (e) {}
    wrap.className = "globe-wrap mode-" + m;
    setToggle();
    if (ready) render(lastTs || 0);   // repaint at once so the switch is instant
  }

  // ---------- simulated event stream ----------
  var counts = {}, blocked = 40000 + ((Math.random() * 80000) | 0), sensorsUp = 138 + ((Math.random() * 8) | 0);
  function pick(a) { return a[(Math.random() * a.length) | 0]; }
  function ip() { return (1 + (Math.random() * 223 | 0)) + "." + (Math.random() * 256 | 0) + "." + (Math.random() * 256 | 0) + "." + (1 + (Math.random() * 254 | 0)); }
  function two(n) { return (n < 10 ? "0" : "") + n; }
  function clock() { var d = new Date(); return two(d.getHours()) + ":" + two(d.getMinutes()) + ":" + two(d.getSeconds()); }
  function commas(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }

  function renderOrigins() {
    var arr = SOURCES.map(function (s) { return { c: s.c, n: counts[s.c] || 0 }; })
      .sort(function (a, b) { return b.n - a.n; }).slice(0, 6);
    var max = arr[0] && arr[0].n ? arr[0].n : 1, out = "";
    for (var i = 0; i < arr.length; i++) {
      var pct = Math.round(arr[i].n / max * 100);
      out += '<li><div class="row"><span>' + arr[i].c + '</span><span>' + arr[i].n + '</span></div>' +
        '<div class="gv-bar"><i style="width:' + pct + '%"></i></div></li>';
    }
    if (elOrigins) elOrigins.innerHTML = out;
  }
  function renderStats() {
    if (!elStats) return;
    var eps = 900 + (Math.random() * 1700 | 0);
    var inc = 3 + (Math.random() * 6 | 0);
    elStats.innerHTML =
      '<div class="gv-stat"><div class="v">' + commas(eps) + '</div><div class="k">events / sec</div></div>' +
      '<div class="gv-stat"><div class="v">' + commas(blocked) + '</div><div class="k">blocked · 24h</div></div>' +
      '<div class="gv-stat"><div class="v">' + inc + '</div><div class="k">active incidents</div></div>' +
      '<div class="gv-stat"><div class="v">' + sensorsUp + '/145</div><div class="k">sensors online</div></div>';
  }
  function addFeed(e) {
    if (!elFeed) return;
    var li = ce("li", null,
      '<span class="sev" style="background:' + SEVCOLORS[e.sev] + ';box-shadow:0 0 7px ' + SEVCOLORS[e.sev] + '"></span>' +
      '<b>' + e.s.c + '</b> · ' + e.atk + '<br><small>' + e.ip + ' · ' + e.act + '</small>');
    elFeed.insertBefore(li, elFeed.firstChild);
    while (elFeed.children.length > 7) elFeed.removeChild(elFeed.lastChild);
  }
  function addTick(e) {
    if (!elTrack) return;
    var sp = ce("span", null,
      '<i class="sev" style="background:' + SEVCOLORS[e.sev] + '"></i>' + e.t + '  ' + e.act +
      ' · <b>' + e.s.c + '</b> → Houston · ' + e.atk);
    elTrack.appendChild(sp);
    while (elTrack.children.length > 22) elTrack.removeChild(elTrack.firstChild);
  }

  var arcs = [];
  function emit(ts) {
    var s = pick(SOURCES);
    var sev = Math.random() < 0.12 ? "crit" : Math.random() < 0.42 ? "high" : Math.random() < 0.72 ? "med" : "low";
    var e = { s: s, atk: pick(ATTACKS), sev: sev, act: pick(ACTIONS), ip: ip(), t: clock(), born: ts, life: 2600 + Math.random() * 1500 };
    counts[s.c] = (counts[s.c] || 0) + 1;
    blocked += 20 + (Math.random() * 90 | 0);
    if (Math.random() < 0.25) sensorsUp = Math.max(132, Math.min(145, sensorsUp + (Math.random() < 0.5 ? -1 : 1)));
    addFeed(e); addTick(e);
    if (arcs.length < 7) arcs.push({ s: s, sev: sev, born: ts, life: e.life });
  }

  // ---------- projection + geometry ----------
  var W, H, cx, cy, R, DPR, padX, padY, mapH;
  function resize() {
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    var rect = canvas.getBoundingClientRect();
    W = Math.max(1, rect.width); H = Math.max(1, rect.height);
    canvas.width = Math.round(W * DPR); canvas.height = Math.round(H * DPR);
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    cx = W / 2; cy = H / 2; R = Math.min(W * 0.5, H) * 0.42;
    padX = W * 0.03; padY = H * 0.12; mapH = H * 0.72;
    if (ready) render(lastTs || 0);   // setting canvas.width clears it; repaint at once
  }
  resize();
  window.addEventListener("resize", resize);
  window.addEventListener("load", resize);
  if (window.ResizeObserver) { try { new ResizeObserver(resize).observe(canvas); } catch (e) {} }

  var rot = reduce ? -30 : 0;
  function unit(lat, lon) {
    var a = lat * Math.PI / 180, b = (lon + rot) * Math.PI / 180;
    return { x: Math.cos(a) * Math.sin(b), y: Math.sin(a), z: Math.cos(a) * Math.cos(b) };
  }
  function slerp(a, b, t) {
    var d = Math.max(-1, Math.min(1, a.x * b.x + a.y * b.y + a.z * b.z));
    var o = Math.acos(d); if (o < 1e-4) return a;
    var s = Math.sin(o), f1 = Math.sin((1 - t) * o) / s, f2 = Math.sin(t * o) / s;
    return { x: a.x * f1 + b.x * f2, y: a.y * f1 + b.y * f2, z: a.z * f1 + b.z * f2 };
  }
  function proj(lat, lon) { return { x: padX + (lon + 180) / 360 * (W - 2 * padX), y: padY + (90 - lat) / 180 * mapH }; }

  // ---------- globe rendering ----------
  function drawArcGlobe(a, ts) {
    var p = a.fixed != null ? a.fixed : (ts - a.born) / a.life; if (p > 1) p = 1;
    var va = unit(a.s.lat, a.s.lon), vb = unit(HOME.lat, HOME.lon), N = 44, prev = null;
    ctx.lineWidth = 1.6;
    for (var n = 0; n <= N; n++) {
      var t = n / N, m = slerp(va, vb, t), lift = 1 + 0.11 * Math.sin(Math.PI * t);
      var sx = cx + m.x * lift * R, sy = cy - m.y * lift * R, front = m.z * lift > 0.01;
      if (prev && front && prev.f) {
        ctx.strokeStyle = t <= p ? "rgba(251,80,113,0.85)" : "rgba(251,80,113,0.10)";
        ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(sx, sy); ctx.stroke();
      }
      prev = { x: sx, y: sy, f: front };
    }
    if (a.fixed == null) {
      var mh = slerp(va, vb, p), lh = 1 + 0.11 * Math.sin(Math.PI * p);
      if (mh.z * lh > 0.01) headDot(cx + mh.x * lh * R, cy - mh.y * lh * R);
    }
  }
  function drawGlobe(ts) {
    var ga = ctx.createRadialGradient(cx, cy, R * 0.6, cx, cy, R * 1.45);
    ga.addColorStop(0, "rgba(53,213,230,0.13)"); ga.addColorStop(1, "rgba(53,213,230,0)");
    ctx.fillStyle = ga; ctx.beginPath(); ctx.arc(cx, cy, R * 1.45, 0, 6.2832); ctx.fill();
    var gb = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.35, R * 0.1, cx, cy, R);
    gb.addColorStop(0, "#0f2c3b"); gb.addColorStop(1, "#06101a");
    ctx.fillStyle = gb; ctx.beginPath(); ctx.arc(cx, cy, R, 0, 6.2832); ctx.fill();
    ctx.strokeStyle = "rgba(53,213,230,0.30)"; ctx.lineWidth = 1.3;
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, 6.2832); ctx.stroke();
    for (var i = 0; i < DOTS.length; i++) {
      var d = DOTS[i]; if (!d.land) continue;
      var v = unit(d.lat, d.lon); if (v.z <= 0.03) continue;
      ctx.fillStyle = "rgba(80,205,225," + (0.22 + 0.62 * v.z) + ")";
      ctx.fillRect(cx + v.x * R - 1, cy - v.y * R - 1, 2, 2);
    }
    for (var k = 0; k < arcs.length; k++) drawArcGlobe(arcs[k], ts);
    var hv = unit(HOME.lat, HOME.lon);
    if (hv.z > 0) homeNode(cx + hv.x * R, cy - hv.y * R, ts);
  }

  // ---------- flat map rendering ----------
  function drawArcMap(a, ts) {
    var p = a.fixed != null ? a.fixed : (ts - a.born) / a.life; if (p > 1) p = 1;
    var A = proj(a.s.lat, a.s.lon), B = proj(HOME.lat, HOME.lon);
    var cxp = (A.x + B.x) / 2, cyp = (A.y + B.y) / 2 - Math.abs(A.x - B.x) * 0.16 - 26;
    var N = 40, prev = null;
    ctx.lineWidth = 1.6;
    for (var n = 0; n <= N; n++) {
      var t = n / N, mt = 1 - t;
      var x = mt * mt * A.x + 2 * mt * t * cxp + t * t * B.x;
      var y = mt * mt * A.y + 2 * mt * t * cyp + t * t * B.y;
      if (prev) {
        ctx.strokeStyle = t <= p ? "rgba(251,80,113,0.80)" : "rgba(251,80,113,0.12)";
        ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(x, y); ctx.stroke();
      }
      prev = { x: x, y: y };
    }
    if (a.fixed == null) {
      var mt2 = 1 - p, hx = mt2 * mt2 * A.x + 2 * mt2 * p * cxp + p * p * B.x, hy = mt2 * mt2 * A.y + 2 * mt2 * p * cyp + p * p * B.y;
      headDot(hx, hy);
    }
  }
  function drawMap(ts) {
    ctx.strokeStyle = "rgba(53,213,230,0.07)"; ctx.lineWidth = 1;
    for (var g = -60; g <= 60; g += 30) { var y = proj(g, 0).y; ctx.beginPath(); ctx.moveTo(padX, y); ctx.lineTo(W - padX, y); ctx.stroke(); }
    for (var g2 = -150; g2 <= 150; g2 += 30) { var x = proj(0, g2).x; ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + mapH); ctx.stroke(); }
    for (var i = 0; i < DOTS.length; i++) {
      var d = DOTS[i]; if (!d.land) continue;
      var pt = proj(d.lat, d.lon);
      ctx.fillStyle = "rgba(80,205,225,0.55)";
      ctx.fillRect(pt.x - 0.9, pt.y - 0.9, 1.8, 1.8);
    }
    for (var s = 0; s < SOURCES.length; s++) {
      var sp = proj(SOURCES[s].lat, SOURCES[s].lon);
      ctx.fillStyle = "rgba(251,80,113,0.55)"; ctx.beginPath(); ctx.arc(sp.x, sp.y, 1.8, 0, 6.2832); ctx.fill();
    }
    for (var k = 0; k < arcs.length; k++) drawArcMap(arcs[k], ts);
    var hp = proj(HOME.lat, HOME.lon); homeNode(hp.x, hp.y, ts);
  }

  function headDot(x, y) {
    ctx.beginPath(); ctx.arc(x, y, 2.5, 0, 6.2832);
    ctx.fillStyle = "#fff"; ctx.shadowColor = "#fb5071"; ctx.shadowBlur = 12; ctx.fill(); ctx.shadowBlur = 0;
  }
  function homeNode(x, y, ts) {
    var pulse = reduce ? 0.4 : 0.5 + 0.5 * Math.sin(ts * 0.004);
    ctx.beginPath(); ctx.arc(x, y, 3.6, 0, 6.2832);
    ctx.fillStyle = "#34d5e6"; ctx.shadowColor = "#34d5e6"; ctx.shadowBlur = 15; ctx.fill(); ctx.shadowBlur = 0;
    ctx.beginPath(); ctx.arc(x, y, 3.6 + 11 * pulse, 0, 6.2832);
    ctx.strokeStyle = "rgba(53,213,230," + (0.55 * (1 - pulse)) + ")"; ctx.lineWidth = 1.4; ctx.stroke();
  }

  // ---------- render + animation loop ----------
  var last = 0, lastTs = 0, emitAcc = 0, statAcc = 0, tickX = 0, ready = false;
  function render(ts) {
    ctx.clearRect(0, 0, W, H);
    for (var st = 0; st < STARS.length; st++) {
      ctx.fillStyle = "rgba(150,190,220," + STARS[st].a + ")";
      ctx.fillRect(STARS[st].x * W, STARS[st].y * H, STARS[st].r, STARS[st].r);
    }
    if (MODE === "map") drawMap(ts); else drawGlobe(ts);
  }
  function loop(ts) {
    if (W < 2 || H < 2) resize();
    if (!last) last = ts;
    var dt = ts - last; last = ts; lastTs = ts;
    if (!reduce) {
      rot += dt * 0.005;
      emitAcc += dt; if (emitAcc > 1050) { emitAcc = 0; emit(ts); }
      statAcc += dt; if (statAcc > 900) { statAcc = 0; renderStats(); renderOrigins(); }
    }
    render(ts);
    for (var a = arcs.length - 1; a >= 0; a--) if (arcs[a].fixed == null && (ts - arcs[a].born) / arcs[a].life >= 1) arcs.splice(a, 1);
    if (!reduce && MODE === "map" && elTrack) {   // scroll the ticker
      tickX -= dt * 0.06;
      var first = elTrack.firstChild;
      if (first) { var fw = first.offsetWidth || 200; if (-tickX >= fw) { tickX += fw; if (elTrack.children.length > 1) elTrack.appendChild(first); } }
      elTrack.style.transform = "translateX(" + tickX + "px)";
    }
    if (!reduce) requestAnimationFrame(loop);   // reduced-motion: paint once, do not spin
  }

  buildUI();
  wrap.className = "globe-wrap mode-" + MODE;   // apply the persisted view on load
  if (reduce) {
    for (var pf = 0; pf < 7; pf++) emit(-4000);
    for (var af = 0; af < arcs.length; af++) arcs[af].fixed = 0.45 + af * 0.07;
    renderStats(); renderOrigins();
  } else {
    for (var pf2 = 0; pf2 < 5; pf2++) emit(0);
    renderStats(); renderOrigins();
  }
  ready = true;
  render(0);                     // paint immediately so the canvas is never blank
  requestAnimationFrame(loop);   // then animate
})();
