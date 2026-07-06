/* SOC Range :: skills.data.js
 * The Analyst Skills Lab catalog. Turns existing scenario data into dozens of
 * hands-on drills across five analyst actions, each mapped to a DCWF work role.
 * The catalog (SOC.skills.list) is pure metadata so it loads anywhere. build()
 * lazily constructs the concrete drill using the log engine (Skills Lab page).
 */
(function () {
  var SOC = self.SOC || (self.SOC = {});

  // Analyst action types, each mapped to NICE/DCWF work roles and tasks.
  var TYPES = {
    triage: {
      label: "Alert triage", verb: "Triage the queue",
      blurb: "Disposition a live alert queue with benign noise mixed in, and justify every escalation.",
      dcwf: { role: "Cyber Defense Analyst", code: "511", tasks: ["T958 continual monitoring", "T750 event correlation"] }
    },
    timeline: {
      label: "Timeline reconstruction", verb: "Reconstruct the timeline",
      blurb: "Put a scrambled attack back in order and rebuild the kill chain from the evidence.",
      dcwf: { role: "Cyber Defense Analyst", code: "511 / 212", tasks: ["T759 timeline analysis", "T1112 reconstruct the attack"] }
    },
    ioc: {
      label: "Indicator extraction", verb: "Extract the indicators",
      blurb: "Pull the malicious IPs, domains, hashes, and URLs out of raw logs, and leave the benign ones behind.",
      dcwf: { role: "Cyber Defense Analyst", code: "511", tasks: ["T1109 validate IDS alerts", "T1103 determine TTPs"] }
    },
    attack: {
      label: "ATT&CK mapping", verb: "Map to ATT&CK",
      blurb: "Turn raw observed behavior into a TTP story by mapping each event to its ATT&CK tactic.",
      dcwf: { role: "Cyber Defense Analyst", code: "511", tasks: ["T1103 determine TTPs", "T959 analyze malicious activity"] }
    },
    write: {
      label: "Incident writeup", verb: "Write the assessment",
      blurb: "Write the root-cause and containment assessment in your own words, graded on the points you cover.",
      dcwf: { role: "Cyber Defense Analyst", code: "511", tasks: ["T723 document and escalate", "T959 analyze malicious activity"] }
    },
    pivot: {
      label: "Pivot investigation", verb: "Pivot the investigation",
      blurb: "Start from one alert and pivot through the logs on the shared indicator to map the whole attack.",
      dcwf: { role: "Cyber Defense Analyst", code: "511", tasks: ["T750 event correlation", "T1103 determine TTPs"] }
    },
    regex: {
      label: "Regex parsing", verb: "Write the parser",
      blurb: "Write a regular expression to pull the right field out of raw logs, graded by running it.",
      dcwf: { role: "Cyber Defense Analyst", code: "511", tasks: ["T427 develop detection content", "T1109 validate alerts"] }
    }
  };

  // Authored regex parsing drills. The grader runs the student's pattern per line.
  var REGEX_DRILLS = [
    { id: "rx-fw-srcip", tier: "T1", title: "Source IP from firewall logs", hint: "the IP follows src=", solution: "src=(\\S+)", lines: [
      { text: "fw01 DENY src=203.0.113.45 dst=10.2.0.9 proto=tcp/3389", expect: "203.0.113.45" },
      { text: "fw01 ALLOW src=198.51.100.7 dst=10.2.0.9 proto=tcp/443", expect: "198.51.100.7" },
      { text: "fw01 DENY src=203.0.113.45 dst=10.2.0.20 proto=tcp/22", expect: "203.0.113.45" },
      { text: "fw01 audit rule reload complete", expect: null } ] },
    { id: "rx-win-eventid", tier: "T1", title: "Event ID from Windows Security logs", hint: "a number right after Security", solution: "Security (\\d+)", lines: [
      { text: "Security 4625 An account failed to log on account=Administrator", expect: "4625" },
      { text: "Security 4624 An account was successfully logged on account=svc_backup", expect: "4624" },
      { text: "Security 4672 Special privileges assigned account=Administrator", expect: "4672" } ] },
    { id: "rx-logon-user", tier: "T1", title: "Account name from failed logons", hint: "it follows account=", solution: "account=(\\w+)", lines: [
      { text: "4625 logon failure account=jsmith src=203.0.113.45", expect: "jsmith" },
      { text: "4625 logon failure account=afranklin src=203.0.113.45", expect: "afranklin" },
      { text: "4625 logon failure account=Administrator src=203.0.113.45", expect: "Administrator" } ] },
    { id: "rx-http-status", tier: "T1", title: "HTTP status code from web logs", hint: "three digits after the protocol", solution: "HTTP/1\\.1 (\\d{3})", lines: [
      { text: "10.2.0.30 GET /login HTTP/1.1 200 1534", expect: "200" },
      { text: "203.0.113.45 GET /admin.php HTTP/1.1 403 12", expect: "403" },
      { text: "203.0.113.45 POST /upload HTTP/1.1 500 0", expect: "500" } ] },
    { id: "rx-dns-domain", tier: "T2", title: "Queried domain from DNS logs", hint: "it follows name=", solution: "name=(\\S+)", lines: [
      { text: "dns query type=A name=cdn-a1b2.telemetry-sync.net client=10.2.0.9", expect: "cdn-a1b2.telemetry-sync.net" },
      { text: "dns query type=A name=www.bing.com client=10.2.0.9", expect: "www.bing.com" },
      { text: "dns query type=TXT name=x7.dropzone-cloud.io client=10.2.0.9", expect: "x7.dropzone-cloud.io" } ] },
    { id: "rx-flow-bytes", tier: "T2", title: "Bytes transferred from flow logs", hint: "the number after bytes=", solution: "bytes=(\\d+)", lines: [
      { text: "flow src=10.2.0.9 dst=185.220.101.47 bytes=641204992 proto=tcp/443", expect: "641204992" },
      { text: "flow src=10.2.0.9 dst=8.8.8.8 bytes=512 proto=udp/53", expect: "512" },
      { text: "flow src=10.2.0.9 dst=185.220.101.47 bytes=88080384 proto=tcp/443", expect: "88080384" } ] },
    { id: "rx-sysmon-hash", tier: "T2", title: "SHA256 hash from Sysmon logs", hint: "64 hex characters after SHA256=", solution: "SHA256=([a-f0-9]{64})", lines: [
      { text: "Sysmon/1 image=payload.exe SHA256=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", expect: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" },
      { text: "Sysmon/1 image=tool.exe SHA256=cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe", expect: "cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe" },
      { text: "Sysmon/3 image=payload.exe dst=185.220.101.5 port=443", expect: null } ] },
    { id: "rx-proxy-url", tier: "T3", title: "Full URL from proxy logs", hint: "it follows url=", solution: "url=(\\S+)", lines: [
      { text: "proxy CONNECT url=https://cdn-a1b2.telemetry-sync.net/beacon user=svc_backup", expect: "https://cdn-a1b2.telemetry-sync.net/beacon" },
      { text: "proxy GET url=http://45.9.148.22/x user=deploy", expect: "http://45.9.148.22/x" },
      { text: "proxy GET url=https://update.microsoft.com/patch user=svc_backup", expect: "https://update.microsoft.com/patch" } ] }
  ];

  var TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact"];

  var STOP = {}; "the a an and or of to in on for with is are was were be been this that from into into an your you".split(" ").forEach(function (w) { STOP[w] = 1; });
  function sig(text) {
    return String(text || "").toLowerCase().replace(/[^a-z0-9 ]+/g, " ").split(/\s+/).filter(function (w) { return w.length > 3 && !STOP[w]; });
  }
  function scriptedCount(s) { return (s.logScript || []).length + (s.finale || []).length; }
  function iocRefs(s) { return (s.iocs || []).filter(function (io) { return io.ref && /^(ip|domain|hash|url)\./.test(io.ref); }); }

  // ---- build the pure-metadata catalog from scenario data ----
  function tierRank(t) { return { T1: 0, T2: 1, T3: 2, AE: 3 }[t]; }
  function buildCatalog() {
    var scns = (SOC.scenarios && SOC.scenarios.list) || [];
    var byTier = { T1: [], T2: [], T3: [], AE: [] };
    scns.forEach(function (s) { if (s.kind !== "grc" && byTier[s.tier]) byTier[s.tier].push(s); });
    var picked = [];
    ["T1", "T2", "T3", "AE"].forEach(function (t) { picked = picked.concat(byTier[t]); }); // every operational scenario
    var list = [];
    picked.forEach(function (s) {
      var sc = scriptedCount(s);
      var supports = [];
      if (sc >= 2) supports.push("triage");
      if (sc >= 4) supports.push("timeline");
      if (iocRefs(s).length >= 1) supports.push("ioc");
      if (sc >= 3 && iocRefs(s).length >= 1) supports.push("pivot");
      if (sc >= 3 && (s.briefing && s.briefing.tactics || []).length >= 1) supports.push("attack");
      if (s.answerKey && s.answerKey.rootCause) supports.push("write");
      supports.forEach(function (type) {
        list.push({
          id: type + ":" + s.id, type: type, scenarioId: s.id, tier: s.tier,
          title: TYPES[type].verb + " · " + s.title, points: 40, dcwf: TYPES[type].dcwf
        });
      });
    });
    REGEX_DRILLS.forEach(function (r) {
      list.push({ id: "regex:" + r.id, type: "regex", scenarioId: null, tier: r.tier, title: TYPES.regex.verb + " · " + r.title, regexTitle: r.title, points: 40, dcwf: TYPES.regex.dcwf, _regex: r });
    });
    return list;
  }

  // ---- lazy concrete-drill construction (needs the log engine) ----
  var base = 1700000000000;
  function renderScripted(scn) {
    var ent = SOC.entities.buildEntities(scn.seed), rng = SOC.prng.makeRng("skills:" + scn.seed);
    var evs = [];
    (scn.logScript || []).forEach(function (e) { evs.push({ t: e.t, template: e.template, params: e.params }); });
    (scn.finale || []).forEach(function (e) { evs.push({ t: e.t, template: e.template, params: e.params }); });
    evs.sort(function (a, b) { return a.t - b.t; });
    return evs.map(function (e) {
      var ev = SOC.logEngine.renderEvent({ template: e.template, params: e.params }, rng, ent, base + e.t * 1000);
      return { t: e.t, template: e.template, truth: ev.truthLabel, source: ev.source, msg: ev.msg, raw: ev.raw, mitre: ev.mitre };
    });
  }
  function seededShuffle(arr, seedStr) {
    var rng = SOC.prng.makeRng(seedStr), a = arr.slice();
    for (var i = a.length - 1; i > 0; i--) { var j = rng.int(0, i); var t = a[i]; a[i] = a[j]; a[j] = t; }
    return a;
  }
  function label(ev) { return String(ev.msg || ev.raw || ev.template || "event").slice(0, 88); }

  function build(drill) {
    if (drill.type === "regex") {
      var rgx = drill._regex;
      return rgx ? { prompt: "Extract this field from the raw logs: " + rgx.title + ".", hint: rgx.hint, lines: rgx.lines } : null;
    }
    var scn = SOC.scenarios.byId[drill.scenarioId];
    if (!scn) return null;
    var ent = SOC.entities.buildEntities(scn.seed);
    var events = renderScripted(scn);

    if (drill.type === "triage") {
      var rng = SOC.prng.makeRng("skills-noise:" + scn.seed);
      var recs = events.slice(0, 8).map(function (e) { return { _truth: e.truth, t: e.t, source: e.source, message: e.msg, raw: e.raw }; });
      var span = (events[events.length - 1] || { t: 120 }).t + 20;
      for (var i = 0; i < 5; i++) {
        var ne = SOC.logEngine.makeNoise(rng, ent, base + rng.int(0, span) * 1000);
        recs.push({ _truth: ne.truthLabel, t: Math.round((ne.ts - base) / 1000), source: ne.source, message: ne.msg, raw: ne.raw });
      }
      recs = seededShuffle(recs, "triage:" + scn.seed).sort(function (a, b) { return a.t - b.t; });
      return { records: recs };
    }

    if (drill.type === "timeline") {
      var correctItems = events.map(function (e, i) { return { id: i, label: e.t + "s · " + label(e) }; });
      var scrambled = seededShuffle(correctItems, "timeline:" + scn.seed);
      // guard: ensure scramble differs from correct
      if (scrambled.map(function (x) { return x.id; }).join() === correctItems.map(function (x) { return x.id; }).join() && scrambled.length > 1) {
        scrambled.push(scrambled.shift());
      }
      return { items: scrambled, correct: correctItems.map(function (x) { return x.id; }) };
    }

    if (drill.type === "ioc") {
      var refs = iocRefs(scn);
      var expected = refs.map(function (io) { return ent[io.ref]; }).filter(Boolean);
      var lines = events.map(function (e) { return e.raw || e.msg; }).filter(Boolean);
      // add a couple of benign noise lines as decoys
      var nrng = SOC.prng.makeRng("skills-iocnoise:" + scn.seed), decoys = [];
      for (var d = 0; d < 3; d++) { var ne = SOC.logEngine.makeNoise(nrng, ent, base + d * 1000); if (ne.raw) { lines.push(ne.raw); if (ne.src_ip) decoys.push(ne.src_ip); } }
      lines = seededShuffle(lines, "ioclines:" + scn.seed);
      var raw = lines.join("\n"), rawLower = raw.toLowerCase();
      // only ask for indicators that actually appear in the shown logs
      expected = expected.filter(function (v) { return rawLower.indexOf(String(v).toLowerCase()) >= 0; });
      return { raw: raw, expected: expected, decoys: decoys };
    }

    if (drill.type === "attack") {
      var M = (SOC.scenarios && SOC.scenarios.MITRE) || {};
      function collect(dedup) {
        var items = [], correct = [], seen = {};
        events.forEach(function (e) {
          if (!e.mitre) return;
          var id = String(e.mitre).split(".")[0];
          var tac = M[e.mitre] && M[e.mitre].tactic || (M[id] && M[id].tactic);
          if (!tac || (dedup && seen[e.template])) return;
          seen[e.template] = 1;
          items.push({ label: label(e) }); correct.push(tac);
        });
        return { items: items, correct: correct };
      }
      var r = collect(true);
      if (r.items.length < 2) r = collect(false);   // relax dedup if too few distinct techniques
      var items = r.items.slice(0, 6), correct = r.correct.slice(0, 6);
      // dropdown always includes the correct tactics (e.g. AI/ATLAS tactics on AE shifts)
      var tacs = TACTICS.slice(); correct.forEach(function (t) { if (tacs.indexOf(t) < 0) tacs.push(t); });
      return { items: items, correct: correct, tactics: tacs };
    }

    if (drill.type === "write") {
      var ak = scn.answerKey || {};
      var rubric = [{ concept: "the root cause", any: sig(ak.rootCause).slice(0, 8) }];
      (ak.containment || []).slice(0, 3).forEach(function (c) { rubric.push({ concept: c.toLowerCase(), any: sig(c) }); });
      rubric = rubric.filter(function (r) { return r.any.length; });
      return { prompt: "You are closing this incident: \"" + (scn.briefing && scn.briefing.subject || scn.title) + "\". In your own words, state the root cause and the containment actions you would take, and why.", rubric: rubric };
    }

    if (drill.type === "pivot") {
      var cands = (scn.iocs || []).map(function (io) { return io.ref && ent[io.ref]; }).filter(Boolean);
      var byVal = {};
      cands.forEach(function (v) {
        var vl = String(v).toLowerCase(), ids = [];
        events.forEach(function (e, i) { var hay = ((e.raw || "") + " " + (e.msg || "")).toLowerCase(); if (hay.indexOf(vl) >= 0) ids.push(i); });
        if (ids.length && (!byVal[v] || ids.length > byVal[v].length)) byVal[v] = ids;
      });
      var pivotValue = null, pivotIds = [];
      Object.keys(byVal).forEach(function (v) { if (byVal[v].length > pivotIds.length) { pivotValue = v; pivotIds = byVal[v]; } });
      if (!pivotValue || pivotIds.length < 2) return { prompt: "", events: [], pivotValues: [], correctEventIds: [] }; // not viable
      var evObjs = events.map(function (e, i) { return { id: "e" + i, label: e.t + "s · " + label(e), contains: pivotIds.indexOf(i) >= 0 }; });
      if (evObjs.filter(function (o) { return !o.contains; }).length < 1) {   // add decoys so the selection is non-trivial
        var nr = SOC.prng.makeRng("pivotnoise:" + scn.seed);
        for (var k = 0; k < 2; k++) { var ne = SOC.logEngine.makeNoise(nr, ent, base + k * 1000); evObjs.push({ id: "n" + k, label: Math.round((ne.ts - base) / 1000) + "s · " + String(ne.msg || ne.raw || "benign").slice(0, 88), contains: false }); }
      }
      var correctEventIds = evObjs.filter(function (o) { return o.contains; }).map(function (o) { return o.id; });
      return { prompt: "You caught one alert in this incident. Pivot through the logs to map the whole attack.", events: seededShuffle(evObjs, "pivot:" + scn.seed), pivotValues: [pivotValue], correctEventIds: correctEventIds };
    }
    return null;
  }

  var list = buildCatalog();
  // Where the log engine is loaded, drop any ATT&CK drill that cannot produce
  // at least two mappable techniques, so no listed drill is a dead end.
  if (SOC.logEngine && SOC.dataset && SOC.entities) {
    list = list.filter(function (d) {
      if (d.type !== "attack" && d.type !== "ioc" && d.type !== "pivot") return true;   // triage/timeline/write always viable
      var b = build(d); if (!b) return false;
      if (d.type === "attack") return b.items && b.items.length >= 2;
      if (d.type === "ioc") return b.expected && b.expected.length >= 1;
      return b.pivotValues && b.pivotValues.length >= 1 && b.correctEventIds && b.correctEventIds.length >= 2;   // pivot
    });
  }
  SOC.skills = { TYPES: TYPES, TACTICS: TACTICS, list: list, byId: function (id) { for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i]; return null; }, build: build, count: list.length };
})();
