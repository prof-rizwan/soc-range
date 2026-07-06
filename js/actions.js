/* SOC Range :: actions.js
 * Reusable "analyst action" toolkit. These are the interactions a real Tier 1
 * or Tier 2 analyst performs, not multiple choice: triage a queue, reconstruct
 * a timeline, extract indicators from raw logs, map behavior to ATT&CK, and
 * write an assessment. Each type is split into a PURE grader (SOC.actions.grade,
 * testable with no DOM) and a DOM renderer (SOC.actions.render).
 */
(function () {
  var SOC = self.SOC || (self.SOC = {});

  // ---------- shared helpers ----------
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function norm(s) { return String(s == null ? "" : s).trim().toLowerCase(); }
  function clampPct(x) { return Math.max(0, Math.min(100, Math.round(x))); }

  // Pull IOC-looking tokens out of free text (what an analyst would copy out).
  var RX = {
    ip: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi,
    hash: /\b[a-f0-9]{32,64}\b/gi,
    url: /\bhttps?:\/\/[^\s"'<>]+/gi,
    email: /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi
  };
  function extractTokens(text) {
    var set = {};
    Object.keys(RX).forEach(function (k) {
      var m = String(text || "").match(RX[k]);
      if (m) m.forEach(function (t) { set[norm(t.replace(/[)\].,;]+$/, ""))] = 1; });
    });
    return Object.keys(set);
  }

  // Significant words for keyword-coverage grading of free text.
  var STOP = {};
  "the a an and or of to in on for with is are was were be been being this that these those it its as at by from into your you student analyst".split(" ").forEach(function (w) { STOP[w] = 1; });
  function keywords(text) {
    return norm(text).replace(/[^a-z0-9 ]+/g, " ").split(/\s+/).filter(function (w) { return w.length > 3 && !STOP[w]; });
  }

  // ---------- pure graders ----------
  var grade = {
    // answers: array of "malicious"|"suspicious"|"benign" per record (or null).
    // records: array with ._truth. justifications: array of strings (required to escalate).
    triage: function (answers, records, justifications) {
      var n = records.length, correct = 0, missingJust = 0, details = [];
      for (var i = 0; i < n; i++) {
        var want = records[i]._truth || "benign";
        var got = answers[i] || null;
        var ok = got === want;
        if (ok) correct++;
        // escalating (calling malicious) requires a written justification
        var needJust = got === "malicious";
        var just = (justifications && justifications[i]) || "";
        if (needJust && keywords(just).length < 2) missingJust++;
        details.push({ i: i, want: want, got: got, ok: ok, justOk: !needJust || keywords(just).length >= 2 });
      }
      var base = n ? correct / n : 0;
      // each un-justified escalation costs a little; you must show your reasoning
      var penalty = n ? Math.min(0.25, missingJust * 0.05) : 0;
      var score = clampPct((base - penalty) * 100);
      var fb = correct + " of " + n + " dispositions correct" + (missingJust ? ", " + missingJust + " escalation(s) lacked a written justification" : "") + ".";
      return { score: score, max: 100, correct: correct, total: n, feedback: fb, details: details };
    },

    // order: array of item ids in the student's order. correct: array of ids in true order.
    timeline: function (order, correct) {
      var pos = {}; correct.forEach(function (id, i) { pos[id] = i; });
      var seq = order.filter(function (id) { return id in pos; });
      var pairs = 0, concord = 0;
      for (var i = 0; i < seq.length; i++) for (var j = i + 1; j < seq.length; j++) {
        pairs++;
        if ((pos[seq[i]] - pos[seq[j]]) < 0) concord++;
      }
      var acc = pairs ? concord / pairs : (seq.length ? 1 : 0);
      var exact = 0; seq.forEach(function (id, i) { if (pos[id] === i) exact++; });
      var score = clampPct(acc * 100);
      return { score: score, max: 100, orderedPairs: concord, pairs: pairs, exactPositions: exact, total: correct.length, feedback: exact + " of " + correct.length + " events in exactly the right position, " + Math.round(acc * 100) + "% of ordering correct." };
    },

    // text: what the student typed. expected: array of true IOC strings. decoys: benign IOCs that must NOT be listed.
    ioc: function (text, expected, decoys) {
      var got = extractTokens(text);
      var want = expected.map(norm), bad = (decoys || []).map(norm);
      var tp = 0, fp = 0;
      var gotSet = {}; got.forEach(function (t) { gotSet[t] = 1; });
      Object.keys(gotSet).forEach(function (t) {
        if (want.indexOf(t) >= 0) tp++;
        else fp++;   // anything not a true IOC (including decoys) is a false positive
      });
      var recall = want.length ? tp / want.length : 0;
      var precision = (tp + fp) ? tp / (tp + fp) : 0;
      var f1 = (precision + recall) ? 2 * precision * recall / (precision + recall) : 0;
      var score = clampPct(f1 * 100);
      return { score: score, max: 100, found: tp, expected: want.length, falsePositives: fp, precision: precision, recall: recall, feedback: tp + " of " + want.length + " indicators found" + (fp ? ", " + fp + " false positive(s)" : "") + "." };
    },

    // answers: array of tactic strings per event. correct: array of correct tactic strings.
    attack: function (answers, correct) {
      var n = correct.length, ok = 0;
      for (var i = 0; i < n; i++) if (norm(answers[i]) === norm(correct[i])) ok++;
      return { score: clampPct(n ? ok / n * 100 : 0), max: 100, correct: ok, total: n, feedback: ok + " of " + n + " techniques mapped correctly." };
    },

    // chosen: array of selected ids. correct: array of correct ids. Scored on precision/recall.
    select: function (chosen, correct) {
      var c = {}; correct.forEach(function (id) { c[id] = 1; });
      var seen = {}, tp = 0, fp = 0;
      chosen.forEach(function (id) { if (seen[id]) return; seen[id] = 1; if (c[id]) tp++; else fp++; });
      var precision = (tp + fp) ? tp / (tp + fp) : 0, recall = correct.length ? tp / correct.length : 0;
      var f1 = (precision + recall) ? 2 * precision * recall / (precision + recall) : 0;
      return { score: clampPct(f1 * 100), max: 100, correct: tp, expected: correct.length, wrong: fp, feedback: tp + " of " + correct.length + " correct" + (fp ? ", " + fp + " wrong selection(s)" : "") + "." };
    },

    // typed: the indicator the student says ties the attack together. selectedIds: events they linked.
    // drill: { pivotValues:[acceptable strings], correctEventIds:[ids] }
    pivot: function (typed, selectedIds, drill) {
      var tn = norm(typed);
      var pivotOk = tn.length > 2 && drill.pivotValues.some(function (v) { return tn.indexOf(norm(v)) >= 0; });
      var ev = grade.select(selectedIds, drill.correctEventIds);   // F1 on the linked events
      var score = clampPct((pivotOk ? 50 : 0) + 0.5 * ev.score);
      var fb = (pivotOk ? "Right pivot indicator" : "That is not the indicator that ties the attack together") + ". " +
        ev.correct + " of " + drill.correctEventIds.length + " linked events found" + (ev.wrong ? ", " + ev.wrong + " wrong" : "") + ".";
      return { score: score, max: 100, pivotOk: pivotOk, eventScore: ev.score, feedback: fb };
    },

    // text: student's written assessment. rubric: array of {concept, any:[keywords]}.
    write: function (text, rubric) {
      var have = {}; keywords(text).forEach(function (w) { have[w] = 1; });
      var covered = [], missed = [];
      rubric.forEach(function (r) {
        var hit = r.any.some(function (k) { return have[norm(k)] || norm(text).indexOf(norm(k)) >= 0; });
        (hit ? covered : missed).push(r.concept);
      });
      var wc = keywords(text).length;
      var tooShort = wc < 12;
      var base = rubric.length ? covered.length / rubric.length : 0;
      var score = clampPct(tooShort ? Math.min(base, 0.4) * 100 : base * 100);
      var fb = covered.length + " of " + rubric.length + " key points addressed" + (tooShort ? " (write more detail to score higher)" : "") + (missed.length ? ". Consider: " + missed.join(", ") : ".");
      return { score: score, max: 100, covered: covered, missed: missed, feedback: fb };
    },

    // pattern: the student's regex body. drill.lines: [{text, expect}] where expect is
    // the value the pattern should capture, or null for a line it should not match.
    regex: function (pattern, drill) {
      if (!pattern || !pattern.trim()) return { score: 0, max: 100, feedback: "Enter a regular expression." };
      var re;
      try { re = new RegExp(pattern); } catch (e) { return { score: 0, max: 100, invalid: true, feedback: "That is not a valid regular expression: " + e.message }; }
      var correct = 0, details = [];
      drill.lines.forEach(function (ln) {
        var m = null; try { m = re.exec(ln.text); } catch (e) {}
        var got = m ? (m[1] !== undefined ? m[1] : m[0]) : null;
        var want = ln.expect == null ? null : ln.expect;
        var ok = (want == null) ? (got == null) : (got != null && norm(got) === norm(want));
        if (ok) correct++;
        details.push({ text: ln.text, got: got, want: want, ok: ok });
      });
      return { score: clampPct(correct / drill.lines.length * 100), max: 100, correct: correct, total: drill.lines.length, details: details, feedback: correct + " of " + drill.lines.length + " lines parsed correctly." };
    }
  };

  // ---------- DOM renderers ----------
  // Each renderer builds interactive UI into `mount`, wires a Grade button, and
  // calls onGrade(result) when the student submits. Returns nothing.
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
  function gradeBtn(label) { return '<button class="btn primary act-grade" type="button">' + (label || "Grade my work") + "</button>"; }
  function verdict(score) { return score >= 80 ? "pass" : score >= 50 ? "partial" : "err"; }

  var render = {
    triage: function (mount, drill, onGrade) {
      var recs = drill.records;
      var rows = recs.map(function (r, i) {
        return '<tr data-i="' + i + '"><td class="mono">' + r.t + 's</td><td class="mono">' + esc(r.source) + "</td><td class=\"mono\">" + esc((r.message || r.raw || "").slice(0, 90)) + '</td>' +
          '<td><select class="act-disp"><option value="">disposition...</option><option value="benign">Benign</option><option value="suspicious">Suspicious</option><option value="malicious">Escalate (malicious)</option></select></td>' +
          '<td><input class="act-just search" placeholder="reason (required to escalate)" style="min-width:150px" /></td></tr>';
      }).join("");
      mount.innerHTML = '<p class="act-help">Work the alert queue. Disposition every event, and write a one-line reason for anything you escalate. Benign noise is mixed in on purpose.</p>' +
        '<div style="overflow:auto;border:1px solid var(--line);border-radius:8px"><table class="act-table"><thead><tr><th>t</th><th>source</th><th>event</th><th>disposition</th><th>justification</th></tr></thead><tbody>' + rows + "</tbody></table></div>" +
        '<div class="act-foot">' + gradeBtn("Submit dispositions") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var trs = mount.querySelectorAll("tbody tr"), answers = [], justs = [];
        trs.forEach(function (tr) { answers.push(tr.querySelector(".act-disp").value || null); justs.push(tr.querySelector(".act-just").value || ""); });
        var res = grade.triage(answers, recs, justs);
        // reveal correctness per row
        trs.forEach(function (tr, i) { tr.className = res.details[i].ok ? "act-ok" : "act-no"; });
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    timeline: function (mount, drill, onGrade) {
      var items = drill.items.slice();   // {id, label} already scrambled
      var listId = "tl-" + Math.floor(items.length * 97 + 3);
      mount.innerHTML = '<p class="act-help">Put the attack back in order, earliest first. Use the arrows to move each event. This is how you reconstruct a kill chain.</p>' +
        '<ol class="act-timeline" id="' + listId + '"></ol>' +
        '<div class="act-foot">' + gradeBtn("Check the order") + '<span class="act-result"></span></div>';
      var ol = mount.querySelector("#" + listId);
      function paint() {
        ol.innerHTML = "";
        items.forEach(function (it, i) {
          var li = el("li", "act-tl-row");
          li.innerHTML = '<span class="act-tl-ctrl"><button class="act-up" ' + (i === 0 ? "disabled" : "") + '>▲</button><button class="act-down" ' + (i === items.length - 1 ? "disabled" : "") + '>▼</button></span>' +
            '<span class="act-tl-body">' + esc(it.label) + "</span>";
          li.querySelector(".act-up").addEventListener("click", function () { if (i > 0) { var t = items[i - 1]; items[i - 1] = items[i]; items[i] = t; paint(); } });
          li.querySelector(".act-down").addEventListener("click", function () { if (i < items.length - 1) { var t = items[i + 1]; items[i + 1] = items[i]; items[i] = t; paint(); } });
          ol.appendChild(li);
        });
      }
      paint();
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var res = grade.timeline(items.map(function (it) { return it.id; }), drill.correct);
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    ioc: function (mount, drill, onGrade) {
      mount.innerHTML = '<p class="act-help">Read the raw log lines and pull out every malicious indicator (IPs, domains, hashes, URLs). Do not list the benign ones. One per line or comma-separated.</p>' +
        '<pre class="act-raw">' + esc(drill.raw) + "</pre>" +
        '<textarea class="act-ioc notes" placeholder="Paste the indicators you found..."></textarea>' +
        '<div class="act-foot">' + gradeBtn("Grade indicators") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var res = grade.ioc(mount.querySelector(".act-ioc").value, drill.expected, drill.decoys);
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    attack: function (mount, drill, onGrade) {
      var opts = drill.tactics;   // list of tactic names to choose from
      var rows = drill.items.map(function (it, i) {
        return '<tr data-i="' + i + '"><td class="mono">' + esc(it.label) + "</td><td><select class=\"act-tac\"><option value=\"\">tactic...</option>" +
          opts.map(function (t) { return '<option value="' + esc(t) + '">' + esc(t) + "</option>"; }).join("") + "</select></td></tr>";
      }).join("");
      mount.innerHTML = '<p class="act-help">Map each observed behavior to the MITRE ATT&CK tactic it represents. This is how you turn raw events into a TTP story.</p>' +
        '<table class="act-table"><thead><tr><th>observed behavior</th><th>ATT&CK tactic</th></tr></thead><tbody>' + rows + "</tbody></table>" +
        '<div class="act-foot">' + gradeBtn("Grade mapping") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var ans = []; mount.querySelectorAll("tbody tr").forEach(function (tr) { ans.push(tr.querySelector(".act-tac").value); });
        var res = grade.attack(ans, drill.correct);
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    write: function (mount, drill, onGrade) {
      mount.innerHTML = '<p class="act-help">' + esc(drill.prompt) + "</p>" +
        '<textarea class="act-write notes" style="min-height:150px" placeholder="Write your analysis in full sentences..."></textarea>' +
        '<div class="act-foot">' + gradeBtn("Grade my writeup") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var res = grade.write(mount.querySelector(".act-write").value, drill.rubric);
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    select: function (mount, drill, onGrade) {
      var rows = drill.items.map(function (it) {
        return '<label class="act-check"><input type="checkbox" value="' + esc(it.id) + '" /> <span>' + esc(it.label) + "</span></label>";
      }).join("");
      mount.innerHTML = '<p class="act-help">' + esc(drill.prompt) + "</p>" + rows +
        '<div class="act-foot">' + gradeBtn("Grade selection") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var chosen = [];
        mount.querySelectorAll('input[type="checkbox"]:checked').forEach(function (c) { chosen.push(c.value); });
        var res = grade.select(chosen, drill.correct);
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    pivot: function (mount, drill, onGrade) {
      var evRows = drill.events.map(function (e) {
        return '<label class="act-check"><input type="checkbox" value="' + esc(e.id) + '" /> <span class="mono">' + esc(e.label) + "</span></label>";
      }).join("");
      mount.innerHTML = '<p class="act-help">' + esc(drill.prompt) + "</p>" +
        '<div class="act-piv-q">1 · Read the events. What single indicator ties this attack together? Enter it.</div>' +
        '<input class="act-pivinput search" placeholder="the IP, domain, hash, or account the stages share" style="width:100%;margin:6px 0 14px" />' +
        '<div class="act-piv-q">2 · Pivot on it: select every event where that indicator appears.</div>' +
        evRows +
        '<div class="act-foot">' + gradeBtn("Grade pivot") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var typed = mount.querySelector(".act-pivinput").value, chosen = [];
        mount.querySelectorAll('input[type="checkbox"]:checked').forEach(function (c) { chosen.push(c.value); });
        var res = grade.pivot(typed, chosen, drill);
        showResult(mount, res); onGrade && onGrade(res);
      });
    },

    regex: function (mount, drill, onGrade) {
      var lines = drill.lines.map(function (ln, i) { return '<div class="act-rxline" data-i="' + i + '">' + esc(ln.text) + "</div>"; }).join("");
      mount.innerHTML = '<p class="act-help">' + esc(drill.prompt) + (drill.hint ? ' <span style="color:var(--ink-faint)">Hint: ' + esc(drill.hint) + "</span>" : "") + "</p>" +
        '<div class="act-raw act-rxlines">' + lines + "</div>" +
        '<div class="act-piv-q">Write a regex. Capture the value in a group, or match it directly.</div>' +
        '<input class="act-pivinput act-rxinput" placeholder="e.g. src=(\\S+)" style="width:100%;margin:6px 0 12px" />' +
        '<div class="act-foot">' + gradeBtn("Test and grade") + '<span class="act-result"></span></div>';
      mount.querySelector(".act-grade").addEventListener("click", function () {
        var res = grade.regex(mount.querySelector(".act-rxinput").value, drill);
        if (res.details) mount.querySelectorAll(".act-rxline").forEach(function (elm, i) {
          var d = res.details[i]; if (!d) return;
          elm.className = "act-rxline " + (d.ok ? "rx-ok" : "rx-no");
          elm.setAttribute("title", d.got == null ? "no match" : "captured: " + d.got);
        });
        showResult(mount, res); onGrade && onGrade(res);
      });
    }
  };

  function showResult(mount, res) {
    var span = mount.querySelector(".act-result");
    if (span) span.innerHTML = '<span class="act-verdict ' + verdict(res.score) + '">' + res.score + "% · " + esc(res.feedback) + "</span>";
  }

  SOC.actions = { grade: grade, render: render, extractTokens: extractTokens };
})();
