/* SOC Range :: dcwf.data.js
 * Maps each shift tier to a DoD Cyber Workforce Framework (DCWF/NICE) work role
 * and representative tasks, so students see which real job each shift trains for.
 * Pure metadata, loads anywhere.
 */
(function () {
  var SOC = self.SOC || (self.SOC = {});
  var TIERS = {
    T1: { role: "Cyber Defense Analyst", code: "511", tasks: ["T958 continual monitoring", "T750 event correlation", "T1109 validate alerts"] },
    T2: { role: "Cyber Defense Incident Responder", code: "531", tasks: ["T762 real-time incident handling", "T959 analyze malicious activity", "T723 document and escalate"] },
    T3: { role: "Cyber Defense Analyst · threat hunt", code: "511", tasks: ["T1103 determine TTPs", "T1112 reconstruct the attack", "T433 analyze network traffic"] },
    AE: { role: "Cyber Defense Analyst · cloud, identity, AI", code: "511", tasks: ["T1103 determine TTPs", "T959 analyze malicious activity", "T472 validate alerts with staff"] },
    GRC: { role: "Security Control Assessor", code: "612", tasks: ["assess controls to NIST 800-53A", "examine, interview, and test", "document and own findings"] }
  };
  SOC.dcwf = {
    tiers: TIERS,
    forTier: function (key) { return TIERS[key] || null; },
    forScenario: function (scn) { return scn ? (TIERS[scn.tier] || null) : null; }
  };
})();
