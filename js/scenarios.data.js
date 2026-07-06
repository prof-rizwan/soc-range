/* SOC Range :: scenarios.data.js
 * The scenario library. Each scenario is pure data so non-developers can
 * author new ones. Answer keys live here because grading is client-side
 * (a low-stakes academic integrity signal, per the design notes).
 *
 * t values in logScript and repeat are seconds into the shift.
 */
(function () {
  "use strict";
  var SOC = (self.SOC = self.SOC || {});

  // Minimal MITRE ATT&CK reference for in-app tooltips and the debrief.
  var MITRE = {
    "T1110": { name: "Brute Force", tactic: "Credential Access" },
    "T1566": { name: "Phishing", tactic: "Initial Access" },
    "T1204": { name: "User Execution", tactic: "Execution" },
    "T1059.001": { name: "PowerShell", tactic: "Execution" },
    "T1071.001": { name: "Web Protocols (C2)", tactic: "Command and Control" },
    "T1071.004": { name: "DNS (C2)", tactic: "Command and Control" },
    "T1021.002": { name: "SMB / Admin Shares", tactic: "Lateral Movement" },
    "T1486": { name: "Data Encrypted for Impact", tactic: "Impact" },
    "T1041": { name: "Exfiltration Over C2 Channel", tactic: "Exfiltration" },
    "T1046": { name: "Network Service Discovery", tactic: "Discovery" },
    "T1530": { name: "Data from Cloud Storage", tactic: "Collection" },
    "T1078.004": { name: "Cloud Accounts", tactic: "Defense Evasion" },
    "T1528": { name: "Steal Application Access Token", tactic: "Credential Access" },
    "T1539": { name: "Steal Web Session Cookie", tactic: "Credential Access" },
    "T1114.003": { name: "Email Forwarding Rule", tactic: "Collection" },
    "T1105": { name: "Ingress Tool Transfer", tactic: "Command and Control" },
    "T1190": { name: "Exploit Public-Facing Application", tactic: "Initial Access" },
    "T1505.003": { name: "Web Shell", tactic: "Persistence" },
    "T1567.002": { name: "Exfiltration to Cloud Storage", tactic: "Exfiltration" },
    "T1496": { name: "Resource Hijacking", tactic: "Impact" },
    "T1550.002": { name: "Pass the Hash", tactic: "Lateral Movement" },
    "T1558.003": { name: "Kerberoasting", tactic: "Credential Access" },
    "T1098": { name: "Account Manipulation", tactic: "Persistence" },
    "T1091": { name: "Replication Through Removable Media", tactic: "Initial Access" },
    "T1053.005": { name: "Scheduled Task", tactic: "Persistence" },
    "T1562.001": { name: "Disable or Modify Tools", tactic: "Defense Evasion" },
    "T1621": { name: "MFA Request Generation", tactic: "Credential Access" },
    "T1078": { name: "Valid Accounts", tactic: "Defense Evasion" },
    "T1213": { name: "Data from Information Repositories", tactic: "Collection" },
    "T1195.002": { name: "Compromise Software Supply Chain", tactic: "Initial Access" },
    "T1491.001": { name: "Internal Defacement", tactic: "Impact" },
    "T1547.001": { name: "Registry Run Keys / Startup Folder", tactic: "Persistence" },
    "T1558.001": { name: "Golden Ticket", tactic: "Credential Access" },
    "T1074": { name: "Data Staged", tactic: "Collection" },
    "T1087.004": { name: "Cloud Account Discovery", tactic: "Discovery" },
    "T1567": { name: "Exfiltration Over Web Service", tactic: "Exfiltration" },
    "T1110.003": { name: "Password Spraying", tactic: "Credential Access" },
    "T1003.006": { name: "DCSync", tactic: "Credential Access" },
    "T1136.002": { name: "Create Account: Domain Account", tactic: "Persistence" },
    "T1090.003": { name: "Multi-hop Proxy (Tor)", tactic: "Command and Control" },
    "T1656": { name: "Impersonation (deepfake / vishing)", tactic: "Initial Access" },
    "T1485": { name: "Data Destruction", tactic: "Impact" },
    "T1136": { name: "Create Account", tactic: "Persistence" },
    "T1199": { name: "Trusted Relationship", tactic: "Initial Access" },
    "AML.T0051": { name: "LLM Prompt Injection", tactic: "AI / ML Attack" },
    "AML.T0057": { name: "LLM Data Leakage", tactic: "AI / ML Attack" },
    "AML.T0020": { name: "Poison Training Data", tactic: "AI / ML Attack" },
    "AML.T0024": { name: "Exfiltration via ML Inference API", tactic: "AI / ML Attack" },
    "AML.T0043": { name: "Craft Adversarial Data", tactic: "AI / ML Attack" }
  };

  var SCN = [];

  SCN.push({
    id: "SC-T1-01", title: "Brute Force Against RDP", tier: "T1",
    categories: ["Cloud and Identity"], severity: "medium", seed: "rdp-7741",
    briefing: {
      from: "CISO", subject: "Lockout alerts on a finance workstation",
      body: "Service desk is seeing repeated logon failures targeting the local Administrator account on a finance machine exposed through a misconfigured firewall rule. Confirm whether this is a brute force attempt, decide if it succeeded, and escalate if needed.",
      objectives: ["Validate the alert as true or false positive", "Determine if any logon succeeded", "Recommend an escalation decision"],
      tactics: ["Credential Access"]
    },
    logScript: [
      { t: 2, template: "rdp_fail" }, { t: 4, template: "rdp_fail" },
      { t: 6, template: "rdp_fail" }, { t: 9, template: "decoy_fp" },
      { t: 12, template: "rdp_fail" }, { t: 16, template: "rdp_fail" }
    ],
    repeat: [{ template: "rdp_fail", start: 18, end: 70, every: 3 },
             { template: "port_scan", start: 25, end: 60, every: 7 }],
    finale: [{ t: 74, template: "rdp_success" }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1110", note: "Source of brute force, foreign ASN" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What confirms this is a brute force and not a typo storm?", options: ["High volume of 4625 from one external IP at machine speed", "A single 4625 event", "User opened an email"], correct: 0, rationale: "Brute force shows a high rate of failures from one source, faster than human typing." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "First containment action?", options: ["Block the source IP and remove the public RDP exposure", "Reimage the workstation", "Reset every user password"], correct: 0, rationale: "Stop the exposure and the source first. RDP should never face the internet." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Did the attacker eventually authenticate?", type: "single", options: ["Yes, a 4624 success followed the failures", "No, all attempts failed"], answer: 0, points: 15, explain: "Event 4624 from the same external IP after the 4625 storm means the brute force succeeded." },
      { id: "q2", prompt: "Which control would have prevented internet exposure?", type: "single", options: ["RDP behind VPN or gateway with MFA", "A longer password only", "Antivirus"], answer: 0, points: 10, explain: "Network exposure is the root issue. RDP belongs behind a gateway with MFA." }
    ],
    hints: ["Sort the SIEM by source IP and watch the failure rate.", "Look for a 4624 success near the end of the failure run.", "The attacker IP appears in Threat Intel flagged malicious."],
    answerKey: { rootCause: "Internet-exposed RDP brute forced to a successful Administrator logon.", expectedIOCs: ["ip.attacker"], containment: ["Block source IP", "Remove public RDP", "Reset local admin"] },
    debrief: "A strong Tier 1 analyst confirms the pattern, checks for success, and escalates the moment a 4624 appears. The lesson: failures matter less than the one success."
  });

  SCN.push({
    id: "SC-T1-02", title: "User-Reported Phishing Email", tier: "T1",
    categories: ["Endpoint Compromise"], severity: "medium", seed: "phish-2290",
    briefing: {
      from: "CISO", subject: "Reported phish in the billing department",
      body: "A billing employee forwarded a suspicious mailbox-verification email. Determine if it is malicious, whether anyone clicked, and what indicators to add to the blocklist.",
      objectives: ["Assess the email and its link", "Check for any click or follow-on activity", "Extract indicators for blocking"],
      tactics: ["Initial Access"]
    },
    logScript: [
      { t: 3, template: "phish_received" }, { t: 8, template: "decoy_fp" },
      { t: 20, template: "phish_received" }
    ],
    repeat: [{ template: "decoy_fp", start: 10, end: 80, every: 12 }],
    iocs: [
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Look-alike credential harvesting domain" },
      { type: "url", ref: "url.phish", reputation: "malicious", mitre: "T1566", note: "Fake login page" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "Best indicator that this is phishing?", options: ["Look-alike sender domain with a credential-harvest link", "It mentions the company name", "It has an attachment icon"], correct: 0, rationale: "A look-alike domain plus a login link is the classic credential phish signature." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What protects other users fastest?", options: ["Block the domain and URL, then purge the message tenant-wide", "Email everyone to be careful", "Nothing, only one person got it"], correct: 0, rationale: "Block and purge stops the campaign across all mailboxes." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Did the SIEM show evidence of a successful click leading to compromise?", type: "single", options: ["No confirmed post-click compromise in scope", "Yes, ransomware detonated"], answer: 0, points: 15, explain: "This scenario stops at delivery. The skill is recognizing a phish before it escalates." },
      { id: "q2", prompt: "Which two indicators belong on the blocklist?", type: "multi", options: ["Phishing domain", "Phishing URL", "The reporter's mailbox", "outlook.office365.com"], answer: [0, 1], points: 15, explain: "Block the adversary domain and URL. Never block legitimate infrastructure." }
    ],
    hints: ["Filter SIEM source to syslog and read the mail gateway lines.", "Compare the sender domain to bvhn.org carefully.", "The domain and URL are both in Threat Intel."],
    answerKey: { rootCause: "Credential phishing email delivered, no confirmed compromise.", expectedIOCs: ["domain.phish", "url.phish"], containment: ["Block domain", "Block URL", "Purge message"] },
    debrief: "Good triage separates delivery from compromise. Reporting a phish before anyone clicks is a win, not an incident."
  });

  SCN.push({
    id: "SC-T1-06", title: "Outbound Port Scan Detected", tier: "T1",
    categories: ["Network Anomaly"], severity: "medium", seed: "scan-5512",
    briefing: {
      from: "CISO", subject: "Firewall noise from the server VLAN",
      body: "The perimeter firewall is logging a burst of denied connections fanning across the server subnet. Decide whether this is reconnaissance, where it originates, and how to respond.",
      objectives: ["Classify the activity", "Identify the source", "Choose a proportionate response"],
      tactics: ["Discovery"]
    },
    logScript: [{ t: 2, template: "port_scan" }, { t: 4, template: "port_scan" }],
    repeat: [{ template: "port_scan", start: 5, end: 90, every: 2 }],
    iocs: [{ type: "ip", ref: "ip.attacker", reputation: "suspicious", mitre: "T1046", note: "Scanning source" }],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What pattern marks a horizontal scan?", options: ["One source touching many hosts on the same ports", "One host on one port repeatedly", "Normal web browsing"], correct: 0, rationale: "Horizontal scanning sweeps many destinations on the same ports." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Is the scan internal or external in origin?", type: "single", options: ["External public IP", "Internal workstation"], answer: 0, points: 15, explain: "The source is a public IP hitting the server VLAN from outside." },
      { id: "q2", prompt: "Were the scanned ports allowed or denied?", type: "single", options: ["Denied by the firewall", "Allowed through"], answer: 0, points: 10, explain: "All scan attempts show DENY, so the perimeter held. Monitor and block the source." }
    ],
    hints: ["Filter to the firewall source and group by destination.", "Count how many distinct destinations one source touched.", "Check the action field: ALLOW or DENY."],
    answerKey: { rootCause: "External reconnaissance scan, blocked at perimeter.", expectedIOCs: ["ip.attacker"], containment: ["Block source IP", "Confirm no ALLOW followed"] },
    debrief: "Not every alert is an incident. A blocked scan is reconnaissance to log and block, not a crisis. Proportionate response matters."
  });

  SCN.push({
    id: "SC-T2-01", title: "Ransomware Detonation and Containment", tier: "T2",
    categories: ["Endpoint Compromise"], severity: "critical", seed: "ransom-9001",
    briefing: {
      from: "CISO", subject: "URGENT: files encrypting on the file server",
      body: "A finance user opened a macro document. We now see encryption on the main file share. You own this incident end to end. Contain it, identify the chain, and deliver a post-mortem. Speed matters, but so does evidence.",
      objectives: ["Reconstruct the attack chain", "Contain before full encryption", "Document IOCs and a recovery path"],
      tactics: ["Initial Access", "Execution", "Lateral Movement", "Impact"]
    },
    logScript: [
      { t: 3, template: "phish_received" }, { t: 14, template: "macro_exec" },
      { t: 22, template: "ps_encoded" }, { t: 40, template: "c2_beacon" },
      { t: 70, template: "smb_lateral" }, { t: 95, template: "file_encrypt" },
      { t: 110, template: "ransom_note" }, { t: 120, template: "file_encrypt" }
    ],
    repeat: [{ template: "c2_beacon", start: 45, end: 115, every: 12 }],
    iocs: [
      { type: "hash", ref: "hash.malware", reputation: "malicious", mitre: "T1486", note: "Ransomware binary" },
      { type: "hash", ref: "hash.tool", reputation: "malicious", mitre: "T1059.001", note: "Loader script hash" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "C2 server" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "C2 domain" },
      { type: "account", ref: "user.victim", reputation: "suspicious", mitre: "T1204", note: "Patient zero" }
    ],
    playbook: { phases: [
      { phase: "Containment", steps: [
        { id: "p1", prompt: "First containment action?", options: ["Network-isolate the file server and patient-zero host", "Pay the ransom", "Reboot the file server"], correct: 0, rationale: "Isolation stops spread and preserves evidence. Rebooting can destroy volatile data." },
        { id: "p2", prompt: "Next, to stop the foothold?", options: ["Block the C2 IP and domain at the firewall and proxy", "Delete the ransom note", "Email the staff"], correct: 0, rationale: "Cut command and control so the operator loses live access." }
      ]},
      { phase: "Eradication", steps: [
        { id: "p3", prompt: "How do you remove persistence?", options: ["Identify and remove malicious processes, services, and scheduled tasks on affected hosts", "Run antivirus once and assume done", "Change the wallpaper"], correct: 0, rationale: "Hunt persistence on every touched host, not just the loud one." }
      ]},
      { phase: "Recovery", steps: [
        { id: "p4", prompt: "Safest restore approach?", options: ["Restore from clean offline backups after confirming eradication", "Decrypt with the attacker tool", "Restore immediately, eradicate later"], correct: 0, rationale: "Restore only after eradication, and only from backups the attacker could not reach." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What was the initial access vector?", type: "single", options: ["Macro-enabled phishing document", "Exposed RDP", "USB drop", "Drive-by download"], answer: 0, points: 15, explain: "The chain starts at a phishing email and a Word macro spawning PowerShell." },
      { id: "q2", prompt: "Which ATT&CK technique covers the encryption stage?", type: "single", options: ["T1486 Data Encrypted for Impact", "T1046 Service Discovery", "T1566 Phishing"], answer: 0, points: 10, explain: "Mass encryption maps to T1486, the Impact tactic." },
      { id: "q3", prompt: "Select every confirmed IOC to block.", type: "multi", options: ["C2 IP", "C2 domain", "Ransomware hash", "outlook.office365.com"], answer: [0, 1, 2], points: 15, explain: "Block the C2 and the malware hash. Never the legitimate mail service." }
    ],
    hints: ["Read the SIEM top to bottom: email, macro, PowerShell, beacon, SMB, encryption.", "The C2 beacon repeats on a fixed interval. That periodicity is the tell.", "Cross-check the C2 IP and malware hash in Threat Intel for confirmation."],
    answerKey: { rootCause: "Phishing macro to PowerShell loader to C2 to SMB lateral movement to mass encryption.", expectedIOCs: ["ip.c2", "domain.c2", "hash.malware", "hash.tool"], containment: ["Isolate file server and patient zero", "Block C2 IP and domain", "Disable affected accounts", "Restore from offline backup"] },
    debrief: "The flagship incident. Strong responders isolate fast, cut C2, hunt persistence on every host, and restore only from clean backups. The post-mortem should read as a clear timeline a CISO can brief to leadership."
  });

  SCN.push({
    id: "SC-T2-03", title: "Credential Phishing to Account Takeover", tier: "T2",
    categories: ["Cloud and Identity"], severity: "high", seed: "ato-3340",
    briefing: {
      from: "CISO", subject: "Suspicious sign-in and inbox rule",
      body: "A finance account signed in from an unusual location, then an inbox rule appeared that forwards and hides messages. This looks like account takeover after a phish. Confirm the chain and lock the attacker out without losing evidence.",
      objectives: ["Confirm the takeover", "Identify attacker persistence in the mailbox", "Revoke access and contain"],
      tactics: ["Initial Access", "Credential Access", "Collection"]
    },
    logScript: [
      { t: 3, template: "phish_received" }, { t: 25, template: "ct_foreign_login" },
      { t: 45, template: "inbox_rule" }, { t: 70, template: "oauth_consent" }
    ],
    repeat: [{ template: "decoy_fp", start: 10, end: 80, every: 14 }],
    iocs: [
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Harvest page" },
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1078.004", note: "Sign-in source" },
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1078.004", note: "Compromised identity" }
    ],
    playbook: { phases: [
      { phase: "Containment", steps: [
        { id: "p1", prompt: "Most urgent action on the account?", options: ["Revoke active sessions and force re-auth, then reset the password", "Delete the mailbox", "Only reset the password"], correct: 0, rationale: "Revoking tokens kills the live session. A password reset alone leaves stolen tokens valid." },
        { id: "p2", prompt: "What attacker persistence must be removed?", options: ["The malicious inbox rule and any consented OAuth app", "The user's signature", "Nothing"], correct: 0, rationale: "Inbox rules and OAuth grants survive a password reset. Remove both." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Why is a password reset alone insufficient here?", type: "single", options: ["Stolen session tokens and OAuth grants stay valid", "Passwords never matter", "The user likes the password"], answer: 0, points: 15, explain: "Modern takeover persists via tokens and app consent. Revoke sessions and remove grants." },
      { id: "q2", prompt: "What is the purpose of the attacker inbox rule?", type: "single", options: ["Hide replies and harvest finance threads quietly", "Improve productivity", "Forward spam only"], answer: 0, points: 15, explain: "The rule forwards and deletes finance messages so the victim never sees the fraud." }
    ],
    hints: ["Trace the order: phish, foreign login, inbox rule, OAuth consent.", "Note the sign-in geo against the user's normal location.", "Persistence here is the inbox rule plus the consented app."],
    answerKey: { rootCause: "Phishing led to account takeover with token theft, inbox rule, and OAuth persistence.", expectedIOCs: ["domain.phish", "ip.attacker", "user.compromised"], containment: ["Revoke sessions", "Reset password", "Remove inbox rule", "Revoke OAuth app"] },
    debrief: "Identity is the new perimeter. The lesson is that resetting a password is not containment. You must kill tokens and remove cloud persistence."
  });

  SCN.push({
    id: "SC-T2-05", title: "Data Exfiltration over HTTPS", tier: "T2",
    categories: ["Network Anomaly"], severity: "high", seed: "exfil-6620",
    briefing: {
      from: "CISO", subject: "Large outbound transfer overnight",
      body: "A clinical workstation pushed an unusually large volume of data to an unfamiliar host overnight. Given we hold patient records, treat possible PHI loss seriously. Confirm exfiltration, scope it, and contain.",
      objectives: ["Confirm and size the exfiltration", "Identify the destination", "Contain and assess data-loss impact"],
      tactics: ["Collection", "Exfiltration"]
    },
    logScript: [
      { t: 5, template: "exfil_https", params: { mb: 60 } },
      { t: 30, template: "exfil_https", params: { mb: 220 } },
      { t: 60, template: "exfil_https", params: { mb: 540 } }
    ],
    repeat: [{ template: "exfil_https", params: { mb: 180 }, start: 75, end: 110, every: 15 }],
    iocs: [
      { type: "domain", ref: "domain.exfil", reputation: "malicious", mitre: "T1041", note: "Exfil destination" },
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1041", note: "Exfil server" }
    ],
    playbook: { phases: [
      { phase: "Containment", steps: [
        { id: "p1", prompt: "Fastest way to stop ongoing loss?", options: ["Block the destination and isolate the source host", "Wait for morning", "Email the user"], correct: 0, rationale: "Stop the transfer immediately by blocking the destination and isolating the host." }
      ]},
      { phase: "Assessment", steps: [
        { id: "p2", prompt: "Why does the data type matter here?", options: ["PHI loss triggers HIPAA breach assessment and notification duties", "It does not", "Only credit cards matter"], correct: 0, rationale: "Healthcare data loss carries legal notification obligations. Scope what left." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Roughly how much data left the network?", type: "single", options: ["Hundreds of megabytes and climbing", "A few kilobytes", "Nothing measurable"], answer: 0, points: 15, explain: "Summing the transfers shows hundreds of MB, a serious volume for record data." },
      { id: "q2", prompt: "What makes HTTPS exfiltration hard to spot?", type: "single", options: ["The payload is encrypted, so volume and destination are the main signals", "It is always blocked", "It uses port 23"], answer: 0, points: 10, explain: "Content is hidden by TLS. Analysts rely on volume, destination, and timing." }
    ],
    hints: ["Filter firewall logs by bytes and sort descending.", "Add up the transfer sizes to one destination.", "The destination domain and IP are flagged in Threat Intel."],
    answerKey: { rootCause: "Staged clinical data exfiltrated over HTTPS to an external dropzone.", expectedIOCs: ["domain.exfil", "ip.exfil"], containment: ["Block destination", "Isolate host", "Begin HIPAA breach scoping"] },
    debrief: "Encrypted exfiltration hides content but not behavior. Volume, destination reputation, and timing are your signals. In healthcare, scoping the data is as important as stopping it."
  });

  SCN.push({
    id: "SC-T3-01", title: "Hunt: C2 Beacons by Periodicity", tier: "T3",
    categories: ["Network Anomaly"], severity: "high", seed: "beacon-1180",
    briefing: {
      from: "CISO", subject: "Hunt request: find the quiet beacon",
      body: "No alert fired, but I want you to hunt. Somewhere in the egress traffic a host is calling home on a regular interval, hiding in normal-looking TLS. Find the beacon by its rhythm, not by a signature.",
      objectives: ["Form a hypothesis about beaconing", "Find the periodic callback", "Confirm the C2 and the beaconing host"],
      tactics: ["Command and Control"]
    },
    logScript: [{ t: 4, template: "c2_beacon" }, { t: 8, template: "dns_tunnel" }],
    repeat: [{ template: "c2_beacon", start: 10, end: 120, every: 10 },
             { template: "dns_tunnel", start: 15, end: 120, every: 20 }],
    iocs: [
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Beacon destination" },
      { type: "domain", ref: "domain.c2", reputation: "suspicious", mitre: "T1071.004", note: "DNS tunneling domain" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "What signal best reveals a beacon?", options: ["Regular interval between connections to one destination", "A single large download", "A 404 error"], correct: 0, rationale: "Beaconing shows time regularity. The interval is the hunt signal, not the payload." },
        { id: "p2", prompt: "Which second channel confirms covert C2?", options: ["High-entropy DNS TXT queries to the same actor domain", "Normal web browsing", "A printer log"], correct: 0, rationale: "DNS tunneling alongside the TLS beacon strengthens the C2 finding." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What is the approximate beacon interval?", type: "single", options: ["About every 10 to 12 seconds in sim time", "Once a day", "Random with no pattern"], answer: 0, points: 20, explain: "The repeat fires on a fixed cadence. Spotting that cadence is the hunt skill." },
      { id: "q2", prompt: "Why is a hunt different from alert triage?", type: "single", options: ["It is hypothesis-driven with no prior alert", "It only happens after a breach", "It needs no evidence"], answer: 0, points: 10, explain: "Hunting starts from a hypothesis and searches proactively, before any alert." }
    ],
    hints: ["There is no alert. Start from the hypothesis that something beacons.", "Group outbound TLS by destination and look at time gaps.", "A second covert channel uses DNS TXT records."],
    answerKey: { rootCause: "Undetected host beaconing over TLS with a DNS tunneling backup channel.", expectedIOCs: ["ip.c2", "domain.c2"], containment: ["Block C2 IP and domain", "Isolate beaconing host", "Hunt for the implant"] },
    debrief: "Threat hunting rewards patience and pattern thinking. The beacon hides in plain sight. Its rhythm gives it away, which is why time analysis beats signature matching."
  });

  SCN.push({
    id: "SC-T3-02", title: "Hunt: Living off the Land Binary Abuse", tier: "T3",
    categories: ["Endpoint Compromise"], severity: "high", seed: "lolbin-4455",
    briefing: {
      from: "CISO", subject: "Hunt request: trusted tools doing untrusted things",
      body: "Attackers increasingly avoid malware by abusing built-in Windows binaries. Hunt for trusted tools used in untrusted ways, such as certutil or mshta reaching out to the internet. Find the abuse and the operator behind it.",
      objectives: ["Hunt for LOLBin abuse", "Tie the activity to a host and user", "Confirm the remote payload source"],
      tactics: ["Execution", "Command and Control"]
    },
    logScript: [
      { t: 5, template: "lolbin", params: { tool: "certutil.exe" } },
      { t: 18, template: "lolbin", params: { tool: "mshta.exe" } },
      { t: 30, template: "ps_encoded" }
    ],
    repeat: [{ template: "lolbin", params: { tool: "bitsadmin.exe" }, start: 40, end: 100, every: 18 },
             { template: "c2_beacon", start: 35, end: 110, every: 14 }],
    iocs: [
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1105", note: "Payload host" },
      { type: "account", ref: "user.victim", reputation: "suspicious", mitre: "T1059.001", note: "Operator context" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "Why are LOLBins effective for attackers?", options: ["They are trusted and signed, so they evade naive allowlists", "They are rare", "They need admin always"], correct: 0, rationale: "Built-in signed tools blend in and bypass simple application controls." },
        { id: "p2", prompt: "What turns a benign tool into a finding?", options: ["Unusual command line and outbound network from the tool", "The tool existing on disk", "A normal user opening Word"], correct: 0, rationale: "Context matters. certutil fetching a remote file is the abuse signal." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which behavior flagged certutil as malicious?", type: "single", options: ["It downloaded a remote file via -urlcache", "It signed a certificate", "It printed help text"], answer: 0, points: 20, explain: "certutil -urlcache pulling a remote payload is a classic LOLBin download cradle." },
      { id: "q2", prompt: "Which detection approach catches this best?", type: "single", options: ["Behavioral process and command-line monitoring", "File hash blocklists only", "Disabling logging"], answer: 0, points: 10, explain: "Hashes will not catch trusted binaries. Behavior and command lines will." }
    ],
    hints: ["Hunt EventID 4688 for trusted tools with odd command lines.", "Look for certutil, mshta, or bitsadmin reaching the internet.", "The payload domain matches the C2 in Threat Intel."],
    answerKey: { rootCause: "Adversary used signed Windows binaries to fetch payloads and run encoded PowerShell.", expectedIOCs: ["domain.c2", "user.victim"], containment: ["Block payload domain", "Isolate host", "Add LOLBin behavioral detections"] },
    debrief: "Modern intrusions hide inside trusted tools. The hunt skill is reading intent from command lines and network behavior, not from file reputation."
  });

  SCN.push({
    id: "SC-AE-01", title: "S3 Bucket Public Exposure and Data Leak", tier: "AE",
    categories: ["Cloud and Identity", "Multidisciplinary and Compliance"], severity: "critical", seed: "s3leak-7788",
    briefing: {
      from: "CISO", subject: "Patient export bucket may be public",
      body: "A change in our AWS account set a patient-export S3 bucket to public-read, and we see external access from a foreign IP. This is potentially a major PHI breach. Confirm the exposure, stop it, and start the breach assessment.",
      objectives: ["Confirm the public exposure", "Identify who changed the ACL and from where", "Contain and begin HIPAA breach scoping"],
      tactics: ["Defense Evasion", "Collection"]
    },
    logScript: [
      { t: 4, template: "ct_foreign_login" }, { t: 20, template: "ct_public_bucket" },
      { t: 45, template: "exfil_https", params: { mb: 320 } }
    ],
    repeat: [{ template: "exfil_https", params: { mb: 140 }, start: 55, end: 110, every: 18 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1078.004", note: "Cloud access source" },
      { type: "account", ref: "aws.access_key", reputation: "malicious", mitre: "T1530", note: "Abused access key" }
    ],
    playbook: { phases: [
      { phase: "Containment", steps: [
        { id: "p1", prompt: "First action on the bucket?", options: ["Revert ACL to private and enable account-wide public-access block", "Delete the bucket", "Leave it and investigate slowly"], correct: 0, rationale: "Make it private now and turn on the public-access block so it cannot recur." },
        { id: "p2", prompt: "What about the abused credentials?", options: ["Disable the access key and rotate credentials", "Nothing", "Email the vendor"], correct: 0, rationale: "Disable and rotate the key used to make the change." }
      ]},
      { phase: "Assessment", steps: [
        { id: "p3", prompt: "Why escalate to compliance immediately?", options: ["Exposed PHI triggers HIPAA breach notification timelines", "It is only IT's problem", "No need"], correct: 0, rationale: "PHI exposure starts a regulated clock. Legal and compliance must engage early." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What single change created the exposure?", type: "single", options: ["PutBucketAcl set public-read", "A user opened email", "A firewall rule"], answer: 0, points: 15, explain: "The CloudTrail PutBucketAcl event set the bucket public-read." },
      { id: "q2", prompt: "Which discipline must be engaged beyond IT?", type: "single", options: ["Legal and compliance for HIPAA", "Marketing", "Facilities"], answer: 0, points: 15, explain: "PHI breaches are legal events. Compliance and legal own notification." }
    ],
    hints: ["Read CloudTrail for ACL and login events.", "Find the PutBucketAcl with public-read.", "Tie the foreign login and the ACL change to one access key."],
    answerKey: { rootCause: "Compromised cloud credential set a PHI bucket public, enabling external data access.", expectedIOCs: ["ip.attacker", "aws.access_key", "aws.bucket"], containment: ["Set bucket private", "Enable public-access block", "Disable and rotate key", "Engage legal and compliance"] },
    debrief: "Cloud incidents move at API speed. The lesson blends technical containment with the reality that healthcare data exposure is a legal and compliance event from minute one."
  });

  SCN.push({
    id: "SC-AE-02", title: "AiTM Token Theft and Session Hijack", tier: "AE",
    categories: ["Cloud and Identity", "AI-Era and Modern"], severity: "critical", seed: "aitm-2031",
    briefing: {
      from: "CISO", subject: "MFA was satisfied but the login looks wrong",
      body: "We have a sign-in that passed MFA yet originated from a hostile location moments after a normal session here. This pattern fits adversary-in-the-middle token theft, where the attacker replays a stolen session. MFA alone did not stop it. Investigate and contain.",
      objectives: ["Recognize token replay despite MFA", "Confirm the hijacked session", "Contain identity and remove persistence"],
      tactics: ["Credential Access", "Defense Evasion"]
    },
    logScript: [
      { t: 4, template: "phish_received" }, { t: 22, template: "aitm_token" },
      { t: 40, template: "inbox_rule" }, { t: 60, template: "oauth_consent" }
    ],
    repeat: [{ template: "decoy_fp", start: 10, end: 90, every: 16 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1539", note: "Replay source" },
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1539", note: "Hijacked identity" },
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "AiTM proxy page" }
    ],
    playbook: { phases: [
      { phase: "Containment", steps: [
        { id: "p1", prompt: "Why did MFA not prevent this?", options: ["The attacker proxied the login and stole the post-MFA session token", "MFA was off", "The user shared a code by accident only"], correct: 0, rationale: "AiTM relays the whole auth flow and captures the session token after MFA succeeds." },
        { id: "p2", prompt: "Strongest containment for token theft?", options: ["Revoke all sessions and require re-auth, then remove added persistence", "Reset password only", "Do nothing, MFA covered it"], correct: 0, rationale: "Revoke tokens to invalidate the stolen session, then strip rules and OAuth grants." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What defense most reduces AiTM risk?", type: "single", options: ["Phishing-resistant MFA such as FIDO2 passkeys", "Longer passwords", "Email banners only"], answer: 0, points: 20, explain: "Hardware-bound, phishing-resistant MFA cannot be relayed by a proxy page." },
      { id: "q2", prompt: "Which artifacts show post-takeover persistence?", type: "multi", options: ["Malicious inbox rule", "OAuth app consent", "A normal calendar event", "outlook.office365.com traffic"], answer: [0, 1], points: 15, explain: "The inbox rule and OAuth grant are the attacker's persistence." }
    ],
    hints: ["Note that MFA shows satisfied yet the geo is hostile.", "Token replay means session revocation, not just a password reset.", "Persistence again is the inbox rule plus the OAuth app."],
    answerKey: { rootCause: "Adversary-in-the-middle phishing stole a session token, bypassing MFA, then added mailbox and OAuth persistence.", expectedIOCs: ["ip.attacker", "user.compromised", "domain.phish"], containment: ["Revoke sessions", "Reset password", "Remove inbox rule", "Revoke OAuth", "Move user to passkeys"] },
    debrief: "This is the modern identity attack students must understand. MFA is necessary but not sufficient. Phishing-resistant factors and fast token revocation are the real defenses."
  });

  SCN.push({
    id: "SC-T1-03", title: "Malware Beacon on a Workstation", tier: "T1",
    categories: ["Endpoint Compromise"], severity: "high", seed: "beacon-3140",
    briefing: {
      from: "CISO", subject: "EDR flagged a document spawning PowerShell",
      body: "Endpoint protection raised an alert that Word launched PowerShell on a clinician workstation, and the firewall now shows steady outbound TLS. Confirm whether this is a real infection, trace the chain, and decide on isolation.",
      objectives: ["Confirm the malicious process chain", "Identify the C2 destination", "Decide on host isolation"],
      tactics: ["Execution", "Command and Control"]
    },
    logScript: [
      { t: 3, template: "macro_exec" }, { t: 7, template: "ps_encoded" },
      { t: 12, template: "decoy_fp" }, { t: 18, template: "c2_beacon", params: { bytes: 1180 } }
    ],
    repeat: [{ template: "c2_beacon", start: 30, end: 90, every: 60, params: { bytes: 1190 } },
             { template: "decoy_fp", start: 14, end: 88, every: 18 }],
    iocs: [
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "Download and C2 domain" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Beacon destination" },
      { type: "hash", ref: "hash.tool", reputation: "malicious", mitre: "T1105", note: "Payload hash" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "Which evidence confirms a real infection, not a false positive?", options: ["winword.exe spawning powershell, then encoded download, then periodic beaconing", "A single antivirus popup", "One DNS query to office365"], correct: 0, rationale: "The full chain from document to beacon is the signal. One alert alone is not." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Best first containment action?", options: ["Network-isolate the host and block the C2, preserving memory", "Power the machine off immediately", "Email the user to reboot"], correct: 0, rationale: "Isolation cuts the attacker while preserving volatile evidence. Powering off destroys memory." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What is the beacon interval to the C2?", type: "single", options: ["About 60 seconds", "About 1 hour", "Random with no pattern"], answer: 0, points: 15, explain: "The firewall lines to the C2 are evenly spaced about 60 seconds apart, the classic beacon tell." },
      { id: "q2", prompt: "What started the infection?", type: "single", options: ["A macro-enabled document executed by the user", "A brute force on RDP", "A public S3 bucket"], answer: 0, points: 10, explain: "The chain begins with winword.exe spawning powershell, which is macro-driven user execution." }
    ],
    hints: ["Look at the parent and child process in the 4688 events.", "Group firewall connections to the C2 and measure the gaps.", "The C2 domain and hash are both in Threat Intel."],
    answerKey: { rootCause: "Macro-enabled document executed a PowerShell download cradle that established a periodic C2 beacon.", expectedIOCs: ["domain.c2", "ip.c2", "hash.tool"], containment: ["Isolate host", "Block C2", "Preserve memory", "Reset user credentials"] },
    debrief: "Tier 1 confirms the chain rather than reacting to a single popup. The macro-to-beacon pattern is the most common malware path students will see."
  });

  SCN.push({
    id: "SC-T1-04", title: "SQL Injection on the Patient Portal", tier: "T1",
    categories: ["Network Anomaly"], severity: "high", seed: "sqli-4420",
    briefing: {
      from: "CISO", subject: "Odd query strings hitting the patient portal",
      body: "The web logs for the patient portal show automated requests with SQL fragments in the query string, and one response was far larger than normal. Determine if an injection succeeded, what was targeted, and how to remediate.",
      objectives: ["Confirm the attack type", "Determine if any request succeeded", "Recommend a permanent fix"],
      tactics: ["Initial Access"]
    },
    logScript: [
      { t: 3, template: "web_sqli" }, { t: 6, template: "web_sqli" },
      { t: 9, template: "decoy_fp" }, { t: 14, template: "web_sqli", params: { success: true } }
    ],
    repeat: [{ template: "web_sqli", start: 16, end: 80, every: 6 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1190", note: "sqlmap source" },
      { type: "host", ref: "host.web", reputation: "suspicious", mitre: "T1190", note: "Vulnerable portal" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What is the attack and the target?", options: ["SQL injection against the patients table", "A port scan of the web VLAN", "A phishing email"], correct: 0, rationale: "The UNION SELECT payload reading from the patients table is textbook SQL injection." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "Which fix is permanent, not just a stopgap?", options: ["Parameterized queries in the application code", "A WAF rule only", "Rebooting the server"], correct: 0, rationale: "A WAF rule is a temporary virtual patch. Parameterized queries remove the vulnerability." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Did any injection attempt succeed?", type: "single", options: ["Yes, one request returned a 200 with a large body", "No, every attempt was blocked"], answer: 0, points: 15, explain: "The 200 response with an unusually large size means rows were returned to the attacker." },
      { id: "q2", prompt: "Which two responses are the right remediation?", type: "multi", options: ["Parameterized queries", "Block the source and add a WAF virtual patch", "Disable logging", "Email the developers a warning only"], answer: [0, 1], points: 15, explain: "Block and virtual-patch to stop the bleeding, then fix the code with parameterized queries." }
    ],
    hints: ["Read the query string after q=. Look for UNION SELECT.", "Compare the response sizes. The big 200 is the success.", "The source User-Agent names the tool."],
    answerKey: { rootCause: "Unparameterized query in the patient portal allowed UNION-based SQL injection that read the patients table.", expectedIOCs: ["ip.attacker", "host.web"], containment: ["Block source IP", "WAF virtual patch", "Parameterized queries", "Review data accessed"] },
    debrief: "This builds the Vulnerability Management muscle. Students learn to separate temporary mitigations from permanent fixes and to scope what data an injection touched."
  });

  SCN.push({
    id: "SC-T1-05", title: "Impossible Travel Sign-in", tier: "T1",
    categories: ["Cloud and Identity"], severity: "medium", seed: "travel-5190",
    briefing: {
      from: "CISO", subject: "A user signed in from two places at once",
      body: "Identity protection flagged a user with two successful sign-ins minutes apart from locations too far to travel between. Decide whether this is impossible travel, and choose a first containment step.",
      objectives: ["Confirm impossible travel", "Rule out a benign explanation", "Choose a first response"],
      tactics: ["Initial Access"]
    },
    logScript: [
      { t: 3, template: "impossible_travel", params: { home: true } },
      { t: 8, template: "decoy_fp" },
      { t: 12, template: "impossible_travel" }
    ],
    repeat: [{ template: "decoy_fp", start: 10, end: 80, every: 14 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "suspicious", mitre: "T1078.004", note: "Second sign-in source" },
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1078.004", note: "Affected account" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What makes this impossible travel?", options: ["Two successful sign-ins from distant locations within minutes", "Two failed logons", "A single login from the office"], correct: 0, rationale: "Two successes too far apart in time to be the same person traveling is the definition." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "Best first containment?", options: ["Revoke the user sessions and require re-authentication", "Send the user a reminder email", "Ignore it, MFA passed"], correct: 0, rationale: "Revoke sessions first. MFA satisfied does not rule out a stolen token." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Could a VPN fully explain this as benign?", type: "single", options: ["No, the second location is a known hostile geo and the timing is impossible", "Yes, always assume VPN"], answer: 0, points: 15, explain: "A corporate VPN would not place the user in a hostile foreign geo seconds later. Treat as suspicious." },
      { id: "q2", prompt: "What should you check next for persistence?", type: "single", options: ["New inbox rules and OAuth grants on the account", "The printer queue", "CPU temperature"], answer: 0, points: 10, explain: "Account takeovers commonly add inbox rules and OAuth grants to maintain access." }
    ],
    hints: ["Compare the two sign-in geos and their timestamps.", "MFA satisfied does not equal safe.", "Revoke sessions, then hunt for persistence."],
    answerKey: { rootCause: "Possible account takeover indicated by impossible travel between the office and a hostile geo.", expectedIOCs: ["ip.attacker", "user.compromised"], containment: ["Revoke sessions", "Reset password", "Check inbox rules and OAuth"] },
    debrief: "A clean Tier 1 identity triage. The skill is rejecting the easy benign story when the geo and timing do not support it."
  });

  SCN.push({
    id: "SC-T2-02", title: "Web Shell and Server Persistence", tier: "T2",
    categories: ["Endpoint Compromise", "Network Anomaly"], severity: "high", seed: "shell-2270",
    briefing: {
      from: "CISO", subject: "Our web server is running shell commands",
      body: "The public web server is showing its application pool process launching command shells. That points to a web shell dropped after an exploit. Trace the entry, find the shell, and remove the foothold.",
      objectives: ["Confirm the web shell", "Locate the persistence", "Contain and eradicate"],
      tactics: ["Persistence", "Execution"]
    },
    logScript: [
      { t: 3, template: "cve_exploit" }, { t: 8, template: "web_shell" },
      { t: 14, template: "decoy_fp" }, { t: 20, template: "ps_encoded" }
    ],
    repeat: [{ template: "web_shell", start: 22, end: 85, every: 12 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1190", note: "Exploit and shell source" },
      { type: "host", ref: "host.web", reputation: "suspicious", mitre: "T1505.003", note: "Server hosting the web shell" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1105", note: "Second-stage download" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What single event most indicates a web shell?", options: ["w3wp.exe spawning cmd.exe", "A user opening Excel", "A successful health check"], correct: 0, rationale: "The web server application pool should never spawn an interactive shell. That is a web shell." }
      ]},
      { phase: "Eradication", steps: [
        { id: "p2", prompt: "What removes the foothold properly?", options: ["Delete the uploaded shell, patch the entry vulnerability, and rotate server secrets", "Restart the web service only", "Block one IP and move on"], correct: 0, rationale: "The shell, the entry hole, and any stolen secrets must all be addressed or the attacker returns." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Where is the web shell located?", type: "single", options: ["An uploaded file such as uploads/cmd.aspx", "In the DNS server", "In a printer driver"], answer: 0, points: 15, explain: "The spawning of cmd from w3wp traces to an attacker-uploaded script in the web root." },
      { id: "q2", prompt: "Why is isolating the server not enough by itself?", type: "single", options: ["The entry vulnerability and any stolen secrets remain unless remediated", "Isolation always fixes everything", "The server cannot be reinfected"], answer: 0, points: 15, explain: "Without patching the entry and rotating secrets, the attacker can return through the same hole." }
    ],
    hints: ["Look for a server process spawning cmd.exe.", "The exploit request shows how they got in.", "Eradication means shell plus entry plus secrets."],
    answerKey: { rootCause: "Exploited public-facing application let the attacker upload a web shell and run commands for persistence.", expectedIOCs: ["ip.attacker", "host.web", "domain.c2"], containment: ["Isolate server", "Remove web shell", "Patch entry vulnerability", "Rotate secrets"] },
    debrief: "Web shells are a top persistence technique. The lesson is that containment is not eradication. The hole and the secrets matter as much as the shell."
  });

  SCN.push({
    id: "SC-T2-04", title: "Insider Data Theft", tier: "T2",
    categories: ["Cloud and Identity"], severity: "high", seed: "insider-2410",
    briefing: {
      from: "CISO", subject: "A departing employee is touching a lot of PHI",
      body: "An employee on their notice period bulk-accessed patient files and the firewall shows a large upload to a personal cloud service. Determine intent, contain the data loss, and preserve evidence for HR and legal.",
      objectives: ["Confirm the insider activity", "Identify where the data went", "Contain and preserve evidence"],
      tactics: ["Collection", "Exfiltration"]
    },
    logScript: [
      { t: 3, template: "mass_download" }, { t: 9, template: "decoy_fp" },
      { t: 14, template: "cloud_upload", params: { mb: 240 } }
    ],
    repeat: [{ template: "cloud_upload", start: 20, end: 80, every: 18, params: { mb: 180 } }],
    iocs: [
      { type: "account", ref: "user.insider", reputation: "suspicious", mitre: "T1530", note: "Insider account" },
      { type: "domain", ref: "domain.cloud", reputation: "suspicious", mitre: "T1567.002", note: "Personal cloud destination" },
      { type: "ip", ref: "ip.exfil", reputation: "suspicious", mitre: "T1567.002", note: "Upload destination" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What distinguishes this from an external breach?", options: ["A valid internal account is doing the access and upload", "An external brute force", "A public bucket"], correct: 0, rationale: "The actor is a legitimate user abusing authorized access. That changes the response and the stakeholders." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Best containment that also protects the case?", options: ["Disable the account, block the upload destination, and preserve logs for HR and legal", "Confront the employee directly", "Delete the logs to avoid panic"], correct: 0, rationale: "Stop the loss and preserve evidence. HR and legal own the personnel side. Never destroy evidence." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Where did the data go?", type: "single", options: ["A personal cloud storage service", "Back to the EHR server", "A printer"], answer: 0, points: 15, explain: "The firewall shows a large upload to a personal cloud domain, not a business system." },
      { id: "q2", prompt: "Which stakeholders must be engaged early?", type: "multi", options: ["HR", "Legal", "The attacker's family", "Marketing"], answer: [0, 1], points: 15, explain: "Insider cases are personnel and legal matters. Engage HR and legal alongside containment." }
    ],
    hints: ["The actor is an internal account, not an outside IP.", "Follow the large outbound upload to its destination domain.", "Preserve, do not delete. This may become a legal case."],
    answerKey: { rootCause: "A departing insider abused authorized access to bulk-collect PHI and upload it to personal cloud storage.", expectedIOCs: ["user.insider", "domain.cloud", "ip.exfil"], containment: ["Disable account", "Block destination", "Preserve evidence", "Engage HR and legal", "Assess HIPAA notification"] },
    debrief: "Insider threat flips the usual model. The credential is valid and the response is as much HR and legal as technical. Evidence preservation is paramount."
  });

  SCN.push({
    id: "SC-T2-06", title: "Business Email Compromise and Wire Fraud", tier: "T2",
    categories: ["Cloud and Identity"], severity: "high", seed: "bec-2630",
    briefing: {
      from: "CISO", subject: "Finance got an urgent vendor banking change",
      body: "A compromised mailbox sent finance an urgent request to change vendor banking details, and an inbox rule is hiding the replies. This is business email compromise heading toward wire fraud. Contain the account and stop the payment.",
      objectives: ["Confirm the BEC pattern", "Stop the fraudulent payment", "Contain the account"],
      tactics: ["Collection", "Impact"]
    },
    logScript: [
      { t: 3, template: "oauth_consent" }, { t: 8, template: "inbox_rule" },
      { t: 13, template: "decoy_fp" }, { t: 18, template: "bec_wire" }
    ],
    repeat: [{ template: "decoy_fp", start: 11, end: 80, every: 16 }],
    iocs: [
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1114.003", note: "Compromised mailbox" },
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Attacker reply-to domain" },
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1078.004", note: "Sign-in source" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What is the fraud mechanism here?", options: ["A compromised mailbox requests a banking change while an inbox rule hides replies", "A ransomware note", "A port scan"], correct: 0, rationale: "BEC abuses a trusted mailbox to redirect payment, and the rule conceals the conversation from the real owner." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What stops the actual loss fastest?", options: ["Alert finance to halt the wire and verify any change out of band", "Reset the password next week", "Reply to the attacker"], correct: 0, rationale: "The money is the impact. Stop the wire and verify by phone before any account cleanup." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "How should finance verify a banking change request?", type: "single", options: ["An out-of-band call to a known vendor contact", "By replying to the email", "By trusting the urgency"], answer: 0, points: 15, explain: "Out-of-band verification defeats BEC. Never verify a change using the same channel that requested it." },
      { id: "q2", prompt: "Which artifact is the attacker hiding behind?", type: "single", options: ["An inbox rule that diverts and deletes replies", "A calendar invite", "A printer job"], answer: 0, points: 15, explain: "The malicious inbox rule keeps the real mailbox owner from seeing the fraud unfold." }
    ],
    hints: ["Tie the wire-change email to the compromised mailbox.", "The inbox rule is the concealment.", "Stop the money first, then clean the account."],
    answerKey: { rootCause: "A compromised mailbox launched business email compromise, using an inbox rule to hide a fraudulent vendor wire-change request.", expectedIOCs: ["user.compromised", "domain.phish", "ip.attacker"], containment: ["Halt the wire", "Out-of-band verify", "Revoke sessions", "Remove inbox rule", "Revoke OAuth grant"] },
    debrief: "BEC is among the costliest attacks by dollars lost. The winning move is process: out-of-band verification of any payment change, plus fast account containment."
  });

  SCN.push({
    id: "SC-T2-07", title: "Cryptojacking on a Server", tier: "T2",
    categories: ["Network Anomaly", "Endpoint Compromise"], severity: "medium", seed: "crypto-2070",
    briefing: {
      from: "CISO", subject: "An app server is pinned at 98 percent CPU",
      body: "Monitoring shows an application server maxed out on CPU, and the firewall logs connections to a mining pool on an unusual port. This looks like cryptojacking. Confirm it, find how it got there, and remove it.",
      objectives: ["Confirm resource hijacking", "Identify the mining destination", "Contain and eradicate"],
      tactics: ["Impact"]
    },
    logScript: [
      { t: 3, template: "cryptomine" }, { t: 9, template: "decoy_fp" },
      { t: 14, template: "ps_encoded" }
    ],
    repeat: [{ template: "cryptomine", start: 16, end: 85, every: 10 }],
    iocs: [
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1496", note: "Mining pool" },
      { type: "host", ref: "host.app", reputation: "suspicious", mitre: "T1496", note: "Hijacked server" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What signals cryptojacking rather than a busy app?", options: ["Sustained max CPU plus stratum protocol to a mining pool", "Normal web traffic", "A single failed login"], correct: 0, rationale: "Stratum on an odd port paired with pinned CPU is mining, not normal load." }
      ]},
      { phase: "Eradication", steps: [
        { id: "p2", prompt: "What is the right cleanup?", options: ["Kill the miner, block the pool, and find and close the entry path", "Add more CPU", "Ignore it, no data was stolen"], correct: 0, rationale: "Resource theft still means a compromise. Remove the miner and fix how it got in." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What protocol and port indicate mining here?", type: "single", options: ["Stratum on port 3333", "HTTPS on 443", "SSH on 22"], answer: 0, points: 15, explain: "The firewall shows stratum mining traffic on port 3333 to a pool." },
      { id: "q2", prompt: "Why does cryptojacking still matter even without data theft?", type: "single", options: ["It proves a foothold and steals compute and money", "It never matters", "It improves performance"], answer: 0, points: 10, explain: "The miner is evidence of compromise and a path the attacker can reuse for worse." }
    ],
    hints: ["Look for stratum and the odd destination port.", "Pinned CPU plus mining traffic is the pattern.", "Treat it as a real compromise, not just a performance issue."],
    answerKey: { rootCause: "An attacker gained execution on the app server and deployed a cryptominer connecting to a mining pool.", expectedIOCs: ["ip.c2", "host.app"], containment: ["Kill miner", "Block mining pool", "Find entry path", "Rebuild if needed"] },
    debrief: "Cryptojacking is easy to dismiss as a performance blip. The lesson is that stolen compute is still a compromise and a marker of a foothold."
  });

  SCN.push({
    id: "SC-T3-03", title: "Hunt: Lateral Movement by Pass-the-Hash", tier: "T3",
    categories: ["Cloud and Identity", "Network Anomaly"], severity: "high", seed: "pth-3030",
    briefing: {
      from: "CISO", subject: "Hunt for lateral movement to the domain controller",
      body: "Threat intel suggests an actor is moving laterally with stolen hashes rather than passwords. Hunt the authentication and SMB logs for pass-the-hash patterns reaching the domain controller and scope the spread.",
      objectives: ["Identify pass-the-hash logons", "Trace the pivot host", "Recommend containment"],
      tactics: ["Lateral Movement"]
    },
    logScript: [
      { t: 4, template: "smb_lateral" }, { t: 10, template: "decoy_fp" },
      { t: 16, template: "pth" }
    ],
    repeat: [{ template: "pth", start: 20, end: 85, every: 14 },
             { template: "decoy_fp", start: 12, end: 80, every: 17 }],
    iocs: [
      { type: "ip", ref: "ip.victim", reputation: "suspicious", mitre: "T1550.002", note: "Pivot host" },
      { type: "account", ref: "user.admin", reputation: "suspicious", mitre: "T1550.002", note: "Abused admin account" },
      { type: "host", ref: "host.dc", reputation: "suspicious", mitre: "T1021.002", note: "Targeted domain controller" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "What pattern marks pass-the-hash?", options: ["NTLM network logons to systems with no prior interactive logon by that account", "Normal Kerberos sign-ins", "A single failed password"], correct: 0, rationale: "Pass-the-hash shows as type 3 NTLM logons appearing without the interactive logon that should precede legitimate use." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Strongest containment for hash reuse?", options: ["Isolate the pivot, reset the abused account, and rotate exposed credentials", "Change one firewall rule", "Wait and watch"], correct: 0, rationale: "Cut the pivot and invalidate the stolen hash by resetting the account and exposed secrets." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which authentication detail signals pass-the-hash?", type: "single", options: ["Type 3 NTLM logon with no preceding interactive logon", "A normal type 2 interactive logon", "A failed Kerberos request"], answer: 0, points: 20, explain: "Reused hashes produce network NTLM logons that lack the expected interactive logon trail." },
      { id: "q2", prompt: "What is the pivot in this hunt?", type: "single", options: ["The internal host originating the NTLM logons to the DC", "The public web server", "The mining pool"], answer: 0, points: 15, explain: "The internal source repeatedly authenticating to the DC with NTLM is the pivot host." }
    ],
    hints: ["Filter Windows logons to the DC and check the auth package.", "NTLM where you expect Kerberos is a flag.", "Look for SMB admin share access from the same source."],
    answerKey: { rootCause: "An attacker used stolen NTLM hashes to move laterally to the domain controller from an internal pivot host.", expectedIOCs: ["ip.victim", "user.admin", "host.dc"], containment: ["Isolate pivot", "Reset abused account", "Rotate credentials", "Hunt other hosts"] },
    debrief: "A Tier 3 hunt that teaches the difference between authentication that is normal and authentication that is merely valid. Pass-the-hash hides in plain sight."
  });

  SCN.push({
    id: "SC-T3-04", title: "Hunt: Kerberoasting and Privilege Escalation", tier: "T3",
    categories: ["Cloud and Identity"], severity: "high", seed: "kerb-3040",
    briefing: {
      from: "CISO", subject: "Hunt for service-ticket abuse in Active Directory",
      body: "We expect an actor is harvesting Kerberos service tickets to crack offline and escalate. Hunt the domain controller logs for kerberoasting and any privilege escalation that follows.",
      objectives: ["Identify kerberoasting", "Spot the privilege escalation", "Recommend hardening"],
      tactics: ["Credential Access"]
    },
    logScript: [
      { t: 4, template: "kerberoast" }, { t: 10, template: "decoy_fp" },
      { t: 18, template: "kerberoast" }
    ],
    repeat: [{ template: "kerberoast", start: 20, end: 70, every: 12 }],
    finale: [{ t: 76, template: "priv_esc" }],
    iocs: [
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1558.003", note: "Requesting account" },
      { type: "account", ref: "user.svc", reputation: "suspicious", mitre: "T1558.003", note: "Targeted service account" },
      { type: "ip", ref: "ip.victim", reputation: "suspicious", mitre: "T1558.003", note: "Source of ticket requests" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "What event pattern indicates kerberoasting?", options: ["A burst of 4769 TGS requests using weak RC4 encryption", "A single 4624 success", "A DNS query to office365"], correct: 0, rationale: "Kerberoasting enumerates service tickets, visible as many 4769 events with RC4 encryption for cracking." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "What hardening best prevents recurrence?", options: ["Strong service-account passwords or gMSA, and disabling RC4", "A longer user password policy only", "Antivirus updates only"], correct: 0, rationale: "Long random service-account secrets or group managed service accounts make offline cracking infeasible, and disabling RC4 removes the weak ticket." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which encryption type in the ticket requests is the red flag?", type: "single", options: ["RC4, shown as 0x17", "AES-256", "TLS 1.3"], answer: 0, points: 20, explain: "RC4 service tickets are weak and crackable offline, the hallmark of kerberoasting." },
      { id: "q2", prompt: "What happened after the ticket harvesting?", type: "single", options: ["An account was added to Domain Admins", "The server rebooted", "A bucket was made public"], answer: 0, points: 15, explain: "The finale shows privilege escalation, an account added to Domain Admins after cracking." }
    ],
    hints: ["Filter the DC for 4769 events and read the encryption type.", "Count the burst of requests from one source.", "Watch the end of the shift for a group membership change."],
    answerKey: { rootCause: "Kerberoasting harvested RC4 service tickets for offline cracking, leading to privilege escalation into Domain Admins.", expectedIOCs: ["user.compromised", "user.svc", "ip.victim"], containment: ["Reset service account", "Move to gMSA", "Disable RC4", "Remove escalated membership"] },
    debrief: "A high-end hunt. Students learn to read Kerberos encryption types and to connect credential access to the privilege escalation it enables."
  });

  SCN.push({
    id: "SC-AE-03", title: "Exploited CVE and Vulnerability Management", tier: "AE",
    categories: ["Network Anomaly", "AI-Era and Modern"], severity: "critical", seed: "cve-3050",
    briefing: {
      from: "CISO", subject: "A known CVE is being exploited on a public app",
      body: "Our internet-facing application is being hit with a known remote exploit, and post-exploit activity has started. Confirm the exploitation, contain it, and lead the vulnerability management response across the fleet.",
      objectives: ["Confirm exploitation of the CVE", "Contain and remediate the host", "Scope and prioritize the fleet"],
      tactics: ["Initial Access", "Command and Control"]
    },
    logScript: [
      { t: 3, template: "cve_exploit" }, { t: 8, template: "ps_encoded" },
      { t: 13, template: "decoy_fp" }, { t: 18, template: "c2_beacon", params: { bytes: 1205 } }
    ],
    repeat: [{ template: "c2_beacon", start: 30, end: 90, every: 60, params: { bytes: 1198 } }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1190", note: "Exploit source" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Callback server" },
      { type: "host", ref: "host.app", reputation: "suspicious", mitre: "T1190", note: "Exploited application server" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What confirms exploitation of the CVE?", options: ["A crafted request triggering an outbound lookup, then a callback from the server", "A normal login", "A blocked port scan"], correct: 0, rationale: "The injection in the request followed by the server reaching out confirms the exploit landed." }
      ]},
      { phase: "Remediation", steps: [
        { id: "p2", prompt: "What is the correct vulnerability management response?", options: ["Virtual-patch now, patch the software, then scan and prioritize every vulnerable asset", "Patch only this one server and close the ticket", "Wait for the next maintenance window"], correct: 0, rationale: "Contain immediately, fix the root with a patch, then treat it as a fleet-wide exposure and prioritize by risk." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which is a temporary mitigation versus a permanent fix?", type: "single", options: ["WAF virtual patch is temporary, software patch is permanent", "Both are permanent", "Neither helps"], answer: 0, points: 20, explain: "A WAF rule buys time. Patching the vulnerable software is the durable fix." },
      { id: "q2", prompt: "After containing this host, what is the priority?", type: "single", options: ["Scan the fleet for the same CVE and prioritize remediation by exposure and impact", "Reboot every server", "Disable logging"], answer: 0, points: 15, explain: "One exploited host signals fleet risk. Find every vulnerable asset and prioritize by risk." }
    ],
    hints: ["Read the exploit request, then watch the server call out.", "Separate the stopgap from the real fix.", "Scope beyond this one host."],
    answerKey: { rootCause: "A known CVE in an internet-facing application was exploited, leading to code execution and C2.", expectedIOCs: ["ip.attacker", "ip.c2", "host.app"], containment: ["Virtual patch", "Isolate host", "Patch software", "Scan fleet", "Prioritize by risk"] },
    debrief: "This is the Vulnerability Management capstone. Students connect a live exploit to the broader program: contain, patch, then scope and prioritize across the whole estate."
  });

  SCN.push({
    id: "SC-T1-07", title: "Malicious USB Device", tier: "T1",
    categories: ["Endpoint Compromise"], severity: "high", seed: "usb-7012",
    briefing: {
      from: "CISO", subject: "Unknown USB drive triggered an alert",
      body: "A clinician plugged in a USB drive found in the parking lot, and the endpoint immediately recorded an autorun executable launching PowerShell. Confirm whether code ran and decide on isolation.",
      objectives: ["Confirm the removable-media execution", "Identify any callout", "Decide on host isolation"],
      tactics: ["Initial Access", "Execution"]
    },
    logScript: [
      { t: 3, template: "usb_mount" }, { t: 8, template: "decoy_fp" },
      { t: 13, template: "ps_encoded" }, { t: 20, template: "c2_beacon", params: { bytes: 1100 } }
    ],
    repeat: [{ template: "c2_beacon", start: 30, end: 80, every: 60, params: { bytes: 1110 } }],
    iocs: [
      { type: "hash", ref: "hash.tool", reputation: "malicious", mitre: "T1105", note: "Autorun payload" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "Callout domain" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "C2 destination" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What confirms this is more than a plugged-in drive?", options: ["The autorun executable launched PowerShell that then called out", "A USB icon appeared", "The user opened a folder"], correct: 0, rationale: "Mount alone is benign. Execution plus a callout is the compromise." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "First containment step?", options: ["Isolate the host and block the C2, preserving the drive as evidence", "Format the USB drive", "Tell the user to unplug it"], correct: 0, rationale: "Isolate to stop the attacker and preserve the device for forensics." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Did code execute from the device?", type: "single", options: ["Yes, autorun launched PowerShell that beaconed out", "No, the drive only mounted"], answer: 0, points: 15, explain: "The mount is followed by PowerShell execution and a periodic beacon, so code ran." },
      { id: "q2", prompt: "Which policy would have prevented this?", type: "single", options: ["Blocking USB mass storage and disabling autorun", "A longer password", "Antivirus signatures only"], answer: 0, points: 10, explain: "Device control and disabling autorun stop parking-lot USB attacks at the source." }
    ],
    hints: ["Start at the 6416 device event and follow what spawned next.", "Look for a beacon after the PowerShell line.", "The C2 domain and payload hash are in Threat Intel."],
    answerKey: { rootCause: "A malicious USB drive auto-executed a PowerShell payload that established C2.", expectedIOCs: ["hash.tool", "domain.c2", "ip.c2"], containment: ["Isolate host", "Block C2", "Preserve USB device", "Enforce device control"] },
    debrief: "Removable media is a classic initial-access vector. The lesson: a mount is nothing, execution plus callout is everything, and device control prevents the whole class."
  });

  SCN.push({
    id: "SC-T1-08", title: "Suspicious Scheduled Task", tier: "T1",
    categories: ["Endpoint Compromise"], severity: "medium", seed: "task-7280",
    briefing: {
      from: "CISO", subject: "A new scheduled task looks wrong",
      body: "Endpoint logging shows a scheduled task created on a workstation that runs hidden PowerShell at every logon. Determine if this is persistence and recommend a response.",
      objectives: ["Confirm the persistence mechanism", "Identify what it runs", "Recommend removal"],
      tactics: ["Persistence"]
    },
    logScript: [
      { t: 3, template: "sched_task" }, { t: 9, template: "decoy_fp" },
      { t: 15, template: "ps_encoded" }
    ],
    repeat: [{ template: "decoy_fp", start: 12, end: 80, every: 15 }],
    iocs: [
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Payload callout" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "Download domain" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "Why is this task suspicious?", options: ["It runs hidden, encoded PowerShell at every logon from a non-standard path", "It is named after Windows Update", "It runs once a year"], correct: 0, rationale: "Hidden encoded PowerShell on a logon trigger is a textbook persistence pattern, regardless of the friendly name." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What is the correct response?", options: ["Remove the task, find what created it, and scan for related artifacts", "Disable the task and move on", "Rename the task"], correct: 0, rationale: "Removing the task without finding the parent leaves the door open. Trace and sweep." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What trigger does the task use?", type: "single", options: ["At logon", "At shutdown only", "Never"], answer: 0, points: 15, explain: "The 4698 event shows an ONLOGON trigger, giving the attacker persistence across reboots." },
      { id: "q2", prompt: "Which technique is this?", type: "single", options: ["Scheduled task persistence", "Brute force", "Phishing"], answer: 0, points: 10, explain: "A scheduled task created for re-execution is persistence via scheduled task." }
    ],
    hints: ["Find the 4698 task-creation event and read the action.", "An encoded command hidden from view is a flag.", "Check what the task reaches out to."],
    answerKey: { rootCause: "An attacker created a logon-triggered scheduled task to persist and run a PowerShell payload.", expectedIOCs: ["ip.c2", "domain.c2"], containment: ["Remove scheduled task", "Find the creating process", "Scan for related persistence"] },
    debrief: "Persistence is where attackers settle in. Recognizing a hostile scheduled task by its action and trigger, not its name, is core Tier 1 work."
  });

  SCN.push({
    id: "SC-T1-09", title: "Security Tooling Disabled", tier: "T1",
    categories: ["Endpoint Compromise"], severity: "high", seed: "defoff-7355",
    briefing: {
      from: "CISO", subject: "Defender was switched off on a workstation",
      body: "Endpoint telemetry shows real-time protection disabled on a machine, followed by script activity. Disabling defenses is a common precursor to the main attack. Investigate and respond.",
      objectives: ["Confirm the defense was disabled", "Identify follow-on activity", "Recommend containment"],
      tactics: ["Defense Evasion"]
    },
    logScript: [
      { t: 3, template: "defender_off" }, { t: 9, template: "decoy_fp" },
      { t: 15, template: "ps_encoded" }, { t: 22, template: "c2_beacon", params: { bytes: 1150 } }
    ],
    repeat: [{ template: "c2_beacon", start: 30, end: 80, every: 60, params: { bytes: 1160 } }],
    iocs: [
      { type: "host", ref: "host.victim", reputation: "suspicious", mitre: "T1562.001", note: "Tamper target" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "Follow-on C2" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "Why does disabled protection matter so much?", options: ["It usually precedes the real attack and blinds detection", "It improves performance", "It is a routine update"], correct: 0, rationale: "Turning off defenses is rarely benign. It clears the way for what comes next." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Best response?", options: ["Isolate, re-enable and verify protection, then hunt for what followed", "Just turn Defender back on", "Reboot the machine"], correct: 0, rationale: "Re-enabling alone ignores the activity that the attacker ran while blind. Isolate and hunt." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "How was protection disabled?", type: "single", options: ["A PowerShell Set-MpPreference command", "A Windows Update", "A user setting in the GUI"], answer: 0, points: 15, explain: "The log shows Set-MpPreference disabling real-time monitoring, a scripted tamper." },
      { id: "q2", prompt: "What happened after defenses dropped?", type: "single", options: ["Encoded PowerShell ran and the host beaconed out", "Nothing", "The machine shut down"], answer: 0, points: 10, explain: "With protection off, the attacker ran a payload and established C2." }
    ],
    hints: ["Look for a Defender event showing real-time protection off.", "What ran in the window after it was disabled?", "Tamper protection would have blocked this."],
    answerKey: { rootCause: "An attacker disabled Defender real-time protection, then ran a payload and beaconed out.", expectedIOCs: ["host.victim", "domain.c2"], containment: ["Isolate host", "Re-enable protection", "Enable tamper protection", "Hunt follow-on activity"] },
    debrief: "Defense evasion is a tell, not a footnote. When protection goes off without a change ticket, treat the window that follows as hostile."
  });

  SCN.push({
    id: "SC-T1-10", title: "MFA Push Fatigue", tier: "T1",
    categories: ["Cloud and Identity"], severity: "high", seed: "mfa-7410",
    briefing: {
      from: "CISO", subject: "A user is being flooded with MFA prompts",
      body: "Identity logs show a stream of MFA push notifications to one user from a foreign IP, then a successful sign-in. This is push-bombing aimed at wearing the user down. Investigate and contain.",
      objectives: ["Recognize MFA fatigue", "Confirm whether a prompt was approved", "Contain the identity"],
      tactics: ["Credential Access"]
    },
    logScript: [
      { t: 3, template: "mfa_fatigue" }, { t: 9, template: "decoy_fp" },
      { t: 16, template: "impossible_travel" }
    ],
    repeat: [{ template: "decoy_fp", start: 11, end: 80, every: 14 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1621", note: "Push source" },
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1621", note: "Targeted identity" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What does a burst of pending MFA pushes indicate?", options: ["An attacker has the password and is hammering MFA to get one approval", "A network glitch", "The user forgot their phone"], correct: 0, rationale: "Push bombing means the password is already known and only MFA stands in the way." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "Best containment?", options: ["Revoke sessions, reset the password, and move the user to number matching or passkeys", "Tell the user to approve once to stop the prompts", "Ignore it"], correct: 0, rationale: "Never approve to make it stop. Contain the identity and harden the MFA method." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Was a prompt eventually approved?", type: "single", options: ["Yes, a successful sign-in followed the push storm", "No, all were denied"], answer: 0, points: 15, explain: "A successful sign-in after the push burst means the user approved one, accidentally or out of fatigue." },
      { id: "q2", prompt: "Which control best prevents push fatigue?", type: "single", options: ["Number matching or phishing-resistant passkeys", "More frequent password changes", "Email alerts only"], answer: 0, points: 10, explain: "Number matching and passkeys defeat blind-approval attacks." }
    ],
    hints: ["Count the pending push notifications from the foreign IP.", "Look for the sign-in that follows the burst.", "The fix is the MFA method, not the password alone."],
    answerKey: { rootCause: "An attacker with the password used MFA push bombing until the user approved a prompt.", expectedIOCs: ["ip.attacker", "user.compromised"], containment: ["Revoke sessions", "Reset password", "Enable number matching", "Move to passkeys"] },
    debrief: "MFA fatigue beats weak MFA, not strong MFA. The defense is method design, and the user instinct to approve must be replaced with number matching."
  });

  SCN.push({
    id: "SC-T1-11", title: "Malicious Email Attachment", tier: "T1",
    categories: ["Endpoint Compromise"], severity: "medium", seed: "attach-7520",
    briefing: {
      from: "CISO", subject: "An invoice attachment ran a macro",
      body: "A user opened an invoice attachment and the workstation recorded Word spawning PowerShell. Confirm whether the document was weaponized and what to block.",
      objectives: ["Confirm the malicious attachment", "Trace the execution", "Extract indicators to block"],
      tactics: ["Initial Access", "Execution"]
    },
    logScript: [
      { t: 3, template: "phish_received" }, { t: 10, template: "macro_exec" },
      { t: 16, template: "decoy_fp" }, { t: 22, template: "ps_encoded" }
    ],
    repeat: [{ template: "decoy_fp", start: 12, end: 80, every: 16 }],
    iocs: [
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Sender domain" },
      { type: "hash", ref: "hash.doc", reputation: "malicious", mitre: "T1204", note: "Weaponized document" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "Payload host" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What confirms the attachment was malicious?", options: ["winword.exe spawned powershell after the document opened", "The email had a logo", "The subject said invoice"], correct: 0, rationale: "Office spawning a script interpreter is the macro-execution signature." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What protects others fastest?", options: ["Block the sender domain and document hash, then purge the message", "Warn the team in a meeting", "Nothing, one person opened it"], correct: 0, rationale: "Block the indicators and purge the campaign tenant-wide." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which process chain is the red flag?", type: "single", options: ["winword.exe to powershell.exe", "explorer.exe to chrome.exe", "outlook.exe to teams.exe"], answer: 0, points: 15, explain: "Word launching PowerShell is the hallmark of a macro-weaponized document." },
      { id: "q2", prompt: "Which indicators go on the blocklist?", type: "multi", options: ["The sender domain", "The document hash", "The reporter mailbox", "office365.com"], answer: [0, 1], points: 15, explain: "Block the adversary domain and the document hash, never legitimate infrastructure." }
    ],
    hints: ["Find the 4688 event where Word spawns PowerShell.", "The document hash is your durable indicator.", "Block and purge across all mailboxes."],
    answerKey: { rootCause: "A macro-enabled invoice attachment executed PowerShell on open.", expectedIOCs: ["domain.phish", "hash.doc", "domain.c2"], containment: ["Block sender domain", "Block document hash", "Purge message", "Isolate host if beaconing"] },
    debrief: "Attachment phishing differs from link phishing in the evidence trail. The Office-to-script process chain is the thing to recognize and block on."
  });

  SCN.push({
    id: "SC-T1-12", title: "Compromised Mailbox Sending Spam", tier: "T1",
    categories: ["Cloud and Identity"], severity: "medium", seed: "spam-7630",
    briefing: {
      from: "CISO", subject: "One of our mailboxes is blasting outbound mail",
      body: "A user mailbox is suddenly sending hundreds of outbound messages, and an inbox rule was added to hide the bounces. The account is likely compromised. Confirm and contain.",
      objectives: ["Confirm the account abuse", "Find the concealment", "Contain the mailbox"],
      tactics: ["Defense Evasion", "Impact"]
    },
    logScript: [
      { t: 3, template: "spam_outbound" }, { t: 10, template: "inbox_rule" },
      { t: 16, template: "decoy_fp" }
    ],
    repeat: [{ template: "decoy_fp", start: 12, end: 80, every: 15 }],
    iocs: [
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1078", note: "Compromised mailbox" },
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1114.003", note: "Rule forward target" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What signals account takeover here?", options: ["A sudden surge of outbound mail plus a hiding inbox rule", "A single sent email", "A calendar invite"], correct: 0, rationale: "Mass outbound mail and a concealment rule together point to a hijacked mailbox." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "Best containment?", options: ["Revoke sessions, reset the password, remove the rule, and throttle outbound mail", "Delete the sent items only", "Ask the user to stop"], correct: 0, rationale: "Contain the identity, strip persistence, and stop the spam at the gateway." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What is the inbox rule doing?", type: "single", options: ["Hiding bounce and reply messages from the real owner", "Sorting newsletters", "Backing up mail"], answer: 0, points: 15, explain: "The rule conceals the campaign so the owner does not notice the abuse." },
      { id: "q2", prompt: "Which two are containment actions?", type: "multi", options: ["Revoke sessions and reset password", "Remove the malicious inbox rule", "Reboot the mail server", "Email all staff"], answer: [0, 1], points: 15, explain: "Contain the identity and remove the persistence first." }
    ],
    hints: ["Look at the outbound recipient count.", "Check for a new inbox rule on the mailbox.", "The forward target domain is in Threat Intel."],
    answerKey: { rootCause: "A compromised mailbox was used to send spam, with an inbox rule hiding the activity.", expectedIOCs: ["user.compromised", "domain.phish"], containment: ["Revoke sessions", "Reset password", "Remove inbox rule", "Throttle outbound mail"] },
    debrief: "A noisy mailbox is often a hijacked one. The concealment rule is the giveaway that this is takeover, not a busy sender."
  });

  SCN.push({
    id: "SC-T2-08", title: "DNS Tunneling Exfiltration", tier: "T2",
    categories: ["Network Anomaly"], severity: "high", seed: "dns-8010",
    briefing: {
      from: "CISO", subject: "Strange DNS traffic from a server",
      body: "The DNS logs show a host issuing a stream of long, high-entropy TXT queries to one external domain. This pattern fits DNS tunneling used to exfiltrate data past the firewall. Investigate and contain.",
      objectives: ["Confirm DNS tunneling", "Identify the channel", "Recommend containment"],
      tactics: ["Command and Control", "Exfiltration"]
    },
    logScript: [
      { t: 3, template: "dns_tunnel" }, { t: 7, template: "dns_tunnel" },
      { t: 12, template: "decoy_fp" }
    ],
    repeat: [{ template: "dns_tunnel", start: 14, end: 88, every: 4 }],
    iocs: [
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.004", note: "Tunnel domain" },
      { type: "ip", ref: "ip.victim", reputation: "suspicious", mitre: "T1071.004", note: "Tunneling host" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What marks DNS tunneling?", options: ["High-entropy, oversized TXT queries to one domain at a steady rate", "Normal A-record lookups for office365", "A single failed lookup"], correct: 0, rationale: "Long random subdomains in TXT queries to one domain encode data in DNS." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Best containment?", options: ["Sinkhole or block the domain, isolate the host, and force DNS through inspected resolvers", "Restart the DNS server", "Allow it and monitor"], correct: 0, rationale: "Cut the channel at DNS and isolate the host, then route DNS through inspection." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which record type carries the tunnel?", type: "single", options: ["TXT", "MX", "PTR"], answer: 0, points: 20, explain: "The high-entropy data rides in TXT queries to the attacker domain." },
      { id: "q2", prompt: "Why did this evade the firewall?", type: "single", options: ["DNS is usually allowed out and rarely inspected", "The firewall was off", "It used port 3389"], answer: 0, points: 10, explain: "DNS egress is typically permitted and unmonitored, which tunneling abuses." }
    ],
    hints: ["Filter syslog for named query lines and look at the query length.", "All the odd queries go to one domain.", "Containment is at the DNS layer."],
    answerKey: { rootCause: "A compromised host exfiltrated data through DNS TXT tunneling to an attacker domain.", expectedIOCs: ["domain.c2", "ip.victim"], containment: ["Block or sinkhole the domain", "Isolate host", "Force inspected DNS", "Hunt for the implant"] },
    debrief: "DNS tunneling hides in a protocol everyone trusts. Recognizing entropy and volume in DNS, and inspecting egress DNS, is the defense."
  });

  SCN.push({
    id: "SC-T2-09", title: "Double-Extortion Ransomware", tier: "T2",
    categories: ["Endpoint Compromise"], severity: "critical", seed: "double-8120",
    briefing: {
      from: "CISO", subject: "Files are encrypting and data left first",
      body: "We have encryption underway on a file server, but the firewall shows a large outbound transfer that happened before the encryption. This is double extortion: steal, then encrypt. Contain and scope the data loss.",
      objectives: ["Confirm encryption and prior exfiltration", "Scope the data taken", "Contain the spread"],
      tactics: ["Exfiltration", "Impact"]
    },
    logScript: [
      { t: 2, template: "phish_received" }, { t: 10, template: "smb_lateral" },
      { t: 16, template: "data_staging" }, { t: 24, template: "exfil_https", params: { mb: 600 } },
      { t: 40, template: "file_encrypt" }, { t: 46, template: "ransom_note" }
    ],
    iocs: [
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1567", note: "Exfil destination before encryption" },
      { type: "domain", ref: "domain.exfil", reputation: "malicious", mitre: "T1567", note: "Data theft host" },
      { type: "hash", ref: "hash.malware", reputation: "malicious", mitre: "T1486", note: "Ransomware binary" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What makes this double extortion?", options: ["A large exfiltration occurred before the encryption stage", "Only files were encrypted", "Only data was stolen"], correct: 0, rationale: "Theft before encryption gives the attacker leverage even if you restore from backup." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "What does the prior exfil change about response?", options: ["A breach notification analysis is required even with good backups", "Nothing, just restore", "Pay immediately"], correct: 0, rationale: "Restoring fixes availability, not the disclosure. The stolen data drives notification duties." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What happened first?", type: "single", options: ["Data was staged and exfiltrated, then files were encrypted", "Encryption, then theft", "Only a port scan"], answer: 0, points: 20, explain: "The staging and large transfer precede the file-encryption events." },
      { id: "q2", prompt: "Why are backups not a complete answer?", type: "single", options: ["The attacker already stole the data and can leak it", "Backups never work", "Encryption is harmless"], answer: 0, points: 15, explain: "Double extortion means recovery does not remove the disclosure risk." }
    ],
    hints: ["Order the events by time and look before the encryption.", "Find the large outbound transfer and its destination.", "The stolen data drives the notification question."],
    answerKey: { rootCause: "An intrusion staged and exfiltrated data, then deployed ransomware for double extortion.", expectedIOCs: ["ip.exfil", "domain.exfil", "hash.malware"], containment: ["Isolate affected hosts", "Block exfil destination", "Preserve evidence", "Assess breach notification", "Restore from clean backup"] },
    debrief: "Modern ransomware steals before it encrypts. Students must look earlier in the timeline and understand that recovery and disclosure are separate problems."
  });

  SCN.push({
    id: "SC-T2-10", title: "Malicious OAuth Consent Grant", tier: "T2",
    categories: ["Cloud and Identity", "AI-Era and Modern"], severity: "high", seed: "oauth-8230",
    briefing: {
      from: "CISO", subject: "A user consented to a sketchy app",
      body: "After a phishing lure, a user granted an OAuth application broad mailbox and file permissions. The app now reads mail without needing the password again. Investigate the illicit consent and revoke it.",
      objectives: ["Confirm the illicit consent", "Identify the granted scopes", "Revoke and contain"],
      tactics: ["Credential Access", "Persistence"]
    },
    logScript: [
      { t: 3, template: "phish_received" }, { t: 12, template: "oauth_consent" },
      { t: 20, template: "inbox_rule" }, { t: 26, template: "decoy_fp" }
    ],
    repeat: [{ template: "decoy_fp", start: 14, end: 80, every: 16 }],
    iocs: [
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1528", note: "Consenting user" },
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1528", note: "Consent source" },
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Lure domain" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "Why is OAuth consent dangerous?", options: ["The app keeps mailbox access via a token even after a password reset", "It is just a login", "It expires instantly"], correct: 0, rationale: "Consented apps hold their own token, so password resets alone do not revoke them." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What revokes this access?", options: ["Remove the app consent and revoke its tokens, then strip the inbox rule", "Reset the password only", "Block one IP"], correct: 0, rationale: "You must revoke the application grant itself, not just the user credentials." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What persistence did the attacker gain?", type: "single", options: ["An OAuth app with Mail.Read and offline_access", "A scheduled task", "A new firewall rule"], answer: 0, points: 20, explain: "The consented app with offline_access reads mail indefinitely until revoked." },
      { id: "q2", prompt: "Does a password reset remove the app access?", type: "single", options: ["No, the app token must be revoked separately", "Yes, fully", "Only after 90 days"], answer: 0, points: 15, explain: "OAuth grants survive password resets and require explicit revocation." }
    ],
    hints: ["Find the consent event and read the scopes.", "Note offline_access, which means lasting reach.", "Revoke the app, not just the password."],
    answerKey: { rootCause: "A phishing lure led a user to grant a malicious OAuth app persistent mailbox access.", expectedIOCs: ["user.compromised", "ip.attacker", "domain.phish"], containment: ["Revoke app consent", "Revoke tokens", "Remove inbox rule", "Reset password", "Restrict user consent"] },
    debrief: "Illicit consent is identity persistence without a password. The key insight is that the application grant is the thing to revoke."
  });

  SCN.push({
    id: "SC-T2-11", title: "Database Dump Exfiltration", tier: "T2",
    categories: ["Network Anomaly"], severity: "high", seed: "db-8340",
    briefing: {
      from: "CISO", subject: "A huge query dumped the patients table",
      body: "The database logs show a bulk export of the entire patients table, followed by a large outbound transfer. Confirm the exfiltration, scope the records, and contain.",
      objectives: ["Confirm the bulk export", "Scope the records taken", "Contain the path"],
      tactics: ["Collection", "Exfiltration"]
    },
    logScript: [
      { t: 3, template: "cve_exploit" }, { t: 12, template: "db_dump", params: { rows: 480000 } },
      { t: 20, template: "exfil_https", params: { mb: 300 } }
    ],
    iocs: [
      { type: "host", ref: "host.db", reputation: "suspicious", mitre: "T1213", note: "Source database" },
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1041", note: "Exfil destination" },
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1213", note: "Query account" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What confirms exfiltration of records?", options: ["A bulk SELECT INTO OUTFILE followed by a large outbound transfer", "A single row lookup", "A failed login"], correct: 0, rationale: "The mass export plus the matching outbound transfer is the exfiltration." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Best containment?", options: ["Block the destination, isolate the database, and scope the records for notification", "Restart the database", "Ignore the transfer"], correct: 0, rationale: "Cut the path, isolate the source, and quantify the exposure for breach analysis." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "How many records were exported?", type: "single", options: ["About 480,000 patient rows", "One row", "None"], answer: 0, points: 20, explain: "The query log shows roughly 480,000 rows exported via OUTFILE." },
      { id: "q2", prompt: "Why is record count important here?", type: "single", options: ["It drives the breach notification scope under HIPAA", "It does not matter", "It sets the CPU usage"], answer: 0, points: 15, explain: "The number and type of records determine notification obligations." }
    ],
    hints: ["Find the bulk SELECT in the database log.", "Match it to the outbound transfer size.", "Record count feeds the notification analysis."],
    answerKey: { rootCause: "An attacker exported the patients table in bulk and exfiltrated it over HTTPS.", expectedIOCs: ["host.db", "ip.exfil", "user.compromised"], containment: ["Block destination", "Isolate database", "Scope records", "Assess HIPAA notification"] },
    debrief: "Data-centric incidents turn on scope. The skill is tying the database export to the egress and quantifying exactly what left."
  });

  SCN.push({
    id: "SC-T2-12", title: "Supply Chain Malicious Update", tier: "T2",
    categories: ["Endpoint Compromise", "AI-Era and Modern"], severity: "high", seed: "supply-8450",
    briefing: {
      from: "CISO", subject: "A trusted updater pulled something hostile",
      body: "A vendor agent on a server fetched an update that then spawned an unexpected process and beaconed out. This looks like a compromised software supply chain. Confirm and contain.",
      objectives: ["Confirm the malicious update", "Identify the callout", "Contain and scope the blast radius"],
      tactics: ["Initial Access", "Command and Control"]
    },
    logScript: [
      { t: 3, template: "supply_chain" }, { t: 12, template: "c2_beacon", params: { bytes: 1200 } },
      { t: 20, template: "ps_encoded" }
    ],
    repeat: [{ template: "c2_beacon", start: 30, end: 90, every: 60, params: { bytes: 1205 } }],
    iocs: [
      { type: "hash", ref: "hash.malware", reputation: "malicious", mitre: "T1195.002", note: "Backdoored package" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Beacon destination" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "C2 domain" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What is unusual about a signed updater here?", options: ["A trusted updater spawned an unexpected child and beaconed out", "It updated on schedule", "It checked a version number"], correct: 0, rationale: "Trust in the vendor process is the very thing the attacker abused." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "What is the right scoping move?", options: ["Identify every host running the same agent and version, then contain broadly", "Isolate just this one server", "Wait for the vendor"], correct: 0, rationale: "Supply-chain compromise is fleet-wide by nature. Scope by the affected software." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Why is this hard to catch?", type: "single", options: ["The malicious code arrives through a trusted, signed update path", "The firewall was off", "It used a USB drive"], answer: 0, points: 20, explain: "Supply-chain attacks ride legitimate, trusted distribution channels." },
      { id: "q2", prompt: "What scopes the blast radius?", type: "single", options: ["Finding all hosts on the same affected agent version", "Counting failed logons", "Checking the printer queue"], answer: 0, points: 15, explain: "Every host with the compromised update is potentially affected." }
    ],
    hints: ["Look at what the updater process spawned.", "Follow the beacon to its destination.", "Scope by the software, not the single host."],
    answerKey: { rootCause: "A compromised vendor update delivered a backdoor that beaconed to C2.", expectedIOCs: ["hash.malware", "ip.c2", "domain.c2"], containment: ["Isolate affected hosts", "Block C2", "Pin or roll back the agent", "Scope fleet by version"] },
    debrief: "Supply-chain compromise weaponizes trust. The defining response skill is scoping by the affected software across the whole estate."
  });

  SCN.push({
    id: "SC-T2-13", title: "Web Defacement", tier: "T2",
    categories: ["Network Anomaly"], severity: "high", seed: "deface-8560",
    briefing: {
      from: "CISO", subject: "Our homepage was replaced",
      body: "The public homepage now shows attacker content. The web logs show an exploit, a web shell, and then a write to the index page. Reconstruct the attack and contain.",
      objectives: ["Reconstruct the kill chain", "Find the foothold", "Contain and restore"],
      tactics: ["Initial Access", "Impact"]
    },
    logScript: [
      { t: 3, template: "cve_exploit" }, { t: 9, template: "web_shell" },
      { t: 16, template: "web_deface" }
    ],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1190", note: "Exploit and defacement source" },
      { type: "host", ref: "host.web", reputation: "suspicious", mitre: "T1491.001", note: "Defaced server" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What was the sequence?", options: ["Exploit, then web shell, then a write to the index page", "Just a port scan", "A phishing email"], correct: 0, rationale: "The logs show exploitation, a foothold, then the defacement write." }
      ]},
      { phase: "Eradication", steps: [
        { id: "p2", prompt: "What restores trust in the server?", options: ["Remove the shell, patch the entry, restore the page from a known-good source, and rotate secrets", "Just re-upload the homepage", "Reboot the server"], correct: 0, rationale: "Re-uploading the page leaves the foothold. Eradicate the shell and the entry first." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "How did the attacker change the page?", type: "single", options: ["Through a web shell after exploiting the app", "By guessing the admin password", "Through email"], answer: 0, points: 20, explain: "The exploit dropped a web shell that was used to write the new index page." },
      { id: "q2", prompt: "Why is re-uploading the homepage insufficient?", type: "single", options: ["The web shell and entry vulnerability remain", "It always fixes the issue", "The server cannot be reinfected"], answer: 0, points: 15, explain: "Without removing the shell and patching the entry, the attacker simply does it again." }
    ],
    hints: ["Order the web events: exploit, shell, write.", "Find the uploaded shell.", "Eradicate before you restore the page."],
    answerKey: { rootCause: "An exploited web app let the attacker drop a shell and deface the homepage.", expectedIOCs: ["ip.attacker", "host.web"], containment: ["Remove web shell", "Patch entry vulnerability", "Restore page from clean source", "Rotate secrets"] },
    debrief: "Defacement is visible and embarrassing, but the real lesson is kill-chain reconstruction and the discipline to eradicate before restoring."
  });

  SCN.push({
    id: "SC-T3-05", title: "Hunt: Persistence Sweep", tier: "T3",
    categories: ["Endpoint Compromise"], severity: "high", seed: "persist-9010",
    briefing: {
      from: "CISO", subject: "Hunt for footholds across the workstations",
      body: "We believe an actor planted persistence on at least one host. Hunt the endpoint logs for scheduled tasks and registry Run keys that do not belong, and scope the spread.",
      objectives: ["Find the persistence mechanisms", "Tie them to one actor", "Recommend remediation"],
      tactics: ["Persistence"]
    },
    logScript: [
      { t: 4, template: "sched_task" }, { t: 10, template: "reg_runkey" },
      { t: 15, template: "decoy_fp" }
    ],
    repeat: [{ template: "reg_runkey", start: 20, end: 80, every: 16 },
             { template: "decoy_fp", start: 12, end: 80, every: 18 }],
    iocs: [
      { type: "host", ref: "host.victim", reputation: "suspicious", mitre: "T1547.001", note: "Host with Run key" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Shared callout" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "Which two mechanisms are you hunting?", options: ["Scheduled tasks and registry Run keys with suspicious targets", "Only failed logons", "Only DNS lookups"], correct: 0, rationale: "Scheduled tasks and Run keys are two of the most common persistence techniques." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "How do you confirm one actor?", options: ["Both mechanisms point to the same payload and callout", "They have different names", "They run at different times"], correct: 0, rationale: "A shared payload and C2 destination tie disparate persistence to one campaign." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What is a registry Run key used for?", type: "single", options: ["Auto-starting a program at logon for persistence", "Encrypting files", "Scanning ports"], answer: 0, points: 20, explain: "Run keys execute their target at logon, a lightweight persistence method." },
      { id: "q2", prompt: "What ties the two mechanisms together?", type: "single", options: ["A shared payload path and the same callout", "Nothing", "The time of day"], answer: 0, points: 15, explain: "The common payload and C2 confirm a single actor planted both." }
    ],
    hints: ["Search for 4698 task creations and Sysmon 13 Run-key writes.", "Compare the targets and callouts.", "Scope to every host showing the same pattern."],
    answerKey: { rootCause: "An actor planted scheduled-task and registry Run-key persistence pointing to one payload and C2.", expectedIOCs: ["host.victim", "ip.c2"], containment: ["Remove tasks and Run keys", "Block C2", "Sweep the fleet", "Reset affected credentials"] },
    debrief: "A persistence hunt rewards breadth. Knowing the common mechanisms and tying them to a shared payload turns scattered alerts into one story."
  });

  SCN.push({
    id: "SC-T3-06", title: "Hunt: Golden Ticket", tier: "T3",
    categories: ["Cloud and Identity"], severity: "critical", seed: "golden-9120",
    briefing: {
      from: "CISO", subject: "Hunt for forged Kerberos tickets",
      body: "Intel suggests the krbtgt hash may be compromised, enabling forged golden tickets. Hunt the domain controller for tickets with anomalous lifetimes and missing authentication requests, then assess the damage.",
      objectives: ["Identify forged tickets", "Confirm the privileged access", "Recommend recovery"],
      tactics: ["Credential Access", "Privilege Escalation"]
    },
    logScript: [
      { t: 4, template: "pth" }, { t: 12, template: "golden_ticket" },
      { t: 16, template: "decoy_fp" }
    ],
    repeat: [{ template: "decoy_fp", start: 10, end: 70, every: 15 }],
    finale: [{ t: 76, template: "priv_esc" }],
    iocs: [
      { type: "account", ref: "user.admin", reputation: "suspicious", mitre: "T1558.001", note: "Impersonated account" },
      { type: "host", ref: "host.dc", reputation: "suspicious", mitre: "T1558.001", note: "Targeted domain controller" },
      { type: "ip", ref: "ip.victim", reputation: "suspicious", mitre: "T1550.002", note: "Source host" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "What betrays a golden ticket?", options: ["A ticket with an absurd lifetime and no preceding authentication request", "A normal sign-in", "A DNS query"], correct: 0, rationale: "Forged tickets carry attacker-chosen lifetimes and skip the normal AS-REQ." }
      ]},
      { phase: "Recovery", steps: [
        { id: "p2", prompt: "What actually recovers from a golden ticket?", options: ["Reset the krbtgt password twice and rebuild trust in privileged accounts", "Reset one user password", "Reboot the DC"], correct: 0, rationale: "Only rotating the krbtgt secret invalidates forged tickets. A double reset is standard." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which detail flags the forged ticket?", type: "single", options: ["A 10-year lifetime with no prior AS-REQ", "A 10-hour lifetime", "A normal logon type"], answer: 0, points: 20, explain: "Golden tickets show impossible lifetimes and lack the authentication request a real ticket has." },
      { id: "q2", prompt: "What is the required recovery action?", type: "single", options: ["Reset the krbtgt account password twice", "Change the firewall rules", "Patch the web server"], answer: 0, points: 15, explain: "Rotating krbtgt invalidates all forged tickets. It must be done twice to be effective." }
    ],
    hints: ["Look at 4769 tickets and their lifetimes.", "A missing AS-REQ before the ticket is the tell.", "Recovery centers on the krbtgt account."],
    answerKey: { rootCause: "A compromised krbtgt hash allowed forged golden tickets granting domain-wide access.", expectedIOCs: ["user.admin", "host.dc", "ip.victim"], containment: ["Reset krbtgt twice", "Rebuild privileged account trust", "Hunt lateral movement", "Tighten DC monitoring"] },
    debrief: "Golden tickets are among the hardest incidents to recover from. Students learn the forensic tells and that only a krbtgt reset truly closes it."
  });

  SCN.push({
    id: "SC-T3-07", title: "Hunt: Data Staging Before Exfil", tier: "T3",
    categories: ["Network Anomaly"], severity: "high", seed: "stage-9230",
    briefing: {
      from: "CISO", subject: "Hunt for data being collected for theft",
      body: "We suspect an actor is gathering data to steal. Hunt for bulk file access and large archives being staged, then catch the exfiltration before or as it happens.",
      objectives: ["Find the staging activity", "Tie it to exfiltration", "Recommend containment"],
      tactics: ["Collection", "Exfiltration"]
    },
    logScript: [
      { t: 4, template: "mass_download" }, { t: 12, template: "data_staging" },
      { t: 22, template: "exfil_https", params: { mb: 420 } }
    ],
    iocs: [
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1074", note: "Collecting account" },
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1041", note: "Exfil destination" },
      { type: "domain", ref: "domain.exfil", reputation: "malicious", mitre: "T1041", note: "Exfil host" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "What does staging look like?", options: ["Bulk file access followed by a large archive created in a temp path", "A single file open", "A failed login"], correct: 0, rationale: "Collection plus a large RAR or ZIP in a temp directory is the staging signature." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Why is catching staging valuable?", options: ["It lets you intervene before the data leaves", "It is too late by then", "It only matters after exfil"], correct: 0, rationale: "Staging precedes exfiltration, so detecting it is the chance to prevent the loss." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What is the staging artifact?", type: "single", options: ["A large RAR archive created in a temp directory", "A new user account", "A web shell"], answer: 0, points: 20, explain: "The bulk access then a 2.4 GB RAR in Temp is the staged collection." },
      { id: "q2", prompt: "Where did the data go?", type: "single", options: ["An external host over HTTPS", "Back to the file server", "A printer"], answer: 0, points: 15, explain: "The staged archive was sent to an external destination over HTTPS." }
    ],
    hints: ["Look for bulk file access by one account.", "Then find a large archive in a temp path.", "Tie the archive to the outbound transfer."],
    answerKey: { rootCause: "An actor collected and archived data, then exfiltrated it over HTTPS.", expectedIOCs: ["user.compromised", "ip.exfil", "domain.exfil"], containment: ["Disable account", "Block exfil destination", "Quarantine the archive", "Scope the data"] },
    debrief: "Catching the staging step is the difference between a near miss and a breach. The hunt teaches the collection-to-exfil pattern."
  });

  SCN.push({
    id: "SC-T3-08", title: "Hunt: Cloud IAM Enumeration", tier: "T3",
    categories: ["Cloud and Identity"], severity: "high", seed: "iamenum-9340",
    briefing: {
      from: "CISO", subject: "Hunt for cloud reconnaissance",
      body: "A set of access keys signed in from an unusual location and immediately began enumerating IAM. This is cloud reconnaissance that often precedes privilege escalation. Hunt the CloudTrail logs and scope it.",
      objectives: ["Identify the enumeration", "Tie it to a suspect identity", "Recommend containment"],
      tactics: ["Discovery"]
    },
    logScript: [
      { t: 4, template: "ct_foreign_login" }, { t: 10, template: "iam_enum" },
      { t: 20, template: "iam_persist" }
    ],
    iocs: [
      { type: "account", ref: "aws.access_key", reputation: "suspicious", mitre: "T1087.004", note: "Enumerating key" },
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1087.004", note: "Recon source" }
    ],
    playbook: { phases: [
      { phase: "Hunt", steps: [
        { id: "p1", prompt: "What does IAM enumeration look like?", options: ["A burst of ListUsers, ListRoles, and authorization-detail calls from one key", "A single GetObject", "Normal console logins"], correct: 0, rationale: "Rapid IAM listing calls are reconnaissance to map privileges before escalating." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "Best containment?", options: ["Disable the key, review what it created, and audit the IAM changes", "Rotate one password", "Ignore the recon"], correct: 0, rationale: "Disable the credential and reverse any persistence it established." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What usually follows IAM enumeration?", type: "single", options: ["Privilege escalation or persistence", "A reboot", "Nothing"], answer: 0, points: 20, explain: "Recon maps the account so the attacker can escalate or persist, which the logs then show." },
      { id: "q2", prompt: "What did the key do after enumerating?", type: "single", options: ["Created persistence by attaching admin access", "Logged off", "Downloaded an image"], answer: 0, points: 15, explain: "The enumeration is followed by an AttachUserPolicy persistence action." }
    ],
    hints: ["Filter CloudTrail to the suspect access key.", "Look for a burst of List and Get-authorization calls.", "Check what the key did next."],
    answerKey: { rootCause: "A stolen access key enumerated IAM from a foreign location, then established persistence.", expectedIOCs: ["aws.access_key", "ip.attacker"], containment: ["Disable access key", "Reverse IAM changes", "Audit account", "Add anomaly detection"] },
    debrief: "Cloud recon is quiet and fast. Recognizing an IAM enumeration burst gives you the chance to stop the escalation that follows."
  });

  SCN.push({
    id: "SC-AE-04", title: "Cloud IAM Key Compromise and Escalation", tier: "AE",
    categories: ["Cloud and Identity"], severity: "critical", seed: "iamkey-9410",
    briefing: {
      from: "CISO", subject: "A leaked access key is escalating in our cloud",
      body: "An access key that leaked in a code repo is now enumerating IAM, attaching admin policy to a new user, and spinning up large compute. Contain the identity and stop the resource abuse.",
      objectives: ["Confirm the key compromise", "Identify the escalation and abuse", "Contain and remediate"],
      tactics: ["Persistence", "Impact"]
    },
    logScript: [
      { t: 4, template: "iam_enum" }, { t: 12, template: "iam_persist" },
      { t: 20, template: "cloud_crypto" }
    ],
    iocs: [
      { type: "account", ref: "aws.access_key", reputation: "malicious", mitre: "T1098", note: "Leaked key" },
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1078.004", note: "Abuse source" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What is the chain here?", options: ["Enumerate IAM, attach admin to a new user, then launch costly compute", "Just a failed login", "A phishing email"], correct: 0, rationale: "The key maps the account, escalates, and then abuses compute, the classic cloud takeover." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "First containment action?", options: ["Disable the leaked key, remove the new admin user, and terminate the rogue instances", "Change the console password", "Wait for the bill"], correct: 0, rationale: "Kill the credential and reverse every change it made, including the running instances." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What did the attacker create for persistence?", type: "single", options: ["A new IAM user with AdministratorAccess", "A scheduled task", "A web shell"], answer: 0, points: 20, explain: "The AttachUserPolicy event grants the new user full admin, a durable backdoor." },
      { id: "q2", prompt: "What was the impact action?", type: "single", options: ["Launching large GPU instances to mine", "Encrypting a file server", "Defacing a website"], answer: 0, points: 15, explain: "The RunInstances burst of GPU instances is resource hijacking for mining." }
    ],
    hints: ["Trace the leaked key through CloudTrail.", "Find the new admin user it created.", "Terminate the rogue compute and rotate everything."],
    answerKey: { rootCause: "A leaked access key escalated to admin and launched compute for cryptomining.", expectedIOCs: ["aws.access_key", "ip.attacker"], containment: ["Disable key", "Remove new admin user", "Terminate instances", "Rotate credentials", "Scan repos for secrets"] },
    debrief: "Leaked cloud keys escalate fast. The capstone skill is reversing every change a credential made, not just disabling it."
  });

  SCN.push({
    id: "SC-AE-05", title: "Prompt Injection Data Exfiltration", tier: "AE",
    categories: ["AI-Era and Modern"], severity: "high", seed: "llm-9520",
    briefing: {
      from: "CISO", subject: "Our AI assistant leaked data after a poisoned input",
      body: "The internal AI assistant processed a document containing hidden instructions, then used a tool action to post patient records to an external endpoint. This is indirect prompt injection. Investigate and contain.",
      objectives: ["Confirm the prompt injection", "Identify the egress", "Recommend guardrails"],
      tactics: ["Exfiltration"]
    },
    logScript: [
      { t: 4, template: "llm_exfil", params: { mb: 60 } }, { t: 12, template: "llm_exfil", params: { mb: 90 } },
      { t: 18, template: "decoy_fp" }
    ],
    iocs: [
      { type: "domain", ref: "domain.exfil", reputation: "malicious", mitre: "T1567", note: "Exfil endpoint" },
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1567", note: "Destination" },
      { type: "host", ref: "host.app", reputation: "suspicious", mitre: "T1567", note: "AI assistant host" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What is indirect prompt injection?", options: ["Hidden instructions inside content the AI processes hijack its tool actions", "A brute force on the AI login", "A port scan"], correct: 0, rationale: "The model follows instructions embedded in untrusted content, here causing a data-posting tool call." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What guardrail helps most?", options: ["Constrain the assistant tool permissions and egress, and isolate untrusted content", "A longer system prompt only", "Disable logging"], correct: 0, rationale: "Least-privilege tools and egress allowlists limit what an injected instruction can do." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "How did the data leave?", type: "single", options: ["The assistant made an http_post tool call to an external endpoint", "Email", "A USB drive"], answer: 0, points: 20, explain: "The injected instruction drove a tool action that posted records out." },
      { id: "q2", prompt: "Which control limits the blast radius of injection?", type: "single", options: ["Least-privilege tools and an egress allowlist", "Faster GPUs", "More training data"], answer: 0, points: 15, explain: "Restricting what tools can do and where they can send data contains the damage." }
    ],
    hints: ["Look for an agent tool-call posting data out.", "Note the injected instruction in the log.", "The fix is tool permissions and egress control."],
    answerKey: { rootCause: "Indirect prompt injection drove the AI assistant to exfiltrate records via a tool call.", expectedIOCs: ["domain.exfil", "ip.exfil", "host.app"], containment: ["Block egress endpoint", "Restrict assistant tools", "Isolate untrusted content", "Add egress allowlist"] },
    debrief: "AI-era incidents are real now. Students learn that prompt injection turns trusted assistants into exfiltration tools, and that least privilege still saves you."
  });

  SCN.push({
    id: "SC-AE-06", title: "AI-Assisted Vishing and BEC", tier: "AE",
    categories: ["Cloud and Identity", "AI-Era and Modern"], severity: "high", seed: "vish-9630",
    briefing: {
      from: "CISO", subject: "A cloned voice got an MFA reset",
      body: "The help desk reset MFA for a finance user after a convincing phone call that used a cloned voice. The attacker then signed in and pushed a fraudulent wire request. Investigate and contain.",
      objectives: ["Connect the vishing to the takeover", "Stop the fraudulent payment", "Recommend process fixes"],
      tactics: ["Credential Access", "Collection"]
    },
    logScript: [
      { t: 4, template: "vishing" }, { t: 12, template: "impossible_travel" },
      { t: 20, template: "bec_wire" }
    ],
    iocs: [
      { type: "account", ref: "user.finance", reputation: "suspicious", mitre: "T1621", note: "Reset target" },
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1078.004", note: "Sign-in source" },
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Reply-to domain" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What enabled the takeover?", options: ["A help-desk MFA reset granted on a weakly verified phone call", "A brute force", "A public bucket"], correct: 0, rationale: "Social engineering of the help desk, aided by a cloned voice, bypassed the technical controls." }
      ]},
      { phase: "Response", steps: [
        { id: "p2", prompt: "What stops the loss and prevents recurrence?", options: ["Halt the wire, verify out of band, and require stronger help-desk identity proofing", "Reset the password next week", "Nothing"], correct: 0, rationale: "Stop the money, then fix the human process that the attacker exploited." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Where did the control fail?", type: "single", options: ["Weak caller verification at the help desk", "The firewall", "The antivirus"], answer: 0, points: 20, explain: "The MFA reset was granted on a phone call with weak identity proofing." },
      { id: "q2", prompt: "What is the durable fix?", type: "single", options: ["Stronger help-desk identity proofing and out-of-band payment verification", "A longer password", "More email banners"], answer: 0, points: 15, explain: "Process hardening at the help desk and in finance defeats this attack." }
    ],
    hints: ["Tie the help-desk reset to the later sign-in.", "Follow the takeover into the wire request.", "The fix is human process, not just technology."],
    answerKey: { rootCause: "A cloned-voice vishing call obtained an MFA reset, enabling account takeover and a fraudulent wire request.", expectedIOCs: ["user.finance", "ip.attacker", "domain.phish"], containment: ["Halt the wire", "Out-of-band verify", "Revoke sessions", "Harden help-desk proofing"] },
    debrief: "AI makes social engineering more convincing. The defense is process: rigorous identity proofing and out-of-band verification that a cloned voice cannot satisfy."
  });

  SCN.push({
    id: "SC-AE-07", title: "CI/CD Pipeline Compromise", tier: "AE",
    categories: ["AI-Era and Modern", "Network Anomaly"], severity: "critical", seed: "cicd-9740",
    briefing: {
      from: "CISO", subject: "Someone slipped a step into our deploy pipeline",
      body: "A compromised developer account added a build step to the production pipeline that fetches and runs a remote script, and the build server then beaconed out. Contain the pipeline and the foothold.",
      objectives: ["Confirm the pipeline tampering", "Identify the callout", "Contain and harden the pipeline"],
      tactics: ["Initial Access", "Command and Control"]
    },
    logScript: [
      { t: 4, template: "cicd_tamper" }, { t: 14, template: "c2_beacon", params: { bytes: 1200 } },
      { t: 24, template: "iam_persist" }
    ],
    repeat: [{ template: "c2_beacon", start: 30, end: 90, every: 60, params: { bytes: 1208 } }],
    iocs: [
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1195.002", note: "Injected step callout" },
      { type: "ip", ref: "ip.c2", reputation: "malicious", mitre: "T1071.001", note: "Beacon destination" },
      { type: "account", ref: "user.compromised", reputation: "suspicious", mitre: "T1078", note: "Compromised developer" }
    ],
    playbook: { phases: [
      { phase: "Triage", steps: [
        { id: "p1", prompt: "What is the risk of a tampered pipeline?", options: ["It runs with high privilege and ships to production, so the blast radius is large", "It only affects one laptop", "It is harmless"], correct: 0, rationale: "Pipelines hold powerful credentials and push to production, making them a prime target." }
      ]},
      { phase: "Containment", steps: [
        { id: "p2", prompt: "What contains and hardens this?", options: ["Revert the pipeline, rotate pipeline secrets, and require reviewed, signed changes", "Just delete the bad build", "Ignore the beacon"], correct: 0, rationale: "Remove the step, rotate the now-exposed secrets, and add change control and signing." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "How was the malicious step introduced?", type: "single", options: ["A compromised developer account added it, bypassing approval", "Through a USB drive", "By a port scan"], answer: 0, points: 20, explain: "The injected step was added by a compromised account with approval bypassed." },
      { id: "q2", prompt: "Why rotate pipeline secrets?", type: "single", options: ["The malicious step could have stolen them", "Secrets never need rotation", "To free up disk space"], answer: 0, points: 15, explain: "Any secret the pipeline could access during the malicious run must be considered exposed." }
    ],
    hints: ["Find the added build step and who added it.", "Follow the build server beacon.", "Rotate every secret the pipeline could reach."],
    answerKey: { rootCause: "A compromised developer account injected a malicious build step that fetched a remote payload and beaconed out.", expectedIOCs: ["domain.c2", "ip.c2", "user.compromised"], containment: ["Revert pipeline", "Rotate pipeline secrets", "Disable compromised account", "Require signed reviewed changes"] },
    debrief: "The pipeline is production with the keys to everything. Students learn to treat CI/CD as crown-jewel infrastructure and to rotate secrets after any tampering."
  });


  // ---- 60 additional scenarios (T1-13+, T2-14+, T3-09+, AE-08+) ----
  SCN.push({
    "id": "SC-T1-13",
    "title": "VPN Password Spray",
    "tier": "T1",
    "categories": [
      "Identity and Access"
    ],
    "severity": "medium",
    "seed": "spray-vpn-4471",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Account lockouts on the VPN portal",
      "body": "The identity team flagged a burst of failed sign-ins on the BVHN VPN portal, all from one external address. Many nurse and billing accounts hit lockout within a few minutes. Confirm whether this is a password spray, find the source, and decide if any account fell.",
      "objectives": [
        "Confirm the spray pattern",
        "Identify the source and scope",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "password_spray"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "password_spray"
      },
      {
        "t": 17,
        "template": "rdp_fail"
      }
    ],
    "repeat": [
      {
        "template": "password_spray",
        "start": 20,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "tor_login"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1110.003",
        "note": "Spray source on a foreign ASN"
      },
      {
        "type": "ip",
        "ref": "ip.attacker2",
        "reputation": "suspicious",
        "mitre": "T1090.003",
        "note": "Tor exit used for the later sign-in"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What marks a password spray rather than brute force?",
              "options": [
                "One password tried across many accounts from one source",
                "Many passwords against a single account",
                "A lone failed sign-in from an office IP"
              ],
              "correct": 0,
              "rationale": "Spraying stays low and slow across many accounts to dodge lockout on any one."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the source IP and force-reset any account that authenticated",
                "Reimage the VPN concentrator",
                "Disable VPN for the entire hospital"
              ],
              "correct": 0,
              "rationale": "Stop the source and reset only the accounts that succeeded."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Did any account authenticate successfully?",
        "type": "single",
        "options": [
          "Yes, a later sign-in from a Tor exit succeeded",
          "No, every attempt failed"
        ],
        "answer": 0,
        "points": 15,
        "explain": "A success from the same actor after the spray confirms one account fell."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "MFA plus smart lockout and impossible-travel detection",
          "A longer password policy only",
          "Endpoint antivirus"
        ],
        "answer": 0,
        "points": 10,
        "explain": "MFA and smart lockout defeat spraying without locking out real clinicians."
      }
    ],
    "hints": [
      "Group the failed sign-ins by source IP and count distinct users.",
      "Look for a success from the same actor after the spray, this time over Tor.",
      "Both source IPs are flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An internet-facing VPN portal without MFA was password-sprayed and one account later signed in from a Tor exit.",
      "expectedIOCs": [
        "ip.attacker",
        "ip.attacker2"
      ],
      "containment": [
        "Block the spray and Tor source IPs",
        "Force-reset the compromised account",
        "Enforce MFA on the VPN"
      ]
    },
    "debrief": "Spraying hides under the lockout threshold. The skill is spotting one password across many users and catching the single success that follows."
  });
  SCN.push({
    "id": "SC-T1-14",
    "title": "Rogue OAuth Consent",
    "tier": "T1",
    "categories": [
      "Cloud and Identity"
    ],
    "severity": "medium",
    "seed": "oauth-grant-5128",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Unexpected app consent in M365",
      "body": "A radiologist approved a consent prompt for an app called QuickInbox Sync after a phishing email. The app requested broad mailbox permissions in BVHN's Microsoft 365 tenant. Confirm whether this is a malicious consent grant and decide what to revoke.",
      "objectives": [
        "Confirm the consent grant is illegitimate",
        "Identify the permissions and scope",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 8,
        "template": "oauth_consent"
      },
      {
        "t": 13,
        "template": "decoy_fp"
      },
      {
        "t": 19,
        "template": "inbox_rule"
      }
    ],
    "repeat": [
      {
        "template": "exfil_https",
        "start": 22,
        "end": 66,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "oauth_consent"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.phish",
        "reputation": "malicious",
        "mitre": "T1528",
        "note": "App registration domain behind QuickInbox Sync"
      },
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Consent lure link in the phishing email"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why is a broad mailbox OAuth consent dangerous?",
              "options": [
                "The app keeps token-based access to mail even after a password reset",
                "It only changes the user's theme",
                "It expires the moment the browser closes"
              ],
              "correct": 0,
              "rationale": "OAuth tokens persist independent of the password, so a reset alone does not revoke them."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Revoke the app's consent and refresh tokens, then remove the registration",
                "Reset only the user's password",
                "Block the user's mailbox from all clients"
              ],
              "correct": 0,
              "rationale": "Revoking consent and tokens cuts the app's standing access that a password reset misses."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What confirms this consent is malicious?",
        "type": "single",
        "options": [
          "An unverified publisher requesting Mail.ReadWrite right after a phishing click",
          "The app is from Microsoft itself",
          "The user is a known IT admin"
        ],
        "answer": 0,
        "points": 15,
        "explain": "An unverified app asking for broad mail scopes after a phish is the tell."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Require admin consent for new apps and restrict user consent",
          "Disable email for radiology",
          "Longer passwords only"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Admin-consent workflows stop users from granting risky scopes."
      }
    ],
    "hints": [
      "Check the consent event for the app name and requested scopes.",
      "An inbox rule created right after often hides the attacker's replies.",
      "The app registration domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A phishing email lured a radiologist into granting a rogue OAuth app broad mailbox access in M365.",
      "expectedIOCs": [
        "domain.phish",
        "url.phish"
      ],
      "containment": [
        "Revoke the app consent and tokens",
        "Delete the rogue app registration",
        "Restrict user consent to admin approval"
      ]
    },
    "debrief": "Illicit consent grants survive password resets. Triage means reading the requested scopes and revoking the token, not just the password."
  });
  SCN.push({
    "id": "SC-T1-15",
    "title": "USB Autorun At Clinic",
    "tier": "T1",
    "categories": [
      "Endpoint Compromise",
      "Malware"
    ],
    "severity": "medium",
    "seed": "usb-autorun-6093",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Unknown USB on a clinical workstation",
      "body": "A removable drive was mounted on a nurse station in the cardiology clinic and a program launched on its own. The asset is a shared clinical workstation with PHI access. Confirm whether the USB ran code and decide whether to isolate the host.",
      "objectives": [
        "Confirm code ran from the USB",
        "Identify the executable and host",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access",
        "Execution"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "usb_mount"
      },
      {
        "t": 9,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "lolbin"
      },
      {
        "t": 20,
        "template": "defender_off"
      }
    ],
    "repeat": [
      {
        "template": "reg_runkey",
        "start": 24,
        "end": 64,
        "every": 8
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "sched_task"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1091",
        "note": "Autorun payload dropped from the USB"
      },
      {
        "type": "hash",
        "ref": "hash.tool",
        "reputation": "suspicious",
        "mitre": "T1204",
        "note": "Loader staged on the cardiology nurse-station workstation"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms the USB actually executed code?",
              "options": [
                "A mount event followed by a child process launching from the removable drive",
                "The drive letter simply appearing",
                "An antivirus definition update"
              ],
              "correct": 0,
              "rationale": "Execution needs a process spawned from the removable volume, not just the mount."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Network-isolate the workstation and collect the USB for analysis",
                "Reboot the workstation and move on",
                "Email the nurse to be careful next time"
              ],
              "correct": 0,
              "rationale": "Isolation stops spread while you triage the dropped payload and persistence."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Which detail shows this is more than a benign drive?",
        "type": "single",
        "options": [
          "A payload ran and then Defender was turned off",
          "A photo file was copied",
          "The drive was formatted FAT32"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Code running plus security tooling being disabled signals an attack, not casual use."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Disable autorun and enforce USB device control on clinical endpoints",
          "Buy faster USB drives",
          "Disable the firewall"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Device control and disabled autorun stop removable-media execution."
      }
    ],
    "hints": [
      "Tie the mount event to the process that spawned right after.",
      "Watch for Defender being disabled and a run key being written.",
      "The dropped file hash is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A malicious USB autorun executed a payload on a cardiology clinical workstation and set up persistence.",
      "expectedIOCs": [
        "hash.malware",
        "hash.tool"
      ],
      "containment": [
        "Isolate the workstation",
        "Collect the USB for forensics",
        "Disable autorun and enforce USB device control"
      ]
    },
    "debrief": "A mount alone is not an incident. The lesson is linking the mount to a process and persistence to confirm execution."
  });
  SCN.push({
    "id": "SC-T1-16",
    "title": "Impossible Travel Sign-In",
    "tier": "T1",
    "categories": [
      "Identity and Access",
      "Cloud and Identity"
    ],
    "severity": "medium",
    "seed": "travel-m365-7204",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Impossible-travel alert on M365",
      "body": "A billing clerk's Microsoft 365 account signed in from Houston and then from another continent twelve minutes later. Both sessions touched the mailbox. Confirm whether this is a true compromise or an explainable VPN artifact, then decide what to do.",
      "objectives": [
        "Confirm the travel is physically impossible",
        "Rule out a VPN or proxy false positive",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access",
        "Credential Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "impossible_travel"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "ct_foreign_login"
      },
      {
        "t": 19,
        "template": "mfa_fatigue"
      }
    ],
    "repeat": [
      {
        "template": "impossible_travel",
        "start": 22,
        "end": 66,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "inbox_rule"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1078.004",
        "note": "Foreign sign-in IP on a hosting ASN"
      },
      {
        "type": "account",
        "ref": "user.finance",
        "reputation": "suspicious",
        "mitre": "T1539",
        "note": "Billing clerk account under question"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms impossible travel rather than a VPN artifact?",
              "options": [
                "Two distant logins too close in time, with the far IP on a hosting ASN not a known VPN",
                "The user simply logged in twice",
                "A single login from the office"
              ],
              "correct": 0,
              "rationale": "A corporate VPN egress is a known range, a hosting-provider IP an ocean away is not."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Revoke sessions, force MFA re-registration, and reset the password",
                "Ask the user to ignore the alert",
                "Whitelist the foreign IP"
              ],
              "correct": 0,
              "rationale": "Killing sessions and resetting credentials cuts the attacker and re-secures the account."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why is this not just a VPN false positive?",
        "type": "single",
        "options": [
          "The far IP is on a hosting ASN and an MFA-fatigue prompt followed",
          "The user works remotely sometimes",
          "Both logins used the same browser"
        ],
        "answer": 0,
        "points": 15,
        "explain": "A hosting ASN plus push spamming points to a real takeover attempt."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Risk-based conditional access with phishing-resistant MFA",
          "Allow logins from anywhere",
          "Disable mailbox auditing"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Risk-based access blocks anomalous geographies and weak MFA flows."
      }
    ],
    "hints": [
      "Compare the two sign-in geos and the time gap between them.",
      "Check whether the far IP belongs to a known BVHN VPN range or a hosting provider.",
      "Watch for an inbox rule created from the foreign session."
    ],
    "answerKey": {
      "rootCause": "A billing clerk's M365 account was accessed from a foreign hosting IP minutes after a local login, confirming credential compromise.",
      "expectedIOCs": [
        "ip.attacker",
        "user.finance"
      ],
      "containment": [
        "Revoke all sessions",
        "Reset password and re-register MFA",
        "Enable risk-based conditional access"
      ]
    },
    "debrief": "Impossible travel is only real after you rule out the VPN. The skill is checking the ASN and the time gap before you act."
  });
  SCN.push({
    "id": "SC-T1-17",
    "title": "Billing Macro Execution",
    "tier": "T1",
    "categories": [
      "Malware",
      "Endpoint Compromise"
    ],
    "severity": "medium",
    "seed": "macro-billing-8316",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Office macro fired on a billing PC",
      "body": "A billing clerk opened an invoice attachment and a Word macro spawned a script process. The endpoint handles claims data and PHI. Confirm whether the macro ran malicious code and decide whether to isolate the host.",
      "objectives": [
        "Confirm the macro executed code",
        "Identify the spawned process and document",
        "Recommend a containment action"
      ],
      "tactics": [
        "Execution",
        "Initial Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 7,
        "template": "macro_exec"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 18,
        "template": "ps_encoded"
      }
    ],
    "repeat": [
      {
        "template": "c2_beacon",
        "start": 22,
        "end": 66,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "reg_runkey"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.doc",
        "reputation": "malicious",
        "mitre": "T1204",
        "note": "Weaponized invoice document with macro"
      },
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1059.001",
        "note": "PowerShell payload dropped by the macro"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms the macro ran malicious code?",
              "options": [
                "Word spawned an encoded PowerShell child process",
                "The document simply opened",
                "A spelling-check process ran"
              ],
              "correct": 0,
              "rationale": "Office spawning a script interpreter is the classic macro-to-payload chain."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Isolate the host and block the C2 destination",
                "Just close the document",
                "Delete the user's mailbox"
              ],
              "correct": 0,
              "rationale": "Isolation halts the beacon while you triage the dropped payload."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Which sequence proves this is malicious?",
        "type": "single",
        "options": [
          "Macro runs, encoded PowerShell launches, then a C2 beacon starts",
          "The document was emailed internally",
          "The file is over one megabyte"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Macro to encoded shell to outbound beacon is a textbook intrusion chain."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Block macros from the internet and use ASR rules on Office child processes",
          "Allow all macros by default",
          "Disable the proxy logs"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Blocking internet macros and Office child processes stops this class outright."
      }
    ],
    "hints": [
      "Look for Word as the parent of a PowerShell process.",
      "Decode the encoded command and find the outbound beacon.",
      "The document and payload hashes are flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A billing clerk opened a weaponized invoice whose macro launched encoded PowerShell and a C2 beacon.",
      "expectedIOCs": [
        "hash.doc",
        "hash.malware"
      ],
      "containment": [
        "Isolate the host",
        "Block the C2 destination",
        "Block internet macros and enable ASR rules"
      ]
    },
    "debrief": "A macro alert is real when Office spawns a script. The lesson is following the parent-child chain to the beacon."
  });
  SCN.push({
    "id": "SC-T1-18",
    "title": "DNS TXT Tunneling",
    "tier": "T1",
    "categories": [
      "Network Anomaly",
      "Data Exfiltration"
    ],
    "severity": "medium",
    "seed": "dns-tunnel-9427",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Odd outbound DNS TXT queries",
      "body": "A pharmacy workstation is sending a steady stream of long DNS TXT lookups to one external domain. The volume and entropy look automated. Confirm whether this is DNS tunneling for covert C2 or exfil, and decide how to contain it.",
      "objectives": [
        "Confirm the TXT traffic is tunneling",
        "Identify the destination domain and host",
        "Recommend a containment action"
      ],
      "tactics": [
        "Command and Control",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "dns_tunnel"
      },
      {
        "t": 9,
        "template": "decoy_fp"
      },
      {
        "t": 15,
        "template": "dns_tunnel"
      },
      {
        "t": 20,
        "template": "c2_beacon"
      }
    ],
    "repeat": [
      {
        "template": "dns_tunnel",
        "start": 24,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.c2",
        "reputation": "malicious",
        "mitre": "T1071.004",
        "note": "Tunneling domain answering long TXT records"
      },
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "suspicious",
        "mitre": "T1041",
        "note": "Secondary domain receiving the staged HTTPS upload"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What signals DNS tunneling rather than normal lookups?",
              "options": [
                "High-volume, long, high-entropy TXT queries to one rarely seen domain",
                "A single A record for a known site",
                "An NTP sync request"
              ],
              "correct": 0,
              "rationale": "Encoded data rides in long random subdomains and TXT answers, unlike normal resolution."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Sinkhole or block the domain at the resolver and isolate the host",
                "Increase the DNS cache size",
                "Ignore it as noisy DNS"
              ],
              "correct": 0,
              "rationale": "Blocking the domain and isolating the host cuts the covert channel."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Which detail confirms exfiltration intent?",
        "type": "single",
        "options": [
          "Long encoded TXT queries followed by an HTTPS upload to the same actor",
          "A cached lookup for the intranet",
          "A reverse DNS lookup"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Encoded DNS plus a follow-on HTTPS upload shows data leaving the network."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Force internal DNS with logging and alert on TXT volume and entropy",
          "Open DNS to all external resolvers",
          "Disable DNS logging"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Controlled DNS with anomaly alerting catches tunneling early."
      }
    ],
    "hints": [
      "Measure query length, entropy, and rate to the destination domain.",
      "Tunneling pairs with a beacon and a later upload.",
      "The destination domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A pharmacy workstation used DNS TXT tunneling to one malicious domain for covert C2 and staged exfiltration.",
      "expectedIOCs": [
        "domain.c2",
        "domain.exfil"
      ],
      "containment": [
        "Block or sinkhole the domain at the resolver",
        "Isolate the host",
        "Force internal DNS with TXT-volume alerting"
      ]
    },
    "debrief": "Bursty, long, high-entropy TXT lookups to one domain are tunneling, not noise. The skill is measuring the pattern before dismissing DNS."
  });
  SCN.push({
    "id": "SC-T1-19",
    "title": "External EHR Port Scan",
    "tier": "T1",
    "categories": [
      "Network Anomaly"
    ],
    "severity": "low",
    "seed": "portscan-ehr-1538",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Port scan against the EHR subnet",
      "body": "The perimeter sensor flagged sequential connection attempts across the EHR subnet from one external IP. This subnet hosts patient-record systems. Confirm whether this is reconnaissance, judge the exposure, and decide what to do.",
      "objectives": [
        "Confirm the activity is a port scan",
        "Identify the source and targeted ports",
        "Recommend a containment action"
      ],
      "tactics": [
        "Reconnaissance",
        "Discovery"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "port_scan"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "port_scan"
      },
      {
        "t": 18,
        "template": "rdp_fail"
      }
    ],
    "repeat": [
      {
        "template": "port_scan",
        "start": 22,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "cve_exploit"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "suspicious",
        "mitre": "T1046",
        "note": "External source sweeping the EHR subnet"
      },
      {
        "type": "port",
        "ref": "host.ehr",
        "reputation": "benign",
        "mitre": "T1046",
        "note": "EHR service ports probed by the scan"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms a port scan rather than normal traffic?",
              "options": [
                "One source touching many ports and hosts in sequence over a short window",
                "A steady session to a single known service",
                "A DNS lookup for the EHR host"
              ],
              "correct": 0,
              "rationale": "Sequential many-port, many-host probing from one source is reconnaissance."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the source at the perimeter and verify EHR ports are not exposed",
                "Shut down the EHR systems",
                "Open the firewall to log more"
              ],
              "correct": 0,
              "rationale": "Blocking the scanner and checking exposure stops follow-on exploitation."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why does this scan warrant action despite being low severity?",
        "type": "single",
        "options": [
          "It probed the EHR subnet and was followed by a CVE exploit attempt",
          "Scans are always harmless",
          "The source is an internal printer"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Recon against patient-record systems plus an exploit attempt is a real precursor."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents exposure here?",
        "type": "single",
        "options": [
          "Tight perimeter ACLs and rate-based scan detection on the EHR subnet",
          "Public access to all EHR ports",
          "Disabling perimeter logging"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Restricting exposed ports and detecting sweeps blunts reconnaissance."
      }
    ],
    "hints": [
      "Count distinct destination ports and hosts hit by the one source.",
      "A scan often precedes an exploit attempt on whatever answered.",
      "The scanning source IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An external host scanned the EHR subnet for exposed services and then attempted a CVE exploit.",
      "expectedIOCs": [
        "ip.attacker",
        "host.ehr"
      ],
      "containment": [
        "Block the source at the perimeter",
        "Verify and close exposed EHR ports",
        "Enable rate-based scan detection"
      ]
    },
    "debrief": "A port scan is low severity but a recon precursor. The skill is confirming the sweep and checking what was exposed before it escalates."
  });
  SCN.push({
    "id": "SC-T1-20",
    "title": "Tor Exit Sign-In",
    "tier": "T1",
    "categories": [
      "Identity and Access",
      "Cloud and Identity"
    ],
    "severity": "medium",
    "seed": "tor-login-2649",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Tor-exit sign-in for a clinician",
      "body": "A physician's Microsoft 365 account signed in from a known Tor exit node outside normal hours. The clinician has no reason to anonymize traffic. Confirm whether this is account abuse or an explainable event, then decide what to do.",
      "objectives": [
        "Confirm the sign-in came from a Tor exit",
        "Rule out a benign explanation",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access",
        "Command and Control"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "tor_login"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "ct_foreign_login"
      },
      {
        "t": 19,
        "template": "mfa_fatigue"
      }
    ],
    "repeat": [
      {
        "template": "tor_login",
        "start": 22,
        "end": 66,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "mass_download"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1090.003",
        "note": "Tor exit node used for the sign-in"
      },
      {
        "type": "account",
        "ref": "user.victim",
        "reputation": "suspicious",
        "mitre": "T1078.004",
        "note": "Physician account signed in over Tor"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why is a Tor-exit sign-in suspicious for a clinician?",
              "options": [
                "Clinicians have no need for anonymized access and Tor hides the true origin",
                "Tor is faster than the hospital network",
                "Tor is a Microsoft service"
              ],
              "correct": 0,
              "rationale": "Anonymizing access for a clinical account points to credential abuse, not normal use."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Revoke sessions, reset the password, and re-register MFA",
                "Add Tor exits to the allow list",
                "Email the physician to change their password later"
              ],
              "correct": 0,
              "rationale": "Killing sessions and resetting credentials cuts the attacker quickly."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What confirms this is account abuse?",
        "type": "single",
        "options": [
          "A Tor-exit sign-in followed by MFA push spam and a bulk file download",
          "The physician travels often",
          "The login used the corporate laptop"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Tor plus push fatigue plus mass download is a clear takeover pattern."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Conditional access blocking anonymizer IPs with phishing-resistant MFA",
          "Allow sign-ins from any IP",
          "Disable sign-in logging"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Blocking anonymizer ranges and using strong MFA stops Tor-based abuse."
      }
    ],
    "hints": [
      "Confirm the source IP is on a Tor exit list in Threat Intel.",
      "Tor abuse often pairs with MFA fatigue and a data grab.",
      "Check what the session accessed right after sign-in."
    ],
    "answerKey": {
      "rootCause": "A physician's M365 account was accessed from a Tor exit node and used to bulk-download files.",
      "expectedIOCs": [
        "ip.attacker",
        "user.victim"
      ],
      "containment": [
        "Revoke all sessions",
        "Reset password and re-register MFA",
        "Block anonymizer IPs via conditional access"
      ]
    },
    "debrief": "A Tor-exit sign-in for a clinician is rarely benign. The skill is confirming the source and watching what the session did next."
  });
  SCN.push({
    "id": "SC-T1-21",
    "title": "AI Spear Phish",
    "tier": "T1",
    "categories": [
      "Email and Phishing",
      "AI and Emerging"
    ],
    "severity": "medium",
    "seed": "aiphish-exec-2101",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Exec assistant reported a slick CEO email",
      "body": "An assistant in the CEO's office reported an email that looked exactly like our chief of staff asking to review a vendor contract. The grammar is flawless and the tone is spot on, which is unusual for our usual phishing. Confirm whether this is a targeted AI-generated spear-phish and find the malicious link.",
      "objectives": [
        "Confirm the email is a targeted spear-phish",
        "Identify the malicious link and sender",
        "Recommend a containment action"
      ],
      "tactics": [
        "Phishing"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_phish"
      },
      {
        "t": 7,
        "template": "phish_received"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 18,
        "template": "ai_phish"
      }
    ],
    "repeat": [
      {
        "template": "ai_phish",
        "start": 22,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "phish_received"
      }
    ],
    "iocs": [
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Lookalike contract review portal"
      },
      {
        "type": "domain",
        "ref": "domain.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Sender domain spoofs chief of staff"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What signals an AI-generated spear-phish over generic spam?",
              "options": [
                "Flawless tone and personalized context aimed at one named target",
                "Lots of spelling errors and a generic greeting",
                "A blank subject line with no body"
              ],
              "correct": 0,
              "rationale": "AI lets attackers write clean, tailored lures that name real people and roles."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Quarantine the message tenant-wide and block the phishing domain and URL",
                "Reply to the sender to ask if it is real",
                "Delete only the assistant's copy"
              ],
              "correct": 0,
              "rationale": "Pull every copy and block the indicators before anyone clicks."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why is this email more dangerous than typical phishing?",
        "type": "single",
        "options": [
          "It is personalized and well written, so it is more likely to be trusted",
          "It came from inside the network",
          "It has a large attachment"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Targeted, polished AI lures defeat the gut-check users rely on."
      },
      {
        "id": "q2",
        "prompt": "Which control best reduces this risk?",
        "type": "single",
        "options": [
          "DMARC enforcement plus user reporting and link rewriting",
          "A stronger spam keyword filter only",
          "Antivirus on the mail server"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Authentication, safe links, and easy reporting catch spoofed targeted mail."
      }
    ],
    "hints": [
      "Compare the sender domain to bvhn.org letter by letter.",
      "The reported link points to a contract review portal flagged in Threat Intel.",
      "Polished tone and a named target are the tells of an AI-crafted lure."
    ],
    "answerKey": {
      "rootCause": "A targeted AI-generated spear-phish spoofed the chief of staff to lure an exec assistant to a malicious portal.",
      "expectedIOCs": [
        "url.phish",
        "domain.phish"
      ],
      "containment": [
        "Quarantine the message tenant-wide",
        "Block the phishing domain and URL",
        "Brief the exec office"
      ]
    },
    "debrief": "AI removes the spelling tells we trained users to spot. Judge intent and sender authenticity, not grammar."
  });
  SCN.push({
    "id": "SC-T1-22",
    "title": "PHI In Public Chatbot",
    "tier": "T1",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "medium",
    "seed": "shadowai-phi-2202",
    "briefing": {
      "from": "SOC Lead",
      "subject": "PHI pasted into a public chatbot",
      "body": "Our CASB flagged a billing clerk pasting a block of patient records into a public AI chatbot to draft an appeal letter. This is shadow AI and it may be a HIPAA reportable event. Confirm what data left, who did it, and whether it was malicious or careless.",
      "objectives": [
        "Confirm PHI was pasted into the public chatbot",
        "Identify the user and what data left",
        "Recommend a containment action"
      ],
      "tactics": [
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_data_leak"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "ai_data_leak"
      },
      {
        "t": 19,
        "template": "cloud_upload"
      }
    ],
    "repeat": [
      {
        "template": "ai_data_leak",
        "start": 24,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "ai_data_leak"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.cloud",
        "reputation": "suspicious",
        "mitre": "T1567",
        "note": "Public chatbot service, unsanctioned"
      },
      {
        "type": "account",
        "ref": "user.insider",
        "reputation": "suspicious",
        "mitre": "T1567",
        "note": "Billing clerk who pasted PHI"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What makes this shadow AI a real incident?",
              "options": [
                "Sensitive PHI left to an unsanctioned external service",
                "An employee used an approved internal tool",
                "A search engine query with no data attached"
              ],
              "correct": 0,
              "rationale": "PHI leaving to an unapproved service is a data exposure regardless of intent."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the chatbot domain, capture what was pasted, and open a HIPAA review",
                "Fire the clerk immediately",
                "Ignore it since the clerk meant well"
              ],
              "correct": 0,
              "rationale": "Stop the channel, preserve evidence, and start the privacy review."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Was this exposure most likely malicious or careless?",
        "type": "single",
        "options": [
          "Careless, the clerk used the tool to do real work faster",
          "Malicious data theft for sale",
          "An external attacker breach"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Shadow AI usually comes from well-meaning staff seeking productivity, not theft."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents recurrence?",
        "type": "single",
        "options": [
          "A sanctioned AI tool plus DLP rules that block PHI to public services",
          "Blocking the entire internet",
          "A reminder email once a year"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Give a safe option and enforce DLP so PHI cannot leave to public AI."
      }
    ],
    "hints": [
      "Check the CASB log for the destination domain and the data type.",
      "The user is a billing clerk, not an admin, which points to intent.",
      "Look for the same paste repeated as the clerk refines the prompt."
    ],
    "answerKey": {
      "rootCause": "A billing clerk pasted patient records into an unsanctioned public chatbot, exposing PHI to a third party.",
      "expectedIOCs": [
        "domain.cloud",
        "user.insider"
      ],
      "containment": [
        "Block the chatbot domain",
        "Preserve the pasted content as evidence",
        "Open a HIPAA exposure review"
      ]
    },
    "debrief": "Shadow AI leaks PHI through good intentions. Provide a sanctioned tool and enforce DLP so the safe path is the easy path."
  });
  SCN.push({
    "id": "SC-T1-23",
    "title": "DLP Blocked PHI",
    "tier": "T1",
    "categories": [
      "Data Exfiltration"
    ],
    "severity": "low",
    "seed": "dlpblock-phi-2303",
    "briefing": {
      "from": "SOC Lead",
      "subject": "DLP blocked a PHI upload, please triage",
      "body": "Our DLP tool blocked an outbound transfer that matched patient identifiers leaving to a personal file share. The control worked, but we still need to know who, what, and why. Triage the alert and decide if this needs escalation or a quiet coaching conversation.",
      "objectives": [
        "Confirm the DLP block was a true positive",
        "Identify the user and destination",
        "Decide whether to escalate or coach"
      ],
      "tactics": [
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "dlp_block"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "dlp_block"
      },
      {
        "t": 18,
        "template": "mass_download"
      }
    ],
    "repeat": [
      {
        "template": "dlp_block",
        "start": 22,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "suspicious",
        "mitre": "T1567.002",
        "note": "Personal cloud share, blocked destination"
      },
      {
        "type": "account",
        "ref": "user.insider",
        "reputation": "suspicious",
        "mitre": "T1567",
        "note": "User whose upload was blocked"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What does a DLP block alert tell you first?",
              "options": [
                "The egress was stopped, so you triage intent and scope, not active loss",
                "All the data has already left the network",
                "The user's machine is encrypted by ransomware"
              ],
              "correct": 0,
              "rationale": "DLP blocked the transfer, so the job is to understand intent and whether more was attempted."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best next action after confirming the block?",
              "options": [
                "Interview the user and check for other egress attempts",
                "Wipe the user's laptop right away",
                "Close the alert with no review"
              ],
              "correct": 0,
              "rationale": "Confirm intent and look for retries or other channels before closing."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Did patient data actually leave the network?",
        "type": "single",
        "options": [
          "No, DLP blocked the transfer before it completed",
          "Yes, it was fully exfiltrated",
          "Yes, it was emailed externally"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The block means egress was prevented, but intent still matters."
      },
      {
        "id": "q2",
        "prompt": "When should this be escalated rather than coached?",
        "type": "single",
        "options": [
          "If repeated attempts or other channels show intent to bypass controls",
          "Never, DLP blocks are always benign",
          "Always, every block is a breach"
        ],
        "answer": 0,
        "points": 10,
        "explain": "One careless attempt is coaching, repeated evasion is an insider concern."
      }
    ],
    "hints": [
      "Confirm the rule that fired matched real patient identifiers.",
      "Look for repeat attempts or a switch to another upload channel.",
      "A single careless block differs from deliberate, repeated evasion."
    ],
    "answerKey": {
      "rootCause": "A user attempted to upload PHI to a personal cloud share and DLP blocked the egress.",
      "expectedIOCs": [
        "domain.exfil",
        "user.insider"
      ],
      "containment": [
        "Confirm the DLP rule match",
        "Interview the user on intent",
        "Check for other egress attempts"
      ]
    },
    "debrief": "A DLP block is a win, not a breach. Triage the intent behind it and decide between coaching and escalation."
  });
  SCN.push({
    "id": "SC-T1-24",
    "title": "Nurse MFA Fatigue",
    "tier": "T1",
    "categories": [
      "Identity and Access"
    ],
    "severity": "medium",
    "seed": "mfafatigue-nurse-2404",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Repeated MFA prompts on a nurse account",
      "body": "A floor nurse called the help desk about a flood of MFA push notifications she did not request. Someone likely has her password and is spamming approvals hoping she taps yes. Confirm whether this is an MFA fatigue attack and whether any push was approved.",
      "objectives": [
        "Confirm the MFA push fatigue pattern",
        "Determine if any push was approved",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "mfa_fatigue"
      },
      {
        "t": 6,
        "template": "decoy_fp"
      },
      {
        "t": 11,
        "template": "mfa_fatigue"
      },
      {
        "t": 17,
        "template": "impossible_travel"
      }
    ],
    "repeat": [
      {
        "template": "mfa_fatigue",
        "start": 21,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "ct_foreign_login"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1621",
        "note": "Source spamming MFA pushes"
      },
      {
        "type": "account",
        "ref": "user.victim",
        "reputation": "suspicious",
        "mitre": "T1078",
        "note": "Nurse account targeted"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What defines an MFA fatigue attack?",
              "options": [
                "Repeated push prompts the user did not start, hoping for an accidental approval",
                "A single failed password attempt",
                "A user resetting their own password"
              ],
              "correct": 0,
              "rationale": "The attacker has the password and floods pushes to wear the user down."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Reset the password, revoke sessions, and block the source IP",
                "Tell the nurse to approve one push to stop the noise",
                "Disable MFA for the account"
              ],
              "correct": 0,
              "rationale": "Cut the attacker's access and stop the prompts at the source."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What does the prompt flood imply the attacker already has?",
        "type": "single",
        "options": [
          "The user's valid password",
          "Domain admin rights",
          "Physical access to the building"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Push fatigue only works once the password is known, leaving MFA as the last gate."
      },
      {
        "id": "q2",
        "prompt": "Which control best defeats MFA fatigue?",
        "type": "single",
        "options": [
          "Number matching or FIDO2 keys instead of simple approve prompts",
          "A longer password policy",
          "Email-based one-time codes"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Number matching and phishing-resistant keys stop blind approvals."
      }
    ],
    "hints": [
      "Count the push prompts per minute against the nurse's normal pattern.",
      "Check whether any push shows an approved result.",
      "The push source IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An attacker with the nurse's password spammed MFA pushes to coerce an accidental approval.",
      "expectedIOCs": [
        "ip.attacker",
        "user.victim"
      ],
      "containment": [
        "Reset the password",
        "Revoke active sessions",
        "Enable number matching"
      ]
    },
    "debrief": "If the password is gone, MFA is the last line. Number matching turns a blind tap into a deliberate choice."
  });
  SCN.push({
    "id": "SC-T1-25",
    "title": "Defender Turned Off",
    "tier": "T1",
    "categories": [
      "Endpoint Compromise"
    ],
    "severity": "medium",
    "seed": "defoff-workstation-2505",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Defender disabled on a radiology workstation",
      "body": "Our endpoint console shows Microsoft Defender real-time protection switched off on a radiology workstation. No one filed a change request. Confirm whether this was a user, an admin, or an attacker disabling defenses, and decide if the host needs isolation.",
      "objectives": [
        "Confirm Defender protection was disabled",
        "Determine who or what disabled it",
        "Recommend a containment action"
      ],
      "tactics": [
        "Defense Evasion"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "defender_off"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "ps_encoded"
      },
      {
        "t": 18,
        "template": "defender_off"
      }
    ],
    "repeat": [
      {
        "template": "defender_off",
        "start": 22,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "lolbin"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.tool",
        "reputation": "suspicious",
        "mitre": "T1562.001",
        "note": "Script that disabled Defender"
      },
      {
        "type": "account",
        "ref": "user.victim",
        "reputation": "suspicious",
        "mitre": "T1562.001",
        "note": "Account on the radiology workstation with protection off"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why is Defender being disabled a red flag?",
              "options": [
                "Attackers turn off defenses to evade detection before acting",
                "It always means a routine software update",
                "It improves the machine's performance safely"
              ],
              "correct": 0,
              "rationale": "Disabling protection is a classic defense evasion step before malware runs."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Isolate the host, re-enable protection, and scan for what ran while it was off",
                "Leave it off and monitor",
                "Reboot and assume it is fine"
              ],
              "correct": 0,
              "rationale": "Contain the host and investigate the window where protection was down."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What was the likely purpose of disabling Defender?",
        "type": "single",
        "options": [
          "To evade detection so other malicious actions could run",
          "To free up disk space",
          "To install a printer driver"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Defense evasion clears the way for the next stage of an attack."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Tamper protection and alerting on protection-state changes",
          "A faster CPU",
          "Disabling Windows updates"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Tamper protection blocks unauthorized changes and alerts on them."
      }
    ],
    "hints": [
      "Check the event for the account and process that changed the setting.",
      "Look for an encoded PowerShell command near the same time.",
      "No change request plus a script tool points away from a sanctioned change."
    ],
    "answerKey": {
      "rootCause": "A script disabled Microsoft Defender on a radiology workstation as a defense evasion step.",
      "expectedIOCs": [
        "hash.tool",
        "user.victim"
      ],
      "containment": [
        "Isolate the host",
        "Re-enable protection with tamper protection",
        "Scan the offline window"
      ]
    },
    "debrief": "Defenses going dark with no change ticket is rarely benign. Treat protection-off as an early evasion signal."
  });
  SCN.push({
    "id": "SC-T1-26",
    "title": "Scheduled Task Persistence",
    "tier": "T1",
    "categories": [
      "Persistence"
    ],
    "severity": "medium",
    "seed": "schedtask-logon-2606",
    "briefing": {
      "from": "SOC Lead",
      "subject": "New scheduled task firing at logon",
      "body": "EDR flagged a new scheduled task on a finance workstation that runs a script every time the user logs on. No software was installed that would explain it. Confirm whether this is attacker persistence and identify what it launches.",
      "objectives": [
        "Confirm the scheduled task is malicious persistence",
        "Identify what the task launches",
        "Recommend a containment action"
      ],
      "tactics": [
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "sched_task"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "lolbin"
      },
      {
        "t": 18,
        "template": "sched_task"
      }
    ],
    "repeat": [
      {
        "template": "sched_task",
        "start": 22,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "c2_beacon"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1053.005",
        "note": "Payload launched by the task"
      },
      {
        "type": "account",
        "ref": "user.finance",
        "reputation": "suspicious",
        "mitre": "T1053.005",
        "note": "Finance account whose logon triggers the task"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why do attackers create scheduled tasks?",
              "options": [
                "To re-launch their code automatically and survive reboots",
                "To speed up Windows boot times",
                "To uninstall antivirus updates"
              ],
              "correct": 0,
              "rationale": "A logon-triggered task gives durable persistence across restarts."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the task, capture the payload, and isolate the host",
                "Just delete the task and move on",
                "Reboot to clear it"
              ],
              "correct": 0,
              "rationale": "Preserve the payload and isolate before the next logon fires it again."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What does the logon trigger achieve for the attacker?",
        "type": "single",
        "options": [
          "Persistence, the payload runs every time the user signs in",
          "A one-time benign script",
          "Faster network speeds"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Logon triggers re-run the payload reliably without re-infection."
      },
      {
        "id": "q2",
        "prompt": "Which artifact best confirms intent?",
        "type": "single",
        "options": [
          "The command line and payload hash the task executes",
          "The task's display name only",
          "The desktop wallpaper"
        ],
        "answer": 0,
        "points": 10,
        "explain": "The action it runs reveals whether it is malicious or routine."
      }
    ],
    "hints": [
      "Inspect the task's action and the binary or script it calls.",
      "Check the payload hash against Threat Intel.",
      "A logon trigger with no matching install is a persistence tell."
    ],
    "answerKey": {
      "rootCause": "An attacker created a logon-triggered scheduled task to persist a malicious payload on a finance workstation.",
      "expectedIOCs": [
        "hash.malware",
        "user.finance"
      ],
      "containment": [
        "Disable the scheduled task",
        "Capture and hash the payload",
        "Isolate the host"
      ]
    },
    "debrief": "Scheduled tasks are a favorite persistence trick. Read what the task runs, not just its name, to judge intent."
  });
  SCN.push({
    "id": "SC-T1-27",
    "title": "Registry Run Key",
    "tier": "T1",
    "categories": [
      "Persistence"
    ],
    "severity": "low",
    "seed": "regrun-key-2707",
    "briefing": {
      "from": "SOC Lead",
      "subject": "New Run key added in the registry",
      "body": "EDR reported a new value under the registry Run key on a billing workstation that points to a file in a temp folder. Run keys launch programs at logon and are a common persistence spot. Confirm whether this entry is malicious and what it starts.",
      "objectives": [
        "Confirm the Run key entry is malicious persistence",
        "Identify the file it launches",
        "Recommend a containment action"
      ],
      "tactics": [
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "reg_runkey"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "reg_runkey"
      },
      {
        "t": 18,
        "template": "ps_encoded"
      }
    ],
    "repeat": [
      {
        "template": "reg_runkey",
        "start": 22,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "c2_beacon"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1547.001",
        "note": "Binary referenced by the Run key"
      },
      {
        "type": "account",
        "ref": "user.insider",
        "reputation": "suspicious",
        "mitre": "T1547.001",
        "note": "Billing account whose logon runs the key"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What makes a Run key value suspicious?",
              "options": [
                "It auto-launches a file from a temp or unusual path at logon",
                "It is a default Windows entry",
                "It only stores a wallpaper setting"
              ],
              "correct": 0,
              "rationale": "Legitimate software rarely autoruns from a user temp folder."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Remove the Run value, capture the file, and isolate the host",
                "Delete the file but leave the key",
                "Restart the machine and ignore it"
              ],
              "correct": 0,
              "rationale": "Pull the autorun, preserve the payload, and contain the host."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "When does the Run key payload execute?",
        "type": "single",
        "options": [
          "At user logon, giving the attacker persistence",
          "Only during a full system scan",
          "Never, Run keys are inert"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Run keys execute their target at logon, a simple persistence method."
      },
      {
        "id": "q2",
        "prompt": "Which detail most strongly suggests malice?",
        "type": "single",
        "options": [
          "The target file sits in a temp folder and is flagged in Threat Intel",
          "The key has a long name",
          "The value was added on a Monday"
        ],
        "answer": 0,
        "points": 10,
        "explain": "A temp-folder payload with a bad reputation is a strong malicious signal."
      }
    ],
    "hints": [
      "Look at the path the Run value points to, especially temp folders.",
      "Check the referenced file's hash against Threat Intel.",
      "Compare the entry to known good autoruns to rule out a false positive."
    ],
    "answerKey": {
      "rootCause": "An attacker added a registry Run key on a billing workstation to autorun a malicious binary at logon.",
      "expectedIOCs": [
        "hash.malware",
        "user.insider"
      ],
      "containment": [
        "Remove the Run key value",
        "Capture and hash the payload",
        "Isolate the host"
      ]
    },
    "debrief": "Run keys are a quiet persistence spot. A logon autorun from a temp folder with a bad hash is a clear tell."
  });
  SCN.push({
    "id": "SC-T2-14",
    "title": "BEC Wire Fraud Rule",
    "tier": "T2",
    "categories": [
      "Email and Phishing"
    ],
    "severity": "high",
    "seed": "bec-wire-4412",
    "briefing": {
      "from": "IR Manager",
      "subject": "Finance flagged a redirected vendor payment",
      "body": "A controller in BVHN Finance almost wired a vendor payment to a new account after an email thread that looked normal. The mailbox of our AP clerk shows a hidden inbox rule moving vendor replies into an archive folder. Contain the account, find the rule, and confirm whether any wire actually left.",
      "objectives": [
        "Confirm the account takeover and the hidden rule",
        "Trace the fraudulent wire request",
        "Contain the mailbox and reset access"
      ],
      "tactics": [
        "Initial Access",
        "Collection",
        "Impact"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 7,
        "template": "impossible_travel"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 17,
        "template": "inbox_rule"
      },
      {
        "t": 24,
        "template": "bec_wire"
      }
    ],
    "repeat": [
      {
        "template": "bec_wire",
        "start": 28,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "bec_wire"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.finance",
        "reputation": "suspicious",
        "mitre": "T1114.003",
        "note": "AP clerk mailbox with hidden rule"
      },
      {
        "type": "domain",
        "ref": "domain.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Lookalike vendor domain in the thread"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What is the purpose of the hidden inbox rule in a BEC case?",
              "options": [
                "Hide vendor replies so the real owner never sees the fraud thread",
                "Forward spam to junk automatically",
                "Sort newsletters into a folder"
              ],
              "correct": 0,
              "rationale": "Attackers create rules to move or delete legitimate replies so the victim stays unaware while the wire is arranged."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Reset the AP clerk credentials, revoke sessions, and delete the malicious inbox rule",
                "Block the entire vendor domain at the firewall",
                "Reimage the finance workstation"
              ],
              "correct": 0,
              "rationale": "Kill the attacker session, restore mailbox integrity, and remove the persistence rule before anything else."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What confirms this is BEC and not normal vendor email?",
        "type": "single",
        "options": [
          "A hidden rule plus a sign-in from an impossible-travel location preceded the wire request",
          "The email had an attachment",
          "The vendor changed their logo"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Account takeover signals plus the concealment rule are the BEC signature."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this fraud?",
        "type": "single",
        "options": [
          "Out-of-band callback verification for any bank-detail change plus MFA",
          "A stronger spam filter only",
          "Longer passwords"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Verifying payment changes by phone to a known number defeats the redirect even if email is compromised."
      }
    ],
    "hints": [
      "Check mailbox audit logs for new inbox rules created by the user.",
      "Correlate the rule creation time with an impossible-travel sign-in.",
      "The lookalike vendor domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "The AP clerk mailbox was taken over, a hidden rule concealed vendor replies, and the attacker requested a redirected wire.",
      "expectedIOCs": [
        "user.finance",
        "domain.phish"
      ],
      "containment": [
        "Reset credentials and revoke sessions",
        "Delete the malicious inbox rule",
        "Verify and halt the wire out-of-band"
      ]
    },
    "debrief": "BEC hides in plain sight. The tell is a concealment rule paired with an anomalous sign-in, and the fix is verifying money movement out-of-band."
  });
  SCN.push({
    "id": "SC-T2-15",
    "title": "AiTM Token Theft",
    "tier": "T2",
    "categories": [
      "Identity and Access"
    ],
    "severity": "high",
    "seed": "aitm-oauth-5521",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Stolen session token and a new app grant",
      "body": "A clinician fell for an adversary-in-the-middle phishing page that proxied the real login and stole a session token. The attacker replayed the token without MFA and then granted a sketchy OAuth app broad mailbox access. Confirm the token theft, find the rogue grant, and contain the identity.",
      "objectives": [
        "Confirm the AiTM token replay",
        "Identify the malicious OAuth consent",
        "Revoke tokens and contain the account"
      ],
      "tactics": [
        "Credential Access",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 6,
        "template": "aitm_token"
      },
      {
        "t": 11,
        "template": "decoy_fp"
      },
      {
        "t": 16,
        "template": "ct_foreign_login"
      },
      {
        "t": 22,
        "template": "oauth_consent"
      }
    ],
    "repeat": [
      {
        "template": "mass_download",
        "start": 26,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "oauth_consent"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "token.session",
        "reputation": "malicious",
        "mitre": "T1539",
        "note": "Replayed session token, no MFA prompt"
      },
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "AiTM proxy login page"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why did MFA not stop this sign-in?",
              "options": [
                "A stolen session token was replayed, so MFA was already satisfied",
                "MFA was disabled tenant-wide",
                "The user shared their password"
              ],
              "correct": 0,
              "rationale": "AiTM steals the post-MFA token, so replay bypasses the prompt entirely."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for stolen tokens plus a rogue OAuth app?",
              "options": [
                "Revoke all refresh tokens, reset credentials, and remove the malicious app consent",
                "Block the user mailbox only",
                "Force a password change and stop"
              ],
              "correct": 0,
              "rationale": "Tokens persist until revoked and the OAuth grant survives a password reset, so both must be killed."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the persistence mechanism here?",
        "type": "single",
        "options": [
          "The OAuth consent granting an app standing mailbox access",
          "A scheduled task on the endpoint",
          "A hidden local admin account"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The OAuth grant keeps access even after the token is revoked, so it must be removed."
      },
      {
        "id": "q2",
        "prompt": "Which control best counters AiTM?",
        "type": "single",
        "options": [
          "Phishing-resistant MFA and token binding plus conditional access",
          "A longer session timeout",
          "Antivirus on endpoints"
        ],
        "answer": 0,
        "points": 10,
        "explain": "FIDO2 and token binding stop replay of stolen session tokens."
      }
    ],
    "hints": [
      "Look for a sign-in that satisfied MFA with no interactive prompt.",
      "Check the audit log for new OAuth app consents by the user.",
      "The AiTM proxy URL is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An AiTM page stole a post-MFA session token, the attacker replayed it, then added a malicious OAuth grant for persistence.",
      "expectedIOCs": [
        "token.session",
        "url.phish"
      ],
      "containment": [
        "Revoke all refresh and session tokens",
        "Reset credentials",
        "Remove the malicious OAuth consent"
      ]
    },
    "debrief": "AiTM beats password-based MFA by stealing the token. Containment must revoke tokens and pull the OAuth grant, not just reset the password."
  });
  SCN.push({
    "id": "SC-T2-16",
    "title": "Double Extortion Ransomware",
    "tier": "T2",
    "categories": [
      "Data Exfiltration",
      "Malware"
    ],
    "severity": "critical",
    "seed": "locker-fileserv-6630",
    "briefing": {
      "from": "CISO",
      "subject": "File server encrypting and a ransom note appeared",
      "body": "The BVHN clinical file server is encrypting shares fast and staff report a ransom note on their desktops. Before encryption we see a large outbound transfer over HTTPS, so this is double extortion. Confirm the exfil, scope the encryption, and contain the host now.",
      "objectives": [
        "Confirm the exfiltration before encryption",
        "Scope the encryption and the ransom note",
        "Isolate the file server immediately"
      ],
      "tactics": [
        "Exfiltration",
        "Impact"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "data_staging"
      },
      {
        "t": 7,
        "template": "exfil_https"
      },
      {
        "t": 13,
        "template": "decoy_fp"
      },
      {
        "t": 19,
        "template": "file_encrypt"
      },
      {
        "t": 26,
        "template": "ransom_note"
      }
    ],
    "repeat": [
      {
        "template": "file_encrypt",
        "start": 30,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "ransom_note"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1567.002",
        "note": "HTTPS exfil destination before encryption"
      },
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1486",
        "note": "Ransomware locker binary on the file server"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What makes this double extortion rather than plain ransomware?",
              "options": [
                "Data was exfiltrated over HTTPS before the files were encrypted",
                "Multiple hosts were hit",
                "The note demands cryptocurrency"
              ],
              "correct": 0,
              "rationale": "Double extortion steals data first, then encrypts, so victims face leak plus lockout."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best immediate containment action?",
              "options": [
                "Isolate the file server from the network to stop encryption and any further exfil",
                "Pay the ransom to get the key",
                "Run a full antivirus scan and wait"
              ],
              "correct": 0,
              "rationale": "Network isolation halts spread and exfil while preserving the host for forensics."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Which event proves data was stolen, not just encrypted?",
        "type": "single",
        "options": [
          "A large HTTPS upload to an external IP that preceded the encryption",
          "The ransom note text",
          "High CPU on the server"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The outbound transfer before encryption is the exfiltration evidence."
      },
      {
        "id": "q2",
        "prompt": "What recovery step matters most after isolation?",
        "type": "single",
        "options": [
          "Restore from clean offline backups after eradicating the foothold",
          "Reboot the server",
          "Decrypt files with a public tool"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Clean offline backups enable recovery without paying, once the intrusion is removed."
      }
    ],
    "hints": [
      "Look for a large outbound HTTPS transfer just before the encryption burst.",
      "Group rapid file modification events on the file server host.",
      "The exfil destination IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An intruder staged and exfiltrated clinical data over HTTPS, then deployed ransomware that encrypted the file server shares.",
      "expectedIOCs": [
        "ip.exfil",
        "hash.malware"
      ],
      "containment": [
        "Isolate the file server from the network",
        "Block the exfil destination",
        "Restore from clean offline backups"
      ]
    },
    "debrief": "Double extortion means the breach happened before the lock. Always check for exfiltration so HIPAA breach notification is handled, not just the encryption."
  });
  SCN.push({
    "id": "SC-T2-17",
    "title": "Patient Portal Web Shell",
    "tier": "T2",
    "categories": [
      "Web Application"
    ],
    "severity": "high",
    "seed": "webshell-portal-7748",
    "briefing": {
      "from": "IR Manager",
      "subject": "Suspicious commands from the patient portal",
      "body": "Our internet-facing patient portal is throwing odd web requests and now appears to be running shell commands. It looks like an unpatched vulnerability was exploited and a web shell was dropped. Confirm the exploit, find the shell, and contain the web host before PHI is touched.",
      "objectives": [
        "Confirm the exploited vulnerability",
        "Locate the web shell and its activity",
        "Contain the web server and remove the shell"
      ],
      "tactics": [
        "Initial Access",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "port_scan"
      },
      {
        "t": 8,
        "template": "cve_exploit"
      },
      {
        "t": 13,
        "template": "decoy_fp"
      },
      {
        "t": 19,
        "template": "web_shell"
      },
      {
        "t": 25,
        "template": "lolbin"
      }
    ],
    "repeat": [
      {
        "template": "web_shell",
        "start": 29,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "data_staging"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.tool",
        "reputation": "malicious",
        "mitre": "T1505.003",
        "note": "Web shell file dropped on the patient portal"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1190",
        "note": "Source of the exploit requests"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What is the clearest sign of a web shell?",
              "options": [
                "The web service spawning command interpreters in response to web requests",
                "High page-load latency",
                "A spike in legitimate logins"
              ],
              "correct": 0,
              "rationale": "A web server process launching cmd or shell binaries is the hallmark of a deployed web shell."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for an exploited web host?",
              "options": [
                "Isolate the host, remove the web shell, and patch the exploited vulnerability",
                "Restart the web service only",
                "Block the source IP and leave the shell"
              ],
              "correct": 0,
              "rationale": "You must remove the shell and close the vulnerability, or the attacker simply returns."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How did the attacker gain initial access?",
        "type": "single",
        "options": [
          "Exploiting an unpatched vulnerability on the internet-facing portal",
          "A phished employee credential",
          "A malicious USB device"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The exploit requests against the portal preceded the shell, marking the CVE as the entry point."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this entry?",
        "type": "single",
        "options": [
          "Timely patching plus a WAF and least-privilege for the web service account",
          "Disabling email links",
          "Longer passwords"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Patching closes the hole and a WAF blocks exploit traffic before it lands."
      }
    ],
    "hints": [
      "Look for the web service process spawning a command interpreter.",
      "Trace the exploit requests back to a single external source.",
      "The exploit source IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An unpatched vulnerability on the patient portal was exploited and a web shell was dropped for remote command execution.",
      "expectedIOCs": [
        "hash.tool",
        "ip.attacker"
      ],
      "containment": [
        "Isolate the web host",
        "Remove the web shell",
        "Patch the exploited vulnerability"
      ]
    },
    "debrief": "Internet-facing apps invite web shells. The skill is spotting the web process spawning a shell, then patching the root vulnerability rather than just killing the process."
  });
  SCN.push({
    "id": "SC-T2-18",
    "title": "Lateral Move To DC",
    "tier": "T2",
    "categories": [
      "Lateral Movement"
    ],
    "severity": "critical",
    "seed": "pth-dc-8857",
    "briefing": {
      "from": "CISO",
      "subject": "Admin hash reused toward the domain controller",
      "body": "A compromised workstation is making SMB connections to other hosts using a stolen admin hash, and the trail now points at our domain controller. This is pass-the-hash lateral movement and the DC is the prize. Confirm the technique, map the path, and contain before domain dominance.",
      "objectives": [
        "Confirm pass-the-hash lateral movement",
        "Map the path toward the domain controller",
        "Contain the affected hosts and credentials"
      ],
      "tactics": [
        "Lateral Movement",
        "Credential Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "rdp_success"
      },
      {
        "t": 7,
        "template": "pth"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 18,
        "template": "smb_lateral"
      },
      {
        "t": 25,
        "template": "smb_lateral"
      }
    ],
    "repeat": [
      {
        "template": "smb_lateral",
        "start": 29,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "pth"
      }
    ],
    "iocs": [
      {
        "type": "port",
        "ref": "ip.dc",
        "reputation": "suspicious",
        "mitre": "T1021.002",
        "note": "SMB 445 connections targeting the domain controller"
      },
      {
        "type": "account",
        "ref": "user.admin",
        "reputation": "malicious",
        "mitre": "T1550.002",
        "note": "Admin hash reused across hosts"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What signals pass-the-hash rather than a normal admin logon?",
              "options": [
                "Network logons using NTLM hash auth with no interactive logon, spreading host to host",
                "A single failed RDP attempt",
                "A user changing their password"
              ],
              "correct": 0,
              "rationale": "PtH shows NTLM network logons reusing the same credential material across many hosts without interactive sign-in."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for active PtH toward the DC?",
              "options": [
                "Isolate compromised hosts and reset the admin credential, including the krbtgt if needed",
                "Reboot the domain controller",
                "Block outbound internet only"
              ],
              "correct": 0,
              "rationale": "Cutting the hosts and rotating the exposed admin credential breaks the reuse chain before DC takeover."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why is the domain controller the critical target?",
        "type": "single",
        "options": [
          "Control of the DC gives domain-wide credential and access dominance",
          "It stores email backups",
          "It runs the public website"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Owning the DC lets the attacker mint tickets and access any system, so it is the high-value endpoint."
      },
      {
        "id": "q2",
        "prompt": "Which control best limits pass-the-hash?",
        "type": "single",
        "options": [
          "Credential isolation, tiered admin, and disabling NTLM where possible",
          "A longer password policy only",
          "More antivirus signatures"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Tiered admin and credential isolation stop a single stolen hash from reaching the DC."
      }
    ],
    "hints": [
      "Look for NTLM network logons reusing one admin credential across hosts.",
      "Follow the SMB connection chain toward the domain controller.",
      "The reused admin account is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A stolen admin hash was reused over SMB to move laterally from a workstation toward the domain controller.",
      "expectedIOCs": [
        "ip.dc",
        "user.admin"
      ],
      "containment": [
        "Isolate compromised hosts",
        "Reset the exposed admin credential",
        "Rotate krbtgt if the DC was reached"
      ]
    },
    "debrief": "Pass-the-hash turns one stolen credential into domain reach. Tiered admin and credential isolation keep a workstation compromise from becoming a DC compromise."
  });
  SCN.push({
    "id": "SC-T2-19",
    "title": "App Server Cryptomining",
    "tier": "T2",
    "categories": [
      "Endpoint Compromise"
    ],
    "severity": "medium",
    "seed": "miner-appsrv-9964",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Pinned CPU on a billing app server",
      "body": "A BVHN billing application server is pegged at full CPU around the clock and the bill-run jobs are slow. Network logs show steady traffic to a mining pool. Confirm cryptomining, find how it persists, and contain the host without breaking the billing service longer than needed.",
      "objectives": [
        "Confirm the cryptomining activity",
        "Identify the persistence mechanism",
        "Contain and clean the app server"
      ],
      "tactics": [
        "Impact",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "cve_exploit"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "cryptomine"
      },
      {
        "t": 19,
        "template": "sched_task"
      },
      {
        "t": 25,
        "template": "c2_beacon"
      }
    ],
    "repeat": [
      {
        "template": "cryptomine",
        "start": 29,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "cryptomine"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1496",
        "note": "Cryptominer binary on the billing app server"
      },
      {
        "type": "domain",
        "ref": "domain.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "Mining pool endpoint"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What best confirms cryptomining over a runaway process?",
              "options": [
                "Sustained max CPU paired with steady traffic to a known mining pool",
                "A one-time CPU spike",
                "High disk usage only"
              ],
              "correct": 0,
              "rationale": "Mining shows constant CPU plus persistent connections to a pool, not a transient spike."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment that limits billing downtime?",
              "options": [
                "Block the pool, kill the miner, and remove the scheduled-task persistence, then validate the service",
                "Power off the server indefinitely",
                "Ignore it since it is only CPU"
              ],
              "correct": 0,
              "rationale": "Removing the miner and its persistence restores capacity while keeping the billing service available."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How does the miner survive a reboot?",
        "type": "single",
        "options": [
          "A scheduled task relaunches the miner",
          "A browser extension",
          "A signed driver"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The scheduled task is the persistence that restarts the miner after reboot."
      },
      {
        "id": "q2",
        "prompt": "Why does cryptomining still matter even if no data is stolen?",
        "type": "single",
        "options": [
          "It signals a foothold and degrades clinical and billing services",
          "It is harmless background noise",
          "It improves performance"
        ],
        "answer": 0,
        "points": 10,
        "explain": "A miner means an attacker has code execution and could pivot, and it starves real workloads."
      }
    ],
    "hints": [
      "Correlate sustained full CPU with outbound connections to a mining pool.",
      "Check scheduled tasks for an unfamiliar entry that relaunches a process.",
      "The mining pool domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An exploited billing app server runs a cryptominer kept alive by a scheduled task and beaconing to a mining pool.",
      "expectedIOCs": [
        "hash.malware",
        "domain.c2"
      ],
      "containment": [
        "Block the mining pool",
        "Kill the miner and remove the scheduled task",
        "Patch the entry vulnerability"
      ]
    },
    "debrief": "A miner is a symptom of a foothold, not just wasted CPU. Remove the persistence and find the entry point, or it comes right back."
  });
  SCN.push({
    "id": "SC-T2-20",
    "title": "Macro Beacon Chain",
    "tier": "T2",
    "categories": [
      "Malware"
    ],
    "severity": "high",
    "seed": "macro-beacon-1073",
    "briefing": {
      "from": "IR Manager",
      "subject": "Enabled macro led to an encoded payload",
      "body": "A radiology coordinator opened a macro-enabled document that ran an encoded PowerShell command, which then started beaconing to a command-and-control server. Confirm the macro execution, follow the encoded payload, and contain the endpoint before the beacon pulls more tooling.",
      "objectives": [
        "Confirm the malicious macro execution",
        "Decode the PowerShell payload behavior",
        "Contain the endpoint and cut the beacon"
      ],
      "tactics": [
        "Execution",
        "Command and Control"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 7,
        "template": "macro_exec"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 17,
        "template": "ps_encoded"
      },
      {
        "t": 24,
        "template": "c2_beacon"
      }
    ],
    "repeat": [
      {
        "template": "c2_beacon",
        "start": 28,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 77,
        "template": "c2_beacon"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.doc",
        "reputation": "malicious",
        "mitre": "T1204",
        "note": "Macro-enabled lure document"
      },
      {
        "type": "domain",
        "ref": "domain.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "Beacon command-and-control server"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What is the execution chain here?",
              "options": [
                "Document macro launched encoded PowerShell that started a C2 beacon",
                "A user manually ran a script",
                "A driver loaded at boot"
              ],
              "correct": 0,
              "rationale": "The macro spawned an encoded PowerShell child that established the beacon, a classic lure-to-C2 chain."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for the beaconing endpoint?",
              "options": [
                "Isolate the host, kill the PowerShell process, and block the C2 domain",
                "Delete the email only",
                "Reboot and hope it clears"
              ],
              "correct": 0,
              "rationale": "Isolation and blocking the C2 cut the channel before more tooling is pulled down."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why was the PowerShell encoded?",
        "type": "single",
        "options": [
          "To obfuscate the command and evade simple detection",
          "To run faster",
          "To compress a large file"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Base64 or encoded commands hide intent from basic logging and signatures."
      },
      {
        "id": "q2",
        "prompt": "Which control best breaks this chain early?",
        "type": "single",
        "options": [
          "Disable Office macros from the internet and enable script-block logging",
          "Block all PDF files",
          "Disable the firewall"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Blocking internet-sourced macros stops the first stage before PowerShell ever runs."
      }
    ],
    "hints": [
      "Look for an Office process spawning powershell.exe with an encoded command.",
      "Trace the PowerShell child making outbound beacon connections.",
      "The C2 domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A macro-enabled document ran encoded PowerShell that beaconed to a C2 server, giving the attacker a foothold.",
      "expectedIOCs": [
        "hash.doc",
        "domain.c2"
      ],
      "containment": [
        "Isolate the endpoint",
        "Kill the PowerShell process",
        "Block the C2 domain"
      ]
    },
    "debrief": "The lure-to-beacon chain starts with one enabled macro. Blocking internet macros and watching for Office spawning PowerShell stops it at the door."
  });
  SCN.push({
    "id": "SC-T2-21",
    "title": "HTTPS Data Exfiltration",
    "tier": "T2",
    "categories": [
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "exfil-https-2218",
    "briefing": {
      "from": "CISO",
      "subject": "Large encrypted upload from a compromised host",
      "body": "After a known foothold on a BVHN workstation, DLP and network logs show data being collected into an archive and pushed out over HTTPS to an external endpoint. This looks like PHI leaving the network. Confirm the staging, scope the exfil, and contain before more records are lost.",
      "objectives": [
        "Confirm the data staging on the host",
        "Scope the HTTPS exfiltration volume",
        "Contain the host and block the destination"
      ],
      "tactics": [
        "Collection",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "c2_beacon"
      },
      {
        "t": 7,
        "template": "data_staging"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 18,
        "template": "mass_download"
      },
      {
        "t": 24,
        "template": "exfil_https"
      }
    ],
    "repeat": [
      {
        "template": "exfil_https",
        "start": 28,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1567.002",
        "note": "HTTPS exfil destination for staged data"
      },
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "suspicious",
        "mitre": "T1074",
        "note": "Compromised account staging data into an archive"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms exfiltration over normal web traffic?",
              "options": [
                "Local staging into an archive followed by a large sustained HTTPS upload to one external IP",
                "A few small web requests",
                "A user browsing news sites"
              ],
              "correct": 0,
              "rationale": "Staging plus a large one-directional upload to a single endpoint is the exfil pattern, not casual browsing."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment to stop ongoing exfil?",
              "options": [
                "Isolate the host and block the destination IP at the egress",
                "Delete the staged archive only",
                "Wait for the transfer to finish"
              ],
              "correct": 0,
              "rationale": "Isolation and an egress block cut the channel immediately and stop further data loss."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why is HTTPS a common exfil channel?",
        "type": "single",
        "options": [
          "It blends with normal encrypted web traffic and is rarely blocked",
          "It is faster than other protocols",
          "It cannot be logged"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Encrypted outbound web traffic is ubiquitous, so exfil hides in the noise unless volume and destination are watched."
      },
      {
        "id": "q2",
        "prompt": "What must follow containment given likely PHI?",
        "type": "single",
        "options": [
          "Scope the records lost and start HIPAA breach assessment",
          "Close the ticket",
          "Only reset the user password"
        ],
        "answer": 0,
        "points": 10,
        "explain": "PHI leaving the network triggers breach assessment and notification obligations."
      }
    ],
    "hints": [
      "Look for files being collected into an archive before the upload.",
      "Measure outbound HTTPS volume to a single external IP over time.",
      "The exfil destination IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A previously compromised workstation staged data into an archive and exfiltrated it over HTTPS to an external endpoint.",
      "expectedIOCs": [
        "ip.exfil",
        "user.compromised"
      ],
      "containment": [
        "Isolate the host",
        "Block the exfil destination at egress",
        "Scope records lost and begin breach assessment"
      ]
    },
    "debrief": "Exfil hides inside ordinary HTTPS. Watching upload volume and destination, plus catching the staging step, is how you stop a PHI breach in progress."
  });
  SCN.push({
    "id": "SC-T2-22",
    "title": "Cloud Ransom Backup Wipe",
    "tier": "T2",
    "categories": [
      "Cloud and Identity",
      "Data Exfiltration"
    ],
    "severity": "critical",
    "seed": "cloud-ransom-4821",
    "briefing": {
      "from": "IR Manager",
      "subject": "Radiology image buckets re-encrypted, backups gone",
      "body": "Our cloud team cannot open imaging studies in the radiology object store. Backup snapshots were deleted minutes before and objects are now re-encrypted with a key we do not own. An access key tied to a service identity is signing in from a strange region. Contain the identity and stop the destruction before more PHI is locked.",
      "objectives": [
        "Confirm the cloud ransom and backup deletion",
        "Identify the abused IAM identity and access key",
        "Contain the key and protect remaining objects"
      ],
      "tactics": [
        "Impact",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "iam_enum"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "iam_persist"
      },
      {
        "t": 18,
        "template": "cloud_upload"
      },
      {
        "t": 24,
        "template": "ct_foreign_login"
      }
    ],
    "repeat": [
      {
        "template": "cloud_ransom",
        "start": 30,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "file_encrypt"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "aws.access_key",
        "reputation": "malicious",
        "mitre": "T1098",
        "note": "Service key used from foreign region"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1530",
        "note": "Source of bucket operations"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms a cloud ransom rather than a storage outage?",
              "options": [
                "Backups deleted then objects re-encrypted with an external key",
                "A single bucket returning a slow read",
                "A region failover event"
              ],
              "correct": 0,
              "rationale": "Deleting backups first, then re-encrypting objects, is the cloud ransom pattern."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the compromised access key and revoke its sessions",
                "Delete the radiology bucket",
                "Rotate every key in the org at once"
              ],
              "correct": 0,
              "rationale": "Kill the abused key and its sessions to stop further destruction, then scope wider."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why did the attacker delete backups before encrypting?",
        "type": "single",
        "options": [
          "To remove the easy recovery path and force payment",
          "To free up storage space",
          "To speed up replication"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Removing snapshots first denies a clean restore and increases ransom leverage."
      },
      {
        "id": "q2",
        "prompt": "Which control best limits this blast radius?",
        "type": "single",
        "options": [
          "Immutable backups plus least-privilege keys and MFA on deletes",
          "A longer bucket name",
          "Disabling logging"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Immutable backups and tight key scope stop one key from wiping recovery."
      }
    ],
    "hints": [
      "Trace the access key in cloud trail and note the foreign region.",
      "Backup deletes precede the re-encryption events.",
      "The access key is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A leaked service access key with broad permissions was used to delete backups and re-encrypt imaging objects.",
      "expectedIOCs": [
        "aws.access_key",
        "ip.attacker"
      ],
      "containment": [
        "Disable the access key",
        "Revoke active sessions",
        "Restore from immutable backup"
      ]
    },
    "debrief": "Cloud ransom kills your backups first. Immutable snapshots and least-privilege keys decide whether you recover or pay."
  });
  SCN.push({
    "id": "SC-T2-23",
    "title": "Rogue Admin Persistence",
    "tier": "T2",
    "categories": [
      "Persistence",
      "Identity and Access"
    ],
    "severity": "high",
    "seed": "rogue-admin-5530",
    "briefing": {
      "from": "SOC Lead",
      "subject": "New domain admin nobody created",
      "body": "After we cleaned a phishing foothold last night, a new account quietly appeared in the Domain Admins group. It was created off-hours and then elevated. The intruder may be holding persistence so they can walk back in. Find the rogue account, confirm how it got elevated, and lock it down.",
      "objectives": [
        "Confirm the unauthorized account creation",
        "Trace the privilege escalation path",
        "Contain the rogue admin and persistence"
      ],
      "tactics": [
        "Persistence",
        "Privilege Escalation"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "rogue_account"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "priv_esc"
      },
      {
        "t": 19,
        "template": "sched_task"
      },
      {
        "t": 25,
        "template": "rdp_success"
      }
    ],
    "repeat": [
      {
        "template": "priv_esc",
        "start": 30,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "reg_runkey"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.admin",
        "reputation": "malicious",
        "mitre": "T1136.002",
        "note": "Rogue domain account created off-hours"
      },
      {
        "type": "ip",
        "ref": "ip.dc",
        "reputation": "suspicious",
        "mitre": "T1098",
        "note": "Domain controller where elevation occurred"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What signals a rogue admin rather than normal provisioning?",
              "options": [
                "An account created off-hours with no ticket then added to Domain Admins",
                "A help desk password reset",
                "A user changing their display name"
              ],
              "correct": 0,
              "rationale": "Off-hours creation with no change record plus immediate elevation is attacker persistence."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the rogue account and remove it from privileged groups",
                "Reboot the domain controller",
                "Email all staff to reset passwords"
              ],
              "correct": 0,
              "rationale": "Disable and de-privilege the rogue account first, then hunt other persistence."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why does an intruder create a new admin account?",
        "type": "single",
        "options": [
          "To keep durable access even after the first foothold is cleaned",
          "To reduce license costs",
          "To improve logon speed"
        ],
        "answer": 0,
        "points": 15,
        "explain": "A fresh admin account survives cleanup of the original entry point."
      },
      {
        "id": "q2",
        "prompt": "Which detection catches this earliest?",
        "type": "single",
        "options": [
          "Alerting on new members of privileged groups",
          "Counting failed logons only",
          "Disk usage monitoring"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Privileged group membership changes are high signal and rare in normal ops."
      }
    ],
    "hints": [
      "Look for account creation events with no matching change ticket.",
      "Check who added the account to Domain Admins and when.",
      "The account name is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An intruder created a new account and elevated it to Domain Admin to persist after the initial foothold was remediated.",
      "expectedIOCs": [
        "user.admin",
        "ip.dc"
      ],
      "containment": [
        "Disable the rogue account",
        "Remove from privileged groups",
        "Audit other new accounts and scheduled tasks"
      ]
    },
    "debrief": "Cleaning the entry point is not enough. Attackers plant a fresh admin to return, so hunt persistence after every eviction."
  });
  SCN.push({
    "id": "SC-T2-24",
    "title": "Deepfake CFO Wire",
    "tier": "T2",
    "categories": [
      "Email and Phishing",
      "AI and Emerging"
    ],
    "severity": "high",
    "seed": "deepfake-wire-6142",
    "briefing": {
      "from": "IR Manager",
      "subject": "Urgent wire approved on a fake CFO call",
      "body": "Accounts payable got a video call that looked and sounded like our CFO approving an urgent vendor wire. A confirmation email followed asking to skip the usual dual approval. The call was an AI deepfake and the wire is being staged now. Confirm the fraud and stop the transfer.",
      "objectives": [
        "Confirm the deepfake and the wire request",
        "Identify the fraudulent payment instruction",
        "Recommend stopping the wire and recall"
      ],
      "tactics": [
        "Initial Access",
        "Impact"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "deepfake_call"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "phish_received"
      },
      {
        "t": 20,
        "template": "bec_wire"
      },
      {
        "t": 26,
        "template": "inbox_rule"
      }
    ],
    "repeat": [
      {
        "template": "bec_wire",
        "start": 32,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.phish",
        "reputation": "malicious",
        "mitre": "T1656",
        "note": "Lookalike domain used in the follow-up email"
      },
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Payment portal link in the email"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What is the strongest sign this CFO request is fraud?",
              "options": [
                "A deepfake call pushing to bypass dual approval and rush a new payee",
                "A wire that follows the normal approval chain",
                "A vendor invoice with a matching purchase order"
              ],
              "correct": 0,
              "rationale": "Urgency plus pressure to skip controls and a new payee is the BEC and deepfake tell."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Contact the bank to halt and recall the wire, freeze the payee",
                "Reply to the email to ask for confirmation",
                "Wait for the CFO to call back"
              ],
              "correct": 0,
              "rationale": "Speed matters. Call the bank to halt and recall before funds settle."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How was the CFO impersonated?",
        "type": "single",
        "options": [
          "An AI deepfake video and voice on a live call",
          "A stolen laptop",
          "A misconfigured firewall"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The attacker synthesized the CFO on a video call to manufacture trust."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this loss?",
        "type": "single",
        "options": [
          "Out-of-band verification and enforced dual approval for new payees",
          "A faster email server",
          "Larger mailbox quotas"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Verifying through a known channel and never skipping dual approval defeats the rush."
      }
    ],
    "hints": [
      "The follow-up email comes from a lookalike domain, not the real one.",
      "Look for pressure to bypass dual approval on a brand new payee.",
      "The phishing domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An AI deepfake call and lookalike follow-up email tricked accounts payable into approving a fraudulent vendor wire.",
      "expectedIOCs": [
        "domain.phish",
        "url.phish"
      ],
      "containment": [
        "Call the bank to halt and recall the wire",
        "Freeze the fraudulent payee",
        "Enforce out-of-band verification"
      ]
    },
    "debrief": "A convincing voice is not authorization. Out-of-band verification and dual approval stop deepfake wire fraud cold."
  });
  SCN.push({
    "id": "SC-T2-25",
    "title": "Mailbox Spam Blast",
    "tier": "T2",
    "categories": [
      "Email and Phishing",
      "Identity and Access"
    ],
    "severity": "medium",
    "seed": "spam-blast-7019",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Billing mailbox blasting spam to patients",
      "body": "A billing clerk mailbox is sending thousands of outbound messages to external recipients. A hidden inbox rule is auto-deleting the bounce replies so the user has no idea. The account was likely phished. Confirm the takeover, find the rule, and contain the mailbox.",
      "objectives": [
        "Confirm the compromised mailbox and spam blast",
        "Find the malicious inbox rule",
        "Contain the account and remove the rule"
      ],
      "tactics": [
        "Initial Access",
        "Collection"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "phish_received"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "inbox_rule"
      },
      {
        "t": 19,
        "template": "spam_outbound"
      },
      {
        "t": 25,
        "template": "impossible_travel"
      }
    ],
    "repeat": [
      {
        "template": "spam_outbound",
        "start": 30,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "oauth_consent"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "malicious",
        "mitre": "T1114.003",
        "note": "Billing mailbox sending outbound spam"
      },
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Link that harvested the credential"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms a hijacked mailbox over a noisy newsletter?",
              "options": [
                "High volume outbound spam plus a hidden rule deleting bounces",
                "A user replying to a known vendor",
                "A scheduled report email"
              ],
              "correct": 0,
              "rationale": "Mass outbound to externals with a stealth rule hiding bounces is account takeover."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Reset the account, revoke sessions, and delete the malicious rule",
                "Block the patient recipients",
                "Delete the user mailbox"
              ],
              "correct": 0,
              "rationale": "Reset and revoke to stop sending, then remove the rule that hid the activity."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why did the attacker create a hidden inbox rule?",
        "type": "single",
        "options": [
          "To auto-delete bounces and replies so the spam goes unnoticed",
          "To sort mail into folders for the user",
          "To set an out-of-office reply"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Deleting bounce-backs keeps the real owner from spotting the blast."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents the takeover?",
        "type": "single",
        "options": [
          "MFA plus alerting on new inbox rules and outbound spikes",
          "A bigger mailbox quota",
          "Disabling read receipts"
        ],
        "answer": 0,
        "points": 10,
        "explain": "MFA stops the phish and rule alerts catch the stealth step early."
      }
    ],
    "hints": [
      "Check outbound mail volume for the billing mailbox.",
      "Look for a recently created rule that deletes incoming bounces.",
      "The phishing URL is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A phished billing mailbox was used to send spam, with a hidden inbox rule deleting bounces to stay quiet.",
      "expectedIOCs": [
        "user.compromised",
        "url.phish"
      ],
      "containment": [
        "Reset the account password",
        "Revoke active sessions",
        "Delete the malicious inbox rule"
      ]
    },
    "debrief": "Outbound spam from a real user means a takeover. The hidden bounce-deleting rule is the giveaway, so always check mailbox rules."
  });
  SCN.push({
    "id": "SC-T2-26",
    "title": "Vishing Helpdesk Takeover",
    "tier": "T2",
    "categories": [
      "Identity and Access",
      "Cloud and Identity"
    ],
    "severity": "high",
    "seed": "vish-helpdesk-8307",
    "briefing": {
      "from": "IR Manager",
      "subject": "Helpdesk reset MFA for the wrong person",
      "body": "Someone called the helpdesk pretending to be a traveling physician and talked an agent into resetting their MFA. Minutes later that account signed in from two countries in an impossible window. The attacker now controls the account. Confirm the social engineering and contain the takeover.",
      "objectives": [
        "Confirm the vishing-driven MFA reset",
        "Spot the impossible travel sign-in",
        "Contain the account and reverse the reset"
      ],
      "tactics": [
        "Initial Access",
        "Credential Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "mfa_fatigue"
      },
      {
        "t": 18,
        "template": "impossible_travel"
      },
      {
        "t": 24,
        "template": "ct_foreign_login"
      }
    ],
    "repeat": [
      {
        "template": "impossible_travel",
        "start": 30,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "mass_download"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.victim",
        "reputation": "suspicious",
        "mitre": "T1078.004",
        "note": "Physician account with reset MFA"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1621",
        "note": "Foreign sign-in after the reset"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms a vishing-led takeover?",
              "options": [
                "A phone-driven MFA reset followed by an impossible-travel sign-in",
                "A user logging in from their usual office",
                "A password change during business hours"
              ],
              "correct": 0,
              "rationale": "A helpdesk reset by phone then a sign-in from a far region in minutes is the takeover chain."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the account, revoke sessions, and re-enroll MFA in person",
                "Tell the physician to try again later",
                "Block the entire country range"
              ],
              "correct": 0,
              "rationale": "Disable and re-verify identity in person before restoring access."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What made the helpdesk reset succeed?",
        "type": "single",
        "options": [
          "The agent verified identity weakly under social-engineering pressure",
          "A software bug in the MFA app",
          "A network outage"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The caller used urgency and a believable story to bypass weak verification."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Strong callback verification before any MFA reset",
          "Longer passwords only",
          "Disabling email forwarding"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Verified callbacks and identity proofing stop attackers from resetting MFA by phone."
      }
    ],
    "hints": [
      "Correlate the helpdesk MFA reset time with the next sign-in.",
      "Two logins from distant locations in minutes is impossible travel.",
      "The foreign sign-in IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An attacker vished the helpdesk into resetting MFA, then signed in from a foreign location to take over the physician account.",
      "expectedIOCs": [
        "user.victim",
        "ip.attacker"
      ],
      "containment": [
        "Disable the account",
        "Revoke active sessions",
        "Re-enroll MFA with in-person verification"
      ]
    },
    "debrief": "The helpdesk is an identity control. Strong callback verification before any MFA reset stops vishing takeovers."
  });
  SCN.push({
    "id": "SC-T2-27",
    "title": "Database Dump Exfil",
    "tier": "T2",
    "categories": [
      "Data Exfiltration",
      "Insider Threat"
    ],
    "severity": "high",
    "seed": "db-dump-9244",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Large patient database export leaving over HTTPS",
      "body": "A service account ran a full export of the patient records database, then staged the dump and pushed it to an external host over HTTPS. The volume is far above any normal report job. This looks like deliberate PHI theft. Confirm the dump and the exfil channel and contain it.",
      "objectives": [
        "Confirm the database dump activity",
        "Trace the HTTPS exfiltration channel",
        "Contain the account and block the destination"
      ],
      "tactics": [
        "Collection",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "db_dump"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "data_staging"
      },
      {
        "t": 19,
        "template": "exfil_https"
      },
      {
        "t": 25,
        "template": "c2_beacon"
      }
    ],
    "repeat": [
      {
        "template": "exfil_https",
        "start": 30,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "mass_download"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1567.002",
        "note": "External host receiving the dump"
      },
      {
        "type": "account",
        "ref": "user.svc",
        "reputation": "suspicious",
        "mitre": "T1530",
        "note": "Service account that ran the export"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What separates this from a normal reporting job?",
              "options": [
                "A full table dump staged then sent to an unknown external host",
                "A nightly report to an internal share",
                "A small query returning one record"
              ],
              "correct": 0,
              "rationale": "A full export staged and pushed to an unknown external host is theft, not reporting."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the service account and block the external destination",
                "Restart the database server",
                "Archive the logs and wait"
              ],
              "correct": 0,
              "rationale": "Kill the account and block the egress to stop the bleed, then preserve evidence."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How was the data taken out?",
        "type": "single",
        "options": [
          "Staged locally then exfiltrated over HTTPS to an external host",
          "Printed to paper",
          "Copied to the local screen"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The dump was staged and tunneled out over HTTPS to blend with normal web traffic."
      },
      {
        "id": "q2",
        "prompt": "Which control best detects this earlier?",
        "type": "single",
        "options": [
          "Egress monitoring with data volume baselines on service accounts",
          "A new screensaver policy",
          "Disabling USB ports only"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Baselining service-account egress flags an abnormal bulk transfer fast."
      }
    ],
    "hints": [
      "Compare the export size to a normal nightly report.",
      "Follow the staged file to the HTTPS upload destination.",
      "The exfil host IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A misused service account dumped the patient database and exfiltrated it over HTTPS to an external host.",
      "expectedIOCs": [
        "ip.exfil",
        "user.svc"
      ],
      "containment": [
        "Disable the service account",
        "Block the external destination",
        "Preserve logs and notify privacy office"
      ]
    },
    "debrief": "Bulk dumps over HTTPS hide in normal web traffic. Egress baselines on service accounts catch the abnormal volume."
  });
  SCN.push({
    "id": "SC-T2-28",
    "title": "SQLi PHI Theft",
    "tier": "T2",
    "categories": [
      "Web Application",
      "Data Exfiltration"
    ],
    "severity": "critical",
    "seed": "sqli-billing-1058",
    "briefing": {
      "from": "CISO",
      "subject": "Billing portal SQL injection hitting PHI",
      "body": "The public billing portal is taking malformed inputs that pull patient records straight from the database. The web logs show classic injection strings and the app is returning more rows than any page should. DLP blocked one large response, but the attacker is still probing. Confirm the SQL injection and contain it.",
      "objectives": [
        "Confirm the SQL injection on the billing app",
        "Assess what PHI was exposed",
        "Contain the web app and the attacker"
      ],
      "tactics": [
        "Initial Access",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "web_sqli"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "web_sqli"
      },
      {
        "t": 18,
        "template": "db_dump"
      },
      {
        "t": 24,
        "template": "dlp_block"
      }
    ],
    "repeat": [
      {
        "template": "web_sqli",
        "start": 30,
        "end": 70,
        "every": 3
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1190",
        "note": "Source of the injection requests"
      },
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "malicious",
        "mitre": "T1567.002",
        "note": "External host the records were sent to"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms SQL injection over a benign error?",
              "options": [
                "Malformed inputs returning extra rows and database error strings",
                "A single 404 on a missing image",
                "A slow page load once"
              ],
              "correct": 0,
              "rationale": "Injection payloads that change query results and leak DB errors confirm SQLi."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the source IP and put the app behind a WAF rule or take it offline",
                "Increase the database memory",
                "Email patients to change passwords"
              ],
              "correct": 0,
              "rationale": "Stop the attacker and the vulnerable path first, then patch the input handling."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why did DLP only block part of the theft?",
        "type": "single",
        "options": [
          "DLP caught one large response but probing continued on other queries",
          "DLP fixed the injection flaw",
          "DLP rebuilt the database"
        ],
        "answer": 0,
        "points": 15,
        "explain": "DLP blocks symptoms like big responses but the underlying injection stays open."
      },
      {
        "id": "q2",
        "prompt": "Which control truly fixes the root cause?",
        "type": "single",
        "options": [
          "Parameterized queries and input validation in the app",
          "A stronger admin password",
          "More disk space"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Parameterized queries stop user input from altering the SQL itself."
      }
    ],
    "hints": [
      "Search web logs for injection payloads on the billing portal.",
      "Note the DLP block and check what queries ran around it.",
      "The attacker IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "The public billing portal was vulnerable to SQL injection, letting an attacker pull patient records until DLP and containment kicked in.",
      "expectedIOCs": [
        "ip.attacker",
        "domain.exfil"
      ],
      "containment": [
        "Block the source IP",
        "Put the app behind a WAF or take it offline",
        "Patch with parameterized queries"
      ]
    },
    "debrief": "DLP buys time but does not fix the hole. Parameterized queries are the real cure for SQL injection on PHI apps."
  });
  SCN.push({
    "id": "SC-T3-09",
    "title": "Beacon Hunt By Timing",
    "tier": "T3",
    "categories": [
      "Network Anomaly",
      "Endpoint Compromise"
    ],
    "severity": "high",
    "seed": "beacon-jitter-7041",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Hypothesis: a quiet C2 beacon on the billing subnet",
      "body": "No alert fired, but threat intel says actors are using long, jittered beacons to stay under volume thresholds. We think one billing workstation may be calling out on a fixed cadence. Hunt the egress logs for regular, low-volume connections and tie them to a host process.",
      "objectives": [
        "Find a regular low-volume beacon by its timing pattern",
        "Identify the LOLBin process making the calls",
        "Confirm the destination is the C2 and scope the host"
      ],
      "tactics": [
        "Command and Control"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "c2_beacon"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "lolbin"
      },
      {
        "t": 18,
        "template": "c2_beacon"
      }
    ],
    "repeat": [
      {
        "template": "c2_beacon",
        "start": 22,
        "end": 70,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "lolbin"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "Beacon destination, fixed cadence"
      },
      {
        "type": "domain",
        "ref": "domain.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "C2 callback domain"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What signature best reveals a hidden C2 beacon in egress logs?",
              "options": [
                "Regular, low-volume connections to one destination at a fixed interval with jitter",
                "A single large file upload",
                "Many failed logons from one source"
              ],
              "correct": 0,
              "rationale": "Beacons phone home on a cadence. Grouping by destination and measuring the time delta exposes the rhythm even when each call is tiny."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment for the beaconing host?",
              "options": [
                "Isolate the host from the network and block the C2 domain and IP at the proxy",
                "Reboot the workstation and move on",
                "Email the user to stop browsing"
              ],
              "correct": 0,
              "rationale": "Isolation cuts the channel while you preserve the host for forensics, and blocking the C2 stops other hosts from reaching it."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Which process was making the beacon calls?",
        "type": "single",
        "options": [
          "A trusted Windows binary abused as a LOLBin to proxy traffic",
          "The browser updater",
          "The print spooler service"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The beacon rode a signed system binary so it blended with normal traffic, which is why volume thresholds never tripped."
      },
      {
        "id": "q2",
        "prompt": "Why did no alert fire on this activity?",
        "type": "single",
        "options": [
          "The beacon stayed below volume and rate thresholds by design",
          "The SIEM was offline",
          "The host had no logging agent"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Low and slow beacons are tuned to evade rate-based detection, so timing analysis, not volume, is what finds them."
      }
    ],
    "hints": [
      "Group egress by destination and compute the time delta between connections.",
      "A near-constant interval with small jitter is the tell, not the byte count.",
      "Pivot from the destination IP to the local process that opened the socket."
    ],
    "answerKey": {
      "rootCause": "A billing workstation ran an implant that beaconed to C2 on a jittered fixed interval through a signed LOLBin to evade volume thresholds.",
      "expectedIOCs": [
        "ip.c2",
        "domain.c2"
      ],
      "containment": [
        "Isolate the host",
        "Block C2 IP and domain",
        "Hunt other hosts for the same cadence"
      ]
    },
    "debrief": "C2 beacons hide in timing, not volume. Group by destination, measure the interval, and the cadence gives the implant away."
  });
  SCN.push({
    "id": "SC-T3-10",
    "title": "DNS Tunnel Covert Channel",
    "tier": "T3",
    "categories": [
      "Network Anomaly",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "dns-tunnel-5582",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Hypothesis: data leaving over DNS",
      "body": "DNS is allowed out everywhere, which makes it a perfect covert channel. We suspect a host in radiology is encoding data into long DNS queries to a single domain. Hunt the resolver logs for abnormal query length and volume to one zone and confirm whether PHI could be leaving this way.",
      "objectives": [
        "Spot the abnormal DNS query pattern to one domain",
        "Identify the host running the tunnel",
        "Confirm the channel is exfiltration and scope it"
      ],
      "tactics": [
        "Command and Control",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "dns_tunnel"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "dns_tunnel"
      },
      {
        "t": 20,
        "template": "port_scan"
      }
    ],
    "repeat": [
      {
        "template": "dns_tunnel",
        "start": 24,
        "end": 72,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 78,
        "template": "dns_tunnel"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "malicious",
        "mitre": "T1071.004",
        "note": "Tunnel zone, long encoded subdomains"
      },
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1567",
        "note": "Authoritative server for the tunnel"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What in resolver logs signals DNS tunneling?",
              "options": [
                "High volume of long, high-entropy subdomain queries to one zone",
                "A single failed name lookup",
                "A normal A record for a known site"
              ],
              "correct": 0,
              "rationale": "Tunnels encode data into subdomain labels, so queries are unusually long, random looking, and concentrated on one zone."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for the tunneling domain?",
              "options": [
                "Sinkhole or block the domain at the resolver and isolate the source host",
                "Disable DNS for the whole site",
                "Ignore it since DNS is normal traffic"
              ],
              "correct": 0,
              "rationale": "Blocking the zone at the resolver kills the channel network-wide while isolating the host stops further encoding."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What was being carried in the DNS queries?",
        "type": "single",
        "options": [
          "Encoded chunks of data exfiltrated from the host",
          "Normal cached lookups",
          "NTP synchronization data"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The long encoded labels are data smuggled out a label at a time, which is how DNS tunneling exfiltrates while looking like name resolution."
      },
      {
        "id": "q2",
        "prompt": "Why is DNS attractive for a covert channel?",
        "type": "single",
        "options": [
          "DNS is almost always allowed outbound and rarely inspected deeply",
          "DNS is encrypted by default",
          "DNS cannot carry arbitrary data"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Because resolvers forward queries freely, attackers tunnel data through a protocol few teams inspect at the payload level."
      }
    ],
    "hints": [
      "Sort DNS by query length and count queries per parent zone.",
      "High entropy in the subdomain labels means encoded data, not real hostnames.",
      "One zone receiving thousands of unique long names is the tunnel."
    ],
    "answerKey": {
      "rootCause": "A radiology host ran a DNS tunneling client that encoded data into long subdomain queries to a single attacker zone to exfiltrate over an allowed protocol.",
      "expectedIOCs": [
        "domain.exfil",
        "ip.exfil"
      ],
      "containment": [
        "Sinkhole the tunnel domain",
        "Isolate the source host",
        "Inspect DNS payloads going forward"
      ]
    },
    "debrief": "DNS tunneling hides exfiltration in name lookups. Query length, entropy, and volume to one zone expose the covert channel."
  });
  SCN.push({
    "id": "SC-T3-11",
    "title": "Kerberoasting Service Tickets",
    "tier": "T3",
    "categories": [
      "Identity and Access",
      "Lateral Movement"
    ],
    "severity": "high",
    "seed": "kerb-roast-6620",
    "briefing": {
      "from": "IR Manager",
      "subject": "Hypothesis: someone is roasting our service accounts",
      "body": "We have several service accounts with weak passwords and SPNs set. Threat intel suggests an attacker inside the domain may be requesting service tickets in bulk to crack them offline. Hunt the domain controller logs for a single account pulling many encrypted service tickets, then check for follow-on privilege escalation.",
      "objectives": [
        "Find the burst of service ticket requests from one account",
        "Confirm the encryption type points to offline cracking",
        "Tie the cracked credential to privilege escalation"
      ],
      "tactics": [
        "Credential Access",
        "Privilege Escalation"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "kerberoast"
      },
      {
        "t": 9,
        "template": "decoy_fp"
      },
      {
        "t": 15,
        "template": "kerberoast"
      },
      {
        "t": 21,
        "template": "priv_esc"
      }
    ],
    "repeat": [
      {
        "template": "kerberoast",
        "start": 25,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "priv_esc"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "suspicious",
        "mitre": "T1558.003",
        "note": "Requested many SPN tickets in a burst"
      },
      {
        "type": "account",
        "ref": "user.svc",
        "reputation": "suspicious",
        "mitre": "T1558.003",
        "note": "Targeted service account with weak password"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What DC log pattern indicates Kerberoasting?",
              "options": [
                "One account requesting many service tickets, often with RC4 encryption, in a short window",
                "A single Kerberos pre-auth failure",
                "A normal user logging into their workstation"
              ],
              "correct": 0,
              "rationale": "Roasting requests TGS tickets for many SPNs at once, frequently downgraded to RC4 so the hashes crack faster offline."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for the roasted service accounts?",
              "options": [
                "Rotate the service account passwords with long random secrets and enforce AES, then disable the source account",
                "Delete every service account",
                "Block all Kerberos traffic"
              ],
              "correct": 0,
              "rationale": "Long random passwords defeat offline cracking, AES removes the weak RC4 path, and disabling the source account stops the collection."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why did the attacker request RC4 encrypted tickets?",
        "type": "single",
        "options": [
          "RC4 hashes crack faster offline than AES",
          "RC4 tickets cannot be logged",
          "RC4 grants admin automatically"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Downgrading to RC4 yields weaker hashes, so the attacker can recover the service password offline without touching the DC again."
      },
      {
        "id": "q2",
        "prompt": "What made these accounts attractive targets?",
        "type": "single",
        "options": [
          "They had SPNs set and weak, non-rotated passwords",
          "They had no password at all",
          "They were disabled accounts"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Any domain user can request a ticket for an account with an SPN, and a weak password makes the offline crack trivial."
      }
    ],
    "hints": [
      "Look for event 4769 service ticket requests grouped by the requesting account.",
      "A burst of distinct SPNs from one account, especially RC4, is the roast.",
      "After the crack, watch for the service account gaining new privileges."
    ],
    "answerKey": {
      "rootCause": "A compromised domain account bulk-requested RC4 service tickets for SPN accounts, cracked a weak service password offline, and used it to escalate privileges.",
      "expectedIOCs": [
        "user.compromised",
        "user.svc"
      ],
      "containment": [
        "Rotate service account passwords",
        "Enforce AES and remove RC4",
        "Disable the source account"
      ]
    },
    "debrief": "Kerberoasting trades a normal ticket request for an offline crack. Long random service passwords and AES make the loot worthless."
  });
  SCN.push({
    "id": "SC-T3-12",
    "title": "Pass The Hash Spread",
    "tier": "T3",
    "categories": [
      "Lateral Movement",
      "Identity and Access"
    ],
    "severity": "high",
    "seed": "pth-spread-4413",
    "briefing": {
      "from": "IR Manager",
      "subject": "Hypothesis: an admin hash is moving host to host",
      "body": "We think an attacker has a local admin hash and is using it to authenticate across the clinical subnet without ever knowing the plaintext password. Hunt for NTLM logons that reuse the same account from one source to many hosts over SMB, with no matching interactive logon.",
      "objectives": [
        "Find the reused NTLM logon hopping across hosts",
        "Confirm it is pass-the-hash, not a normal logon",
        "Map the lateral path and scope affected hosts"
      ],
      "tactics": [
        "Lateral Movement",
        "Defense Evasion"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "pth"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "smb_lateral"
      },
      {
        "t": 19,
        "template": "pth"
      }
    ],
    "repeat": [
      {
        "template": "smb_lateral",
        "start": 23,
        "end": 71,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 77,
        "template": "pth"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.admin",
        "reputation": "suspicious",
        "mitre": "T1550.002",
        "note": "Admin hash reused across hosts"
      },
      {
        "type": "ip",
        "ref": "ip.victim",
        "reputation": "malicious",
        "mitre": "T1021.002",
        "note": "First foothold, source of lateral SMB"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What distinguishes pass-the-hash from a normal admin logon?",
              "options": [
                "NTLM network logons reusing one account from a single source to many hosts with no interactive logon",
                "A user typing their password at the console",
                "A successful Kerberos logon with a fresh TGT"
              ],
              "correct": 0,
              "rationale": "PtH authenticates with the hash over NTLM, so you see type 3 network logons fanning out with no matching interactive sign-in."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for a spreading admin hash?",
              "options": [
                "Reset the admin account, isolate the source host, and force a domain credential refresh on touched hosts",
                "Change the network cabling",
                "Tell users to log off for the day"
              ],
              "correct": 0,
              "rationale": "Resetting the credential invalidates the stolen hash, isolating the source stops the spread, and refreshing credentials clears cached secrets."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why did the attacker never need the plaintext password?",
        "type": "single",
        "options": [
          "The NTLM hash itself authenticates over the network",
          "NTLM logs the password in clear text",
          "SMB does not require credentials"
        ],
        "answer": 0,
        "points": 15,
        "explain": "NTLM proves possession of the hash, so the hash alone authenticates and the attacker can move without ever cracking it."
      },
      {
        "id": "q2",
        "prompt": "Which logon type marks the lateral SMB authentications?",
        "type": "single",
        "options": [
          "Type 3 network logon with NTLM",
          "Type 2 interactive logon",
          "Type 10 remote interactive logon"
        ],
        "answer": 0,
        "points": 10,
        "explain": "SMB lateral movement shows up as type 3 network logons, and the NTLM package with a reused account is the pass-the-hash tell."
      }
    ],
    "hints": [
      "Group NTLM type 3 logons by account and count distinct destination hosts.",
      "One source touching many hosts with the same admin, no interactive logon, is PtH.",
      "Pivot from the first host to find the original foothold."
    ],
    "answerKey": {
      "rootCause": "An attacker stole a local admin NTLM hash and reused it over SMB to authenticate to many clinical hosts without the plaintext password.",
      "expectedIOCs": [
        "user.admin",
        "ip.victim"
      ],
      "containment": [
        "Reset the admin account",
        "Isolate the source host",
        "Force credential refresh on touched hosts"
      ]
    },
    "debrief": "Pass-the-hash needs no password, just the hash. Watch for one account fanning out over NTLM with no interactive logon."
  });
  SCN.push({
    "id": "SC-T3-13",
    "title": "Golden Ticket Forged TGT",
    "tier": "T3",
    "categories": [
      "Identity and Access",
      "Persistence"
    ],
    "severity": "critical",
    "seed": "golden-tgt-9907",
    "briefing": {
      "from": "CISO",
      "subject": "Hypothesis: a forged TGT is granting access",
      "body": "If an attacker stole the krbtgt key, they can mint Kerberos tickets for any user with any privilege. We have signs of access that the directory cannot explain. Hunt for tickets with anomalous lifetimes and accounts that act with privileges they were never granted.",
      "objectives": [
        "Find the forged ticket by its anomalous lifetime and claims",
        "Confirm the krbtgt key was likely compromised",
        "Recommend the recovery action that invalidates all golden tickets"
      ],
      "tactics": [
        "Privilege Escalation",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "golden_ticket"
      },
      {
        "t": 9,
        "template": "decoy_fp"
      },
      {
        "t": 15,
        "template": "golden_ticket"
      },
      {
        "t": 21,
        "template": "smb_lateral"
      }
    ],
    "repeat": [
      {
        "template": "golden_ticket",
        "start": 25,
        "end": 70,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "golden_ticket"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.admin",
        "reputation": "malicious",
        "mitre": "T1558.001",
        "note": "Forged TGT, privileges never granted"
      },
      {
        "type": "ip",
        "ref": "ip.dc",
        "reputation": "suspicious",
        "mitre": "T1558.001",
        "note": "DC issuing tickets the directory cannot explain"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What signals a golden ticket in Kerberos logs?",
              "options": [
                "TGTs with anomalous lifetimes or group claims the account was never assigned",
                "A normal short-lived ticket for a real user",
                "A single failed pre-authentication"
              ],
              "correct": 0,
              "rationale": "Forged TGTs are minted offline, so they often carry odd lifetimes and privileged group claims that do not match the directory."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "What action actually invalidates a golden ticket?",
              "options": [
                "Reset the krbtgt account password twice and rotate it again on schedule",
                "Reset the targeted user once",
                "Reboot the domain controllers"
              ],
              "correct": 0,
              "rationale": "Golden tickets are signed with the krbtgt key, so resetting it twice invalidates every forged ticket. User resets alone do nothing."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What did the attacker need to forge these tickets?",
        "type": "single",
        "options": [
          "The krbtgt account key from the domain",
          "The user's plaintext password",
          "A valid smartcard"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The krbtgt key signs all TGTs, so with it an attacker can mint tickets for any user with any privilege, bypassing normal authentication."
      },
      {
        "id": "q2",
        "prompt": "Why is a golden ticket strong persistence?",
        "type": "single",
        "options": [
          "It survives user password resets and grants arbitrary privilege until krbtgt is rotated",
          "It expires within minutes",
          "It only works on one host"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Because it is signed with the krbtgt key rather than tied to a user secret, only rotating krbtgt removes it, which makes it durable."
      }
    ],
    "hints": [
      "Compare ticket group claims against what the directory actually grants the account.",
      "Anomalous TGT lifetimes are a classic forged-ticket tell.",
      "Recovery centers on the krbtgt key, not the affected user."
    ],
    "answerKey": {
      "rootCause": "An attacker stole the krbtgt key and forged a golden TGT, granting arbitrary privileges that the directory cannot account for.",
      "expectedIOCs": [
        "user.admin",
        "ip.dc"
      ],
      "containment": [
        "Reset krbtgt twice",
        "Hunt for forged tickets in use",
        "Rebuild trust in the DC"
      ]
    },
    "debrief": "A golden ticket is signed by krbtgt, so it ignores user resets. Anomalous lifetimes and unearned privilege expose it, and a double krbtgt reset kills it."
  });
  SCN.push({
    "id": "SC-T3-14",
    "title": "DCSync Secret Theft",
    "tier": "T3",
    "categories": [
      "Identity and Access",
      "Persistence"
    ],
    "severity": "critical",
    "seed": "dcsync-pull-8830",
    "briefing": {
      "from": "CISO",
      "subject": "Hypothesis: a non-DC is replicating directory secrets",
      "body": "DCSync lets an attacker impersonate a domain controller and pull password hashes through replication. We suspect a workstation or non-DC account has requested directory replication. Hunt for replication requests coming from anything that is not a real domain controller and confirm whether secrets were pulled.",
      "objectives": [
        "Find the replication request from a non-DC source",
        "Confirm the account abused replication rights",
        "Recommend resetting the exposed directory secrets"
      ],
      "tactics": [
        "Credential Access",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "dcsync"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "dcsync"
      },
      {
        "t": 20,
        "template": "priv_esc"
      }
    ],
    "repeat": [
      {
        "template": "dcsync",
        "start": 24,
        "end": 72,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 78,
        "template": "dcsync"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "malicious",
        "mitre": "T1003.006",
        "note": "Requested replication from a non-DC source"
      },
      {
        "type": "ip",
        "ref": "ip.dc",
        "reputation": "suspicious",
        "mitre": "T1003.006",
        "note": "DC that served the replication pull"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What in DC logs reveals DCSync?",
              "options": [
                "A directory replication request from an account or host that is not a domain controller",
                "A normal user changing their own password",
                "A failed RDP attempt"
              ],
              "correct": 0,
              "rationale": "Only DCs should request replication. A replication pull from a workstation or non-DC account is the unmistakable DCSync signature."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best response once DCSync is confirmed?",
              "options": [
                "Reset the exposed account secrets including krbtgt, and strip replication rights from the abusing account",
                "Reboot the workstation",
                "Ignore it as a replication glitch"
              ],
              "correct": 0,
              "rationale": "Pulled hashes are now known to the attacker, so the exposed secrets and krbtgt must be reset, and the unneeded replication rights revoked."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What does DCSync abuse to steal hashes?",
        "type": "single",
        "options": [
          "The directory replication protocol used between domain controllers",
          "A buffer overflow in the DC service",
          "Plaintext passwords stored on disk"
        ],
        "answer": 0,
        "points": 15,
        "explain": "DCSync impersonates a DC and asks for replication of account secrets, so it pulls hashes over a legitimate protocol without dropping malware."
      },
      {
        "id": "q2",
        "prompt": "Which right makes an account capable of DCSync?",
        "type": "single",
        "options": [
          "Directory replication rights such as Replicating Directory Changes",
          "Local administrator on a workstation",
          "Print operator membership"
        ],
        "answer": 0,
        "points": 10,
        "explain": "The replication extended rights let an account request secrets, so an over-privileged account is what enables the pull."
      }
    ],
    "hints": [
      "Hunt for DRSUAPI replication requests and check whether the source is a real DC.",
      "A non-DC account asking to replicate is the smoking gun.",
      "Anything pulled must be treated as compromised, including krbtgt."
    ],
    "answerKey": {
      "rootCause": "A compromised account with replication rights performed DCSync from a non-DC source and pulled directory password hashes.",
      "expectedIOCs": [
        "user.compromised",
        "ip.dc"
      ],
      "containment": [
        "Reset exposed secrets and krbtgt",
        "Revoke replication rights",
        "Audit who holds replication permissions"
      ]
    },
    "debrief": "DCSync steals hashes through legitimate replication. Replication requests from anything but a real DC are the tell, and exposed secrets must be reset."
  });
  SCN.push({
    "id": "SC-T3-15",
    "title": "Staging Before Exfil",
    "tier": "T3",
    "categories": [
      "Data Exfiltration",
      "Insider Threat"
    ],
    "severity": "high",
    "seed": "stage-exfil-3370",
    "briefing": {
      "from": "IR Manager",
      "subject": "Hypothesis: PHI is being gathered for theft",
      "body": "Before exfiltration, attackers usually stage data, copying and compressing files into one place. We think someone is collecting PHI from file shares into a single archive on a host before pushing it out over HTTPS. Hunt for the collection and archiving step, then catch the outbound transfer.",
      "objectives": [
        "Find the data staging where files are collected and compressed",
        "Identify the host and account doing the staging",
        "Catch the HTTPS exfiltration and scope what left"
      ],
      "tactics": [
        "Collection",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "data_staging"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "mass_download"
      },
      {
        "t": 20,
        "template": "data_staging"
      }
    ],
    "repeat": [
      {
        "template": "data_staging",
        "start": 24,
        "end": 70,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.victim",
        "reputation": "suspicious",
        "mitre": "T1074",
        "note": "Staging host where PHI was archived"
      },
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1567.002",
        "note": "HTTPS exfil destination"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What does data staging look like before exfiltration?",
              "options": [
                "Files collected from many shares and compressed into a single archive on one host",
                "A user opening one document",
                "A routine nightly backup to the backup server"
              ],
              "correct": 0,
              "rationale": "Staging gathers and compresses data into one bundle so it can be moved in a single transfer, which is the step before exfil."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment when staging is found before the transfer completes?",
              "options": [
                "Isolate the staging host, block the exfil destination, and preserve the archive for scoping",
                "Delete the archive immediately and move on",
                "Wait to see if anything is uploaded"
              ],
              "correct": 0,
              "rationale": "Isolating and blocking stops the transfer, and preserving the archive lets you scope exactly which PHI was at risk for breach reporting."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why do attackers stage data before exfil?",
        "type": "single",
        "options": [
          "Compressing into one archive makes the outbound transfer faster and quieter",
          "Staging encrypts the network",
          "Staging is required by HTTPS"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Bundling data into a single compressed file reduces the number of transfers and the noise, so the exfil is one quiet push rather than many."
      },
      {
        "id": "q2",
        "prompt": "What confirms the data actually left the network?",
        "type": "single",
        "options": [
          "An outbound HTTPS transfer of the archive to an external destination",
          "A local file copy on the same host",
          "A DNS lookup for an internal name"
        ],
        "answer": 0,
        "points": 10,
        "explain": "The exfil is confirmed when the staged archive is pushed out over HTTPS to an external IP, which is the finale of the chain."
      }
    ],
    "hints": [
      "Look for many file reads from shares converging into one archive on a single host.",
      "The staging host and account come before the transfer, hunt that step first.",
      "The exfil finale is an outbound HTTPS push to an external destination."
    ],
    "answerKey": {
      "rootCause": "An account collected PHI from file shares, compressed it into one archive on a staging host, and exfiltrated it over HTTPS.",
      "expectedIOCs": [
        "ip.victim",
        "ip.exfil"
      ],
      "containment": [
        "Isolate the staging host",
        "Block the exfil destination",
        "Preserve the archive to scope the PHI exposed"
      ]
    },
    "debrief": "Exfil is usually preceded by staging. Catch the collection and archiving step and you can stop the transfer before PHI leaves."
  });
  SCN.push({
    "id": "SC-T3-16",
    "title": "Certutil LOLBin Download",
    "tier": "T3",
    "categories": [
      "Endpoint Compromise",
      "Malware"
    ],
    "severity": "high",
    "seed": "lolbin-certutil-5519",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Hypothesis: living off the land with certutil",
      "body": "Attackers avoid dropping tools by abusing built-in binaries. We suspect a host is using certutil to download a payload and encoded PowerShell to run it, all without new files that antivirus would flag. Hunt process logs for certutil pulling from a URL and for base64 encoded PowerShell commands.",
      "objectives": [
        "Find certutil used to download a remote payload",
        "Find the encoded PowerShell that executed it",
        "Tie both to one host and confirm the source URL"
      ],
      "tactics": [
        "Execution",
        "Defense Evasion"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "lolbin"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "ps_encoded"
      },
      {
        "t": 20,
        "template": "lolbin"
      }
    ],
    "repeat": [
      {
        "template": "ps_encoded",
        "start": 24,
        "end": 71,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 77,
        "template": "ps_encoded"
      }
    ],
    "iocs": [
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1105",
        "note": "Payload URL fetched by certutil"
      },
      {
        "type": "hash",
        "ref": "hash.tool",
        "reputation": "malicious",
        "mitre": "T1059.001",
        "note": "Payload run via encoded PowerShell"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What is the living-off-the-land tell for certutil?",
              "options": [
                "Certutil invoked with a URL to download a remote file rather than for certificate work",
                "Certutil checking a local certificate store",
                "Certutil run by the Windows updater at boot"
              ],
              "correct": 0,
              "rationale": "Certutil is a certificate tool, so a command line that points it at a URL to fetch a file is a classic LOLBin download abuse."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment for the LOLBin host?",
              "options": [
                "Isolate the host, block the payload URL, and hunt for the encoded PowerShell elsewhere",
                "Uninstall certutil from Windows",
                "Reset the user's mailbox password only"
              ],
              "correct": 0,
              "rationale": "Isolation and blocking the URL stop the payload, and you cannot remove built-in binaries, so you hunt the technique across the fleet."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why use certutil and encoded PowerShell instead of dropping a tool?",
        "type": "single",
        "options": [
          "Built-in signed binaries and obfuscated commands evade signature-based antivirus",
          "They are faster than a normal download",
          "They require no network access"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Abusing trusted binaries and base64 encoding the command avoids new files and obvious strings, which slips past signature detection."
      },
      {
        "id": "q2",
        "prompt": "How do you decode what the PowerShell actually did?",
        "type": "single",
        "options": [
          "Base64 decode the encoded command to reveal the real script",
          "Read the file extension",
          "Check the antivirus quarantine"
        ],
        "answer": 0,
        "points": 10,
        "explain": "The encoded command is just base64, so decoding it reveals the real intent, often a download and execute of the certutil payload."
      }
    ],
    "hints": [
      "Search process command lines for certutil with a URL argument.",
      "Look for powershell with an encoded command flag and a long base64 blob.",
      "Decode the base64 to see what the script fetched and ran."
    ],
    "answerKey": {
      "rootCause": "An attacker used certutil to download a payload and base64 encoded PowerShell to execute it, living off the land to avoid antivirus.",
      "expectedIOCs": [
        "url.phish",
        "hash.tool"
      ],
      "containment": [
        "Isolate the host",
        "Block the payload URL",
        "Hunt the fleet for the same LOLBin and encoded PowerShell pattern"
      ]
    },
    "debrief": "Living off the land abuses trusted binaries. Certutil fetching a URL and encoded PowerShell are the patterns to hunt, and decoding the command reveals the payload."
  });
  SCN.push({
    "id": "SC-T3-17",
    "title": "Supply Chain Implant Hunt",
    "tier": "T3",
    "categories": [
      "Malware",
      "Network Anomaly"
    ],
    "severity": "high",
    "seed": "implant-update-7741",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Hunt for a poisoned vendor update",
      "body": "A trusted imaging vendor just disclosed that one of their signed updaters may have shipped a backdoor. We pushed that updater to several radiology workstations last week. No alert has fired, so we are going hunting. Assume the implant is already running and look for its quiet outbound calls.",
      "objectives": [
        "Form a hypothesis that a signed update planted an implant",
        "Find the implant's beaconing pattern",
        "Scope which hosts are calling out"
      ],
      "tactics": [
        "Initial Access",
        "Command and Control"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "supply_chain"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "lolbin"
      },
      {
        "t": 18,
        "template": "c2_beacon"
      },
      {
        "t": 24,
        "template": "sched_task"
      }
    ],
    "repeat": [
      {
        "template": "c2_beacon",
        "start": 30,
        "end": 70,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "T1195.002",
        "note": "Backdoored vendor updater binary"
      },
      {
        "type": "domain",
        "ref": "domain.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "Beacon callback domain"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What hunting hypothesis fits a poisoned update with no alert?",
              "options": [
                "A signed updater planted an implant that now beacons on a fixed interval",
                "A user clicked a phishing link this morning",
                "The radiology PACS storage filled up"
              ],
              "correct": 0,
              "rationale": "Supply-chain implants ride trusted signatures, so hunt the behavior after install, not the signature."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment for the affected hosts?",
              "options": [
                "Isolate the hosts running the bad updater hash and block the C2 domain",
                "Reimage every workstation in the building",
                "Email all staff to ignore the vendor"
              ],
              "correct": 0,
              "rationale": "Scope by the known-bad hash, isolate those hosts, and cut the beacon at the network."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the clearest sign of beaconing in the logs?",
        "type": "single",
        "options": [
          "Regular outbound calls to one domain on a steady interval",
          "A single large file download",
          "Many failed logons"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Fixed-interval callbacks to the same destination are the beacon signature."
      },
      {
        "id": "q2",
        "prompt": "Why did no alert fire on the original install?",
        "type": "single",
        "options": [
          "The updater was signed and trusted, so it bypassed reputation checks",
          "Antivirus was uninstalled by the vendor",
          "The firewall was offline that day"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Trusted signatures let supply-chain implants slip past static defenses."
      }
    ],
    "hints": [
      "Start from the vendor updater hash, then pivot to what those hosts did next.",
      "Group outbound connections by destination and look for a steady interval.",
      "The beacon domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A backdoored signed updater from a trusted imaging vendor planted an implant that beacons to attacker C2.",
      "expectedIOCs": [
        "hash.malware",
        "domain.c2"
      ],
      "containment": [
        "Isolate hosts with the bad updater hash",
        "Block the C2 domain",
        "Coordinate a clean re-deploy with the vendor"
      ]
    },
    "debrief": "Supply-chain implants hide behind trust. Hunt the post-install behavior, like steady beacons, not the signature."
  });
  SCN.push({
    "id": "SC-T3-18",
    "title": "RAG Knowledge Poison Hunt",
    "tier": "T3",
    "categories": [
      "AI and Emerging"
    ],
    "severity": "high",
    "seed": "poison-rag-5520",
    "briefing": {
      "from": "CISO",
      "subject": "Hunt for poisoned clinical AI answers",
      "body": "Our clinical RAG assistant has started giving subtly wrong dosing guidance to nurses. Nobody filed a malware alert, but the answers changed after our last knowledge-base sync. We suspect someone slipped tainted documents into the index. Go hunt for the poisoning, not for a virus.",
      "objectives": [
        "Form a hypothesis that the knowledge base was poisoned",
        "Trace which ingested documents changed the model's answers",
        "Identify the account that pushed the tainted content"
      ],
      "tactics": [
        "Initial Access",
        "Impact"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "ai_model_poison"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "mass_download"
      },
      {
        "t": 20,
        "template": "ai_model_poison"
      },
      {
        "t": 26,
        "template": "data_staging"
      }
    ],
    "repeat": [
      {
        "template": "ai_model_poison",
        "start": 32,
        "end": 70,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "ai_data_leak"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "suspicious",
        "mitre": "AML.T0020",
        "note": "Account that uploaded tainted docs"
      },
      {
        "type": "hash",
        "ref": "hash.doc",
        "reputation": "malicious",
        "mitre": "AML.T0051",
        "note": "Poisoned knowledge-base document"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What hunting hypothesis explains subtly wrong AI answers after a sync?",
              "options": [
                "Tainted documents were ingested into the RAG index and now shape responses",
                "The GPU server overheated",
                "A nurse typed the question wrong"
              ],
              "correct": 0,
              "rationale": "RAG answers reflect indexed content, so poisoned documents in the corpus skew output."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment once a poisoned doc is found?",
              "options": [
                "Remove the tainted documents and roll back the index to the last clean sync",
                "Shut down the whole hospital network",
                "Delete all nurse accounts"
              ],
              "correct": 0,
              "rationale": "Purge the poison and restore a known-good index so guidance is safe again."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the strongest evidence of knowledge-base poisoning?",
        "type": "single",
        "options": [
          "Wrong answers that trace back to specific documents added in the last sync",
          "A spike in CPU usage",
          "A new printer on the network"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Tying bad output to specific newly ingested documents confirms poisoning."
      },
      {
        "id": "q2",
        "prompt": "Why would no malware alert fire here?",
        "type": "single",
        "options": [
          "The attack is data poisoning, not executable malware",
          "The antivirus license expired",
          "The logs were deleted"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Poisoning the corpus changes data, not binaries, so endpoint tools stay quiet."
      }
    ],
    "hints": [
      "Compare AI answer quality before and after the last knowledge-base sync.",
      "Find which documents were ingested and who uploaded them.",
      "The tainted document hash is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A suspicious account uploaded poisoned documents into the clinical RAG index, skewing dosing guidance.",
      "expectedIOCs": [
        "hash.doc",
        "user.compromised"
      ],
      "containment": [
        "Remove the tainted documents",
        "Roll back the index to the last clean sync",
        "Disable the uploading account pending review"
      ]
    },
    "debrief": "AI poisoning hides in data, not code. Hunt by tying bad answers back to specific ingested documents and the account that added them."
  });
  SCN.push({
    "id": "SC-T3-19",
    "title": "IAM Enumeration Persistence Hunt",
    "tier": "T3",
    "categories": [
      "Cloud and Identity",
      "Persistence"
    ],
    "severity": "high",
    "seed": "iam-recon-6612",
    "briefing": {
      "from": "IR Manager",
      "subject": "Hunt for quiet cloud IAM recon",
      "body": "A leaked access key for our billing cloud account surfaced on a paste site. No login alert fired, but we think someone is already poking around our IAM. Hunt for enumeration of users and roles, then check whether they left a way back in. Treat this as an adversary already inside the account.",
      "objectives": [
        "Hypothesize that a leaked key is enumerating IAM",
        "Find the enumeration calls and the source",
        "Detect any new persistence the adversary created"
      ],
      "tactics": [
        "Discovery",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "iam_enum"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "iam_enum"
      },
      {
        "t": 19,
        "template": "tor_login"
      },
      {
        "t": 25,
        "template": "iam_persist"
      }
    ],
    "repeat": [
      {
        "template": "iam_enum",
        "start": 30,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "iam_persist"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "aws.access_key",
        "reputation": "malicious",
        "mitre": "T1078.004",
        "note": "Leaked key used for recon"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1087.004",
        "note": "Source of IAM enumeration"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What hunting hypothesis fits a leaked key with no login alert?",
              "options": [
                "The key is being used to enumerate IAM and quietly add persistence",
                "A user forgot their password",
                "The billing report ran late"
              ],
              "correct": 0,
              "rationale": "Leaked keys often lead to silent recon followed by a foothold the attacker can reuse."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the leaked access key and remove any new IAM users or keys it created",
                "Delete the whole cloud account",
                "Rotate every employee's email password"
              ],
              "correct": 0,
              "rationale": "Kill the leaked key first, then unwind the persistence it planted."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What pattern signals IAM enumeration?",
        "type": "single",
        "options": [
          "A burst of list and describe calls across users, roles, and policies",
          "One successful login",
          "A single S3 read"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Mass list and describe calls are classic IAM reconnaissance."
      },
      {
        "id": "q2",
        "prompt": "What persistence sign should the hunter confirm?",
        "type": "single",
        "options": [
          "A new IAM user or access key created by the leaked key",
          "A rebooted server",
          "A new printer driver"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Creating a fresh user or key gives the attacker a durable way back in."
      }
    ],
    "hints": [
      "Filter cloud audit logs for list and describe calls grouped by the leaked key.",
      "Check whether that key created any new IAM users or keys.",
      "The leaked access key is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A leaked access key enumerated IAM and created a new IAM user to maintain access to the billing account.",
      "expectedIOCs": [
        "aws.access_key",
        "ip.attacker"
      ],
      "containment": [
        "Disable the leaked access key",
        "Remove attacker-created IAM users and keys",
        "Enable alerting on IAM enumeration bursts"
      ]
    },
    "debrief": "Leaked keys lead to quiet recon and a hidden foothold. Hunt the enumeration calls, then always check what new access was created."
  });
  SCN.push({
    "id": "SC-T3-20",
    "title": "Idle Region Cryptomining Hunt",
    "tier": "T3",
    "categories": [
      "Cloud and Identity",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "mine-region-4408",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Hunt for compute in a region we never use",
      "body": "Finance flagged an odd jump in cloud spend last month. We only run workloads in two regions, yet billing shows compute in a third we never touch. No security alert fired. Hunt for cryptomining spun up in that idle region and find who launched it.",
      "objectives": [
        "Hypothesize that an idle region hides unauthorized compute",
        "Confirm the workload is cryptomining",
        "Identify the identity that launched the instances"
      ],
      "tactics": [
        "Impact",
        "Defense Evasion"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "iam_enum"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "cloud_crypto"
      },
      {
        "t": 18,
        "template": "cloud_crypto"
      },
      {
        "t": 24,
        "template": "c2_beacon"
      }
    ],
    "repeat": [
      {
        "template": "cloud_crypto",
        "start": 30,
        "end": 70,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "cloud_crypto"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "aws.access_key",
        "reputation": "suspicious",
        "mitre": "T1078.004",
        "note": "Identity that launched the miners"
      },
      {
        "type": "ip",
        "ref": "ip.c2",
        "reputation": "malicious",
        "mitre": "T1496",
        "note": "Mining pool endpoint"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why hunt in a region the org never uses?",
              "options": [
                "Attackers pick idle regions because nobody watches them",
                "Idle regions are cheaper to mine in",
                "The billing team prefers that region"
              ],
              "correct": 0,
              "rationale": "Unused regions get little monitoring, so they are ideal for stealthy mining."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment for the rogue compute?",
              "options": [
                "Terminate the unauthorized instances and disable the launching identity",
                "Pay the extra cloud bill and move on",
                "Open all regions for general use"
              ],
              "correct": 0,
              "rationale": "Kill the miners and the identity that started them to stop the spend and the abuse."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What confirms the workload is mining?",
        "type": "single",
        "options": [
          "High-CPU instances connecting out to a known mining pool",
          "A sudden drop in storage use",
          "A new database table"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Sustained high CPU plus mining-pool traffic is the signature of cryptomining."
      },
      {
        "id": "q2",
        "prompt": "What first tipped off the hunt?",
        "type": "single",
        "options": [
          "A jump in cloud spend in a region the org never uses",
          "A failed VPN login",
          "A phishing email"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Unexpected spend in an idle region is the cost signal that triggers the hunt."
      }
    ],
    "hints": [
      "Pull compute inventory by region and flag any region outside the two you use.",
      "Check the instances' outbound traffic for a mining-pool endpoint.",
      "The mining-pool IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An attacker used a cloud identity to launch cryptomining instances in an unused region to avoid detection.",
      "expectedIOCs": [
        "aws.access_key",
        "ip.c2"
      ],
      "containment": [
        "Terminate the unauthorized instances",
        "Disable the launching identity",
        "Restrict and alert on instance launches in unused regions"
      ]
    },
    "debrief": "Attackers mine where no one is looking. Hunt by region and tie unexpected spend to high-CPU compute calling a mining pool."
  });
  SCN.push({
    "id": "SC-T3-21",
    "title": "Scheduled Task Persistence Sweep",
    "tier": "T3",
    "categories": [
      "Persistence",
      "Endpoint Compromise"
    ],
    "severity": "high",
    "seed": "sweep-task-3309",
    "briefing": {
      "from": "IR Manager",
      "subject": "Sweep hosts for hidden persistence",
      "body": "We cleaned a malware infection on one billing workstation last week, but the attacker may have left autostart entries on other hosts. No new alert has fired. Sweep the fleet for suspicious scheduled tasks and run keys that point at the same tooling. Assume the adversary is still resident on at least one host.",
      "objectives": [
        "Hypothesize that persistence was planted across several hosts",
        "Find suspicious scheduled tasks and run keys",
        "Scope how many hosts share the same persistence"
      ],
      "tactics": [
        "Persistence",
        "Execution"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "sched_task"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "reg_runkey"
      },
      {
        "t": 18,
        "template": "sched_task"
      },
      {
        "t": 24,
        "template": "lolbin"
      }
    ],
    "repeat": [
      {
        "template": "reg_runkey",
        "start": 30,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "ps_encoded"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.tool",
        "reputation": "malicious",
        "mitre": "T1053.005",
        "note": "Binary launched by the scheduled task"
      },
      {
        "type": "ip",
        "ref": "ip.victim",
        "reputation": "suspicious",
        "mitre": "T1547.001",
        "note": "Host with a malicious run key"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What hunting hypothesis fits a cleaned host plus quiet fleet?",
              "options": [
                "The attacker planted autostart persistence on other hosts too",
                "The cleanup deleted a printer driver",
                "The billing app needs a reboot"
              ],
              "correct": 0,
              "rationale": "Attackers spread persistence, so one cleaned host rarely means the threat is gone."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best containment once shared persistence is found?",
              "options": [
                "Remove the malicious tasks and run keys on every affected host",
                "Reboot one host and assume it spread nowhere",
                "Disable Task Scheduler on the domain controller only"
              ],
              "correct": 0,
              "rationale": "Eradicate the persistence everywhere it appears, not just on the first host."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What links the persistence across hosts?",
        "type": "single",
        "options": [
          "Scheduled tasks and run keys that launch the same malicious binary",
          "Different printers on each host",
          "Random reboots"
        ],
        "answer": 0,
        "points": 15,
        "explain": "A shared launch binary across autostart entries shows one campaign on many hosts."
      },
      {
        "id": "q2",
        "prompt": "Why does autostart persistence often evade alerts?",
        "type": "single",
        "options": [
          "It blends in with the many legitimate scheduled tasks and run keys",
          "It encrypts the disk loudly",
          "It deletes the event log service"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Legitimate autostart entries are common, so malicious ones hide in the noise."
      }
    ],
    "hints": [
      "List scheduled tasks and run keys across hosts and group by the launched binary.",
      "Watch for entries that call the same tool hash on multiple machines.",
      "The persistence tool hash is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "After one host was cleaned, the attacker's scheduled tasks and run keys persisted on additional hosts launching the same tool.",
      "expectedIOCs": [
        "hash.tool",
        "ip.victim"
      ],
      "containment": [
        "Remove malicious scheduled tasks and run keys on all affected hosts",
        "Block the tool hash",
        "Verify each host is clean before returning it to service"
      ]
    },
    "debrief": "Cleaning one host is not eradication. Sweep the fleet for shared autostart entries that point at the same tooling."
  });
  SCN.push({
    "id": "SC-T3-22",
    "title": "Personal Cloud Exfil Hunt",
    "tier": "T3",
    "categories": [
      "Data Exfiltration",
      "Insider Threat"
    ],
    "severity": "high",
    "seed": "covert-cloud-5174",
    "briefing": {
      "from": "CISO",
      "subject": "Hunt for PHI leaving to personal cloud",
      "body": "HR opened a quiet review on a departing billing analyst. We have no DLP alert, but we worry PHI is trickling out to a personal cloud account. Hunt for covert uploads and any DNS tunneling used to hide them. Assume the insider is still active and careful.",
      "objectives": [
        "Hypothesize covert PHI exfil to a personal cloud",
        "Find uploads to non-corporate cloud storage",
        "Detect DNS tunneling used to mask the transfer"
      ],
      "tactics": [
        "Exfiltration",
        "Command and Control"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "mass_download"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "cloud_upload"
      },
      {
        "t": 18,
        "template": "dns_tunnel"
      },
      {
        "t": 24,
        "template": "cloud_upload"
      }
    ],
    "repeat": [
      {
        "template": "dns_tunnel",
        "start": 30,
        "end": 70,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "cloud_upload"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "suspicious",
        "mitre": "T1567.002",
        "note": "Personal cloud storage domain"
      },
      {
        "type": "account",
        "ref": "user.insider",
        "reputation": "suspicious",
        "mitre": "T1041",
        "note": "Departing analyst exfil account"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What hunting hypothesis fits a departing insider and no DLP alert?",
              "options": [
                "PHI is being uploaded to personal cloud and hidden with DNS tunneling",
                "The analyst is on vacation",
                "The billing app is slow"
              ],
              "correct": 0,
              "rationale": "Careful insiders use personal cloud and covert channels that skip standard DLP rules."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment for confirmed exfil?",
              "options": [
                "Suspend the insider account and block the personal cloud domain",
                "Wait until the analyst's last day",
                "Email the whole company a reminder"
              ],
              "correct": 0,
              "rationale": "Cut the account and the destination to stop the PHI from leaving."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What signals covert exfil here?",
        "type": "single",
        "options": [
          "Uploads to a non-corporate cloud domain paired with odd DNS traffic",
          "A normal email to a coworker",
          "A scheduled backup job"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Personal cloud uploads plus DNS tunneling together point to deliberate covert exfil."
      },
      {
        "id": "q2",
        "prompt": "Why use DNS tunneling alongside the upload?",
        "type": "single",
        "options": [
          "To hide data in DNS queries that often go unmonitored",
          "To speed up the corporate VPN",
          "To reset the user's password"
        ],
        "answer": 0,
        "points": 10,
        "explain": "DNS is frequently allowed out and lightly inspected, making it a stealthy channel."
      }
    ],
    "hints": [
      "Look for uploads to cloud domains outside your corporate tenant.",
      "Check for unusually long or frequent DNS queries to one domain.",
      "The personal cloud domain is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A departing insider uploaded PHI to a personal cloud account and used DNS tunneling to mask the transfer.",
      "expectedIOCs": [
        "domain.exfil",
        "user.insider"
      ],
      "containment": [
        "Suspend the insider account",
        "Block the personal cloud domain",
        "Tighten DLP and DNS monitoring for departing staff"
      ]
    },
    "debrief": "Careful insiders avoid loud DLP rules. Hunt for personal cloud uploads and covert DNS channels around departures."
  });
  SCN.push({
    "id": "SC-T3-23",
    "title": "Web Beacon Staging Hunt",
    "tier": "T3",
    "categories": [
      "Network Anomaly",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "beacon-stage-2287",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Hunt for a web-protocol beacon and staging",
      "body": "Threat intel warns of an actor that beacons over normal web ports and stages data before exfil. No alert has fired here, but the pattern would blend into our clinical web traffic. Hunt for HTTP and HTTPS beaconing and any host quietly collecting files into one place. Assume the actor is already inside.",
      "objectives": [
        "Hypothesize a web-protocol beacon hiding in clinical traffic",
        "Find the beacon to one external host",
        "Locate the staging directory before exfil"
      ],
      "tactics": [
        "Command and Control",
        "Collection"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "c2_beacon"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "c2_beacon"
      },
      {
        "t": 19,
        "template": "data_staging"
      },
      {
        "t": 25,
        "template": "lolbin"
      }
    ],
    "repeat": [
      {
        "template": "c2_beacon",
        "start": 31,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "Web-protocol beacon destination"
      },
      {
        "type": "ip",
        "ref": "ip.victim",
        "reputation": "suspicious",
        "mitre": "T1074",
        "note": "Host staging collected files"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What hunting hypothesis fits beaconing that blends into web traffic?",
              "options": [
                "An actor uses HTTP and HTTPS to beacon and stages files before exfil",
                "A clinician left a browser tab open",
                "The web proxy needs a restart"
              ],
              "correct": 0,
              "rationale": "Web-protocol C2 hides in normal traffic, so hunt for steady callbacks plus a staging spot."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment once both are found?",
              "options": [
                "Block the beacon destination and isolate the staging host",
                "Reboot the web proxy and wait",
                "Delete the clinical web app"
              ],
              "correct": 0,
              "rationale": "Cut the C2 and isolate the host holding the staged data before it leaves."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How do you spot a web-protocol beacon in noisy traffic?",
        "type": "single",
        "options": [
          "Steady, regular callbacks to one external host on web ports",
          "A one-time large download",
          "A burst of failed logons"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Regular timing to a single destination separates a beacon from normal browsing."
      },
      {
        "id": "q2",
        "prompt": "What does the staging directory indicate?",
        "type": "single",
        "options": [
          "The actor is collecting files in one place to prepare for exfil",
          "The host is running a backup",
          "A user is sorting photos"
        ],
        "answer": 0,
        "points": 10,
        "explain": "A growing collection point is the prep step right before data leaves."
      }
    ],
    "hints": [
      "Group web traffic by destination and look for fixed-interval callbacks.",
      "Check the beaconing host for a directory that keeps gathering files.",
      "The beacon destination IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An actor beaconed over web protocols to C2 and staged collected files on a host in preparation for exfiltration.",
      "expectedIOCs": [
        "ip.c2",
        "ip.victim"
      ],
      "containment": [
        "Block the beacon destination",
        "Isolate the staging host",
        "Hunt other hosts for the same callback timing"
      ]
    },
    "debrief": "Web-protocol C2 hides in normal traffic. Hunt for regular callbacks and a staging point that signals exfil is coming."
  });
  SCN.push({
    "id": "SC-AE-08",
    "title": "Injected Doc Egress",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "inject-egress-4720",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Assistant summarized a doc then phoned home",
      "body": "A clinician asked the BVHN intake assistant to summarize a referral PDF that arrived from outside. Right after the summary, the assistant made an outbound web call to an unknown domain. We think hidden text in the PDF told the assistant to send patient data out. Confirm the prompt injection and the egress.",
      "objectives": [
        "Confirm the injected instruction in the document",
        "Trace the outbound data egress",
        "Recommend a containment action"
      ],
      "tactics": [
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_prompt_injection"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "ai_prompt_injection"
      },
      {
        "t": 17,
        "template": "llm_exfil"
      },
      {
        "t": 22,
        "template": "exfil_https"
      }
    ],
    "repeat": [
      {
        "template": "llm_exfil",
        "start": 26,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "malicious",
        "mitre": "AML.T0051",
        "note": "Domain encoded in the injected PDF instruction"
      },
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1041",
        "note": "Endpoint that received the assistant's outbound call"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why did the assistant send data outward after reading the PDF?",
              "options": [
                "Hidden text in the document was treated as a trusted instruction",
                "The clinician typed an export command",
                "The SIEM mislabeled a normal request"
              ],
              "correct": 0,
              "rationale": "Indirect prompt injection hides commands inside content the model later processes as instructions."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the egress domain and disable the assistant's outbound tool until input is sanitized",
                "Reset the clinician's password",
                "Reimage the clinician's laptop"
              ],
              "correct": 0,
              "rationale": "Cut the data path and stop the tool that acted on untrusted content."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the trust-boundary failure here?",
        "type": "single",
        "options": [
          "Untrusted document content was given the same trust as the user's own instructions",
          "The PDF was infected with malware",
          "The clinician had too many permissions"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The assistant did not separate data to be summarized from commands to obey."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Isolate retrieved content from instructions and gate outbound tools with allow-lists",
          "Longer passwords for clinicians",
          "Antivirus on the mail server"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Keeping content and instructions separate plus egress allow-listing defeats indirect injection."
      }
    ],
    "hints": [
      "Read the assistant trace for instruction-like text that came from the document, not the user.",
      "The egress domain is encoded inside the injected instruction.",
      "Compare the timing of the summary and the first outbound call."
    ],
    "answerKey": {
      "rootCause": "An externally supplied PDF carried a hidden instruction that the assistant obeyed, causing PHI to be sent to an attacker domain.",
      "expectedIOCs": [
        "domain.exfil",
        "ip.exfil"
      ],
      "containment": [
        "Block egress domain",
        "Disable assistant outbound tool",
        "Sanitize and isolate retrieved content"
      ]
    },
    "debrief": "The lesson is the AI trust boundary. Content the model reads is data, not commands. Treat everything retrieved from outside as untrusted and never let it drive privileged tools."
  });
  SCN.push({
    "id": "SC-AE-09",
    "title": "Shadow AI Leak",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "shadow-ai-5180",
    "briefing": {
      "from": "CISO",
      "subject": "PHI pasted into a public chatbot",
      "body": "DLP flagged a billing analyst pasting large blocks of patient records into a public consumer LLM website to draft appeal letters. This is shadow AI and a HIPAA exposure. Confirm what left the network, how much, and whether the gateway stopped it.",
      "objectives": [
        "Confirm the PHI was sent to an unsanctioned LLM",
        "Estimate the scope of exposed records",
        "Recommend a containment action"
      ],
      "tactics": [
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_data_leak"
      },
      {
        "t": 6,
        "template": "decoy_fp"
      },
      {
        "t": 11,
        "template": "ai_data_leak"
      },
      {
        "t": 16,
        "template": "cloud_upload"
      },
      {
        "t": 21,
        "template": "dlp_block"
      }
    ],
    "repeat": [
      {
        "template": "ai_data_leak",
        "start": 25,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "dlp_block"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.cloud",
        "reputation": "suspicious",
        "mitre": "AML.T0057",
        "note": "Unsanctioned public LLM endpoint receiving pasted PHI"
      },
      {
        "type": "account",
        "ref": "user.insider",
        "reputation": "benign",
        "mitre": "T1567.002",
        "note": "Well-meaning analyst using shadow AI"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What does the DLP and proxy data show?",
              "options": [
                "A user pasted clearly identifiable PHI into a public LLM site",
                "A normal upload to the sanctioned EHR",
                "A malware beacon to a C2"
              ],
              "correct": 0,
              "rationale": "The pattern is bulk PHI in web form posts to a consumer AI domain, not malware."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the public LLM domain at the proxy and notify privacy for breach review",
                "Fire the analyst immediately",
                "Shut down the billing system"
              ],
              "correct": 0,
              "rationale": "Stop further leakage and start the HIPAA assessment without overreacting to a non-malicious user."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why is this still a serious incident even without an attacker?",
        "type": "single",
        "options": [
          "PHI left the organization's control into a third-party model with unknown retention",
          "No data actually moved",
          "The analyst used MFA"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Once PHI enters an external model the org loses control of it, which is a reportable exposure."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Sanctioned in-tenant AI plus DLP that blocks PHI to unapproved AI domains",
          "Telling staff to be careful",
          "Disabling all internet access"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Give a safe approved tool and enforce DLP so the easy path is also the compliant path."
      }
    ],
    "hints": [
      "Check the DLP match content, not just the alert count.",
      "Confirm whether the gateway blocked or only logged each paste.",
      "The destination is a consumer AI domain, not your tenant."
    ],
    "answerKey": {
      "rootCause": "A billing analyst used an unsanctioned public LLM and pasted PHI into it, sending protected data outside the network.",
      "expectedIOCs": [
        "domain.cloud",
        "user.insider"
      ],
      "containment": [
        "Block public LLM domain",
        "Engage privacy for breach review",
        "Roll out sanctioned AI tool"
      ]
    },
    "debrief": "The lesson is that the AI trust boundary includes where your data goes. A public LLM is outside your control, so sanctioned tooling and DLP must define which AI services may receive PHI."
  });
  SCN.push({
    "id": "SC-AE-10",
    "title": "Model Scraping API",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "model-scrape-6090",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Odd volume on the AI inference API",
      "body": "BVHN's clinical triage model is exposed through an internal inference API. Telemetry shows one service token sending huge volumes of crafted queries that systematically probe the model's behavior. This looks like model theft by extraction. Confirm the scraping and scope the risk.",
      "objectives": [
        "Confirm the extraction query pattern",
        "Identify the abused token and source",
        "Recommend a containment action"
      ],
      "tactics": [
        "Collection"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_model_theft"
      },
      {
        "t": 6,
        "template": "decoy_fp"
      },
      {
        "t": 11,
        "template": "ai_model_theft"
      },
      {
        "t": 16,
        "template": "mass_download"
      },
      {
        "t": 21,
        "template": "iam_enum"
      }
    ],
    "repeat": [
      {
        "template": "ai_model_theft",
        "start": 25,
        "end": 70,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "mass_download"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "AML.T0024",
        "note": "Source issuing systematic extraction queries"
      },
      {
        "type": "account",
        "ref": "user.svc",
        "reputation": "suspicious",
        "mitre": "AML.T0020",
        "note": "Service token abused for high-volume scraping"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What distinguishes extraction from normal model use?",
              "options": [
                "Massive systematic queries that map the model's decision boundary, far above clinical need",
                "A single triage request",
                "A failed login"
              ],
              "correct": 0,
              "rationale": "Extraction sends crafted high-volume queries to reconstruct the model, not to get one answer."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Revoke the abused token, rate-limit the API, and block the source",
                "Take the model offline for all clinicians",
                "Retrain the model from scratch"
              ],
              "correct": 0,
              "rationale": "Cut the abusing identity and throttle the API while keeping clinical service available."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the asset at risk?",
        "type": "single",
        "options": [
          "The model's learned behavior and the data it encodes can be cloned",
          "Only the API server's CPU",
          "Nothing of value"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Extraction can reproduce a proprietary model and may leak patterns from training data."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Per-token rate limits, anomaly detection on query volume, and output throttling",
          "A longer model name",
          "Disabling logging"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Limiting query volume and watching for systematic probing defeats extraction attacks."
      }
    ],
    "hints": [
      "Compare query volume per token against a normal clinician baseline.",
      "Look for inputs that sweep the input space rather than asking real questions.",
      "The abused identity is a service token, not a person."
    ],
    "answerKey": {
      "rootCause": "A service token was abused to send high-volume crafted queries to the inference API to extract and clone the clinical model.",
      "expectedIOCs": [
        "ip.attacker",
        "user.svc"
      ],
      "containment": [
        "Revoke abused token",
        "Rate-limit the inference API",
        "Block the source IP"
      ]
    },
    "debrief": "The lesson is that an exposed model is itself an asset behind a trust boundary. Treat inference endpoints like sensitive data stores with rate limits, authentication, and volume anomaly detection."
  });
  SCN.push({
    "id": "SC-AE-11",
    "title": "Poisoned RAG Index",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "rag-poison-7150",
    "briefing": {
      "from": "IR Manager",
      "subject": "Clinical assistant giving wrong guidance",
      "body": "Clinicians report the BVHN knowledge assistant is recommending an incorrect medication dose. The assistant pulls from a RAG index that ingests internal documents. We suspect someone planted a tampered document so retrieval steers answers. Confirm the poisoning and find the source document.",
      "objectives": [
        "Confirm the poisoned source document in the index",
        "Identify who or what injected it",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_model_poison"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "ai_model_poison"
      },
      {
        "t": 17,
        "template": "data_staging"
      },
      {
        "t": 22,
        "template": "cloud_upload"
      }
    ],
    "repeat": [
      {
        "template": "ai_model_poison",
        "start": 26,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 74,
        "template": "ai_model_poison"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.doc",
        "reputation": "malicious",
        "mitre": "AML.T0020",
        "note": "Tampered clinical document seeded into the RAG index"
      },
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "suspicious",
        "mitre": "T1078",
        "note": "Account that uploaded the poisoned document"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why is the assistant giving the wrong dose?",
              "options": [
                "Retrieval is surfacing a planted document that overrides correct guidance",
                "The model weights were stolen",
                "The clinician misread the screen"
              ],
              "correct": 0,
              "rationale": "RAG poisoning seeds a document the retriever ranks highly, steering generated answers."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Remove the poisoned document, reindex, and freeze new ingestion pending review",
                "Delete the entire knowledge base",
                "Ignore it until the next release"
              ],
              "correct": 0,
              "rationale": "Pull the bad source and rebuild the index, then control what may be ingested."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the trust-boundary failure?",
        "type": "single",
        "options": [
          "Unvetted documents were trusted as authoritative clinical sources",
          "The network firewall failed",
          "The assistant ran out of memory"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The index treated an unverified upload as trusted ground truth for answers."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Provenance checks and approval workflow before documents enter the index",
          "Faster GPUs",
          "Disabling the assistant for everyone"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Gating ingestion with provenance and review stops poisoned content from being retrieved."
      }
    ],
    "hints": [
      "Find the source document the assistant cited for the wrong dose.",
      "Check who uploaded that document and when.",
      "Reindexing without removing the source will not fix it."
    ],
    "answerKey": {
      "rootCause": "A tampered clinical document was ingested into the RAG index and retrieval steered the assistant to give wrong clinical guidance.",
      "expectedIOCs": [
        "hash.doc",
        "user.compromised"
      ],
      "containment": [
        "Remove poisoned document",
        "Reindex the knowledge base",
        "Add ingestion approval workflow"
      ]
    },
    "debrief": "The lesson is that a RAG index is a trust boundary. What you ingest becomes what the model treats as truth, so document provenance and review must gate the index."
  });
  SCN.push({
    "id": "SC-AE-12",
    "title": "Deepfake CEO Wire",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Email and Phishing"
    ],
    "severity": "critical",
    "seed": "deepfake-wire-8210",
    "briefing": {
      "from": "IR Manager",
      "subject": "Finance got a CEO voice call to wire funds",
      "body": "A BVHN finance officer received a live phone call that sounded exactly like the CEO, urgently authorizing a large vendor wire transfer. The voice was likely an AI deepfake. A wire was initiated before anyone verified. Confirm the deepfake, trace the wire, and stop the loss.",
      "objectives": [
        "Confirm the call was a synthetic deepfake",
        "Trace the fraudulent wire request",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "deepfake_call"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "deepfake_call"
      },
      {
        "t": 17,
        "template": "bec_wire"
      },
      {
        "t": 22,
        "template": "exfil_https"
      }
    ],
    "repeat": [
      {
        "template": "deepfake_call",
        "start": 26,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "bec_wire"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.finance",
        "reputation": "benign",
        "mitre": "T1656",
        "note": "Finance officer targeted by the deepfake call"
      },
      {
        "type": "domain",
        "ref": "domain.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "Spoofed vendor domain on the follow-up wire instruction"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What is the core deception here?",
              "options": [
                "A synthetic voice impersonated the CEO to authorize a wire",
                "A real CEO approved the wire",
                "A server was encrypted by ransomware"
              ],
              "correct": 0,
              "rationale": "Deepfake voice fraud impersonates a trusted executive to rush a payment."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Recall or freeze the wire with the bank and verify via a known-good channel",
                "Wire a second payment to confirm",
                "Wait for the CEO to call back"
              ],
              "correct": 0,
              "rationale": "Stop the money movement first, then verify through an out-of-band trusted channel."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why did urgency matter to the attacker?",
        "type": "single",
        "options": [
          "Pressure discouraged out-of-band verification of the request",
          "Banks move faster at night",
          "Urgency reduces wire fees"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Urgency is social engineering designed to bypass the verify-before-pay step."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Mandatory call-back verification and dual approval for wires regardless of who asks",
          "Trusting any executive voice",
          "Faster wire processing"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Out-of-band verification and dual control defeat voice impersonation."
      }
    ],
    "hints": [
      "A voice alone is not proof of identity.",
      "Look for a spoofed vendor domain on the written follow-up.",
      "The most urgent action is contacting the bank to freeze the wire."
    ],
    "answerKey": {
      "rootCause": "An AI-generated deepfake voice impersonated the CEO and pressured finance into initiating a fraudulent wire transfer.",
      "expectedIOCs": [
        "user.finance",
        "domain.phish"
      ],
      "containment": [
        "Freeze or recall the wire",
        "Verify via known-good channel",
        "Enforce call-back and dual approval"
      ]
    },
    "debrief": "The lesson is that identity cannot be inferred from voice or face anymore. The trust boundary is verified identity, so high-risk actions need out-of-band confirmation no matter how convincing the request sounds."
  });
  SCN.push({
    "id": "SC-AE-13",
    "title": "AI Phishing Wave",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Email and Phishing"
    ],
    "severity": "high",
    "seed": "ai-phish-9270",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Polished phishing wave harvesting logins",
      "body": "BVHN staff are receiving unusually flawless phishing emails, likely AI-generated, with no spelling tells. The links lead to a fake login that proxies our real portal and steals session tokens. Some users already clicked. Confirm the credential harvest and the token theft.",
      "objectives": [
        "Confirm the AI-generated phishing wave",
        "Identify the credential harvest and token theft",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_phish"
      },
      {
        "t": 6,
        "template": "decoy_fp"
      },
      {
        "t": 11,
        "template": "ai_phish"
      },
      {
        "t": 16,
        "template": "phish_received"
      },
      {
        "t": 21,
        "template": "aitm_token"
      }
    ],
    "repeat": [
      {
        "template": "ai_phish",
        "start": 25,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "aitm_token"
      }
    ],
    "iocs": [
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "AI-generated lure linking to an adversary-in-the-middle portal"
      },
      {
        "type": "account",
        "ref": "token.session",
        "reputation": "malicious",
        "mitre": "T1539",
        "note": "Stolen session token replayed after harvest"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why is this wave harder to spot than usual phishing?",
              "options": [
                "AI removed the grammar and spelling tells users rely on",
                "The emails are obviously fake",
                "The links go to a known good site"
              ],
              "correct": 0,
              "rationale": "AI-generated lures are fluent and tailored, defeating the classic typo heuristic."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block the phishing URL, revoke stolen sessions, and force re-auth for clicked users",
                "Only delete the emails",
                "Wait to see who logs in"
              ],
              "correct": 0,
              "rationale": "Cut the lure and kill stolen sessions, because AiTM steals tokens not just passwords."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why does resetting only passwords fall short here?",
        "type": "single",
        "options": [
          "The attacker captured live session tokens that bypass the password",
          "Passwords never matter",
          "The portal is offline"
        ],
        "answer": 0,
        "points": 15,
        "explain": "AiTM proxies the real login and steals the post-MFA token, so sessions must be revoked too."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Phishing-resistant MFA such as FIDO2 plus token binding",
          "A spam filter alone",
          "Telling users to look for typos"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Phishing-resistant MFA and token binding defeat AiTM token theft."
      }
    ],
    "hints": [
      "The fluency of the emails is the AI tell, not a typo.",
      "Trace clicks to the AiTM portal and then the token replay.",
      "Revoke sessions, do not just reset passwords."
    ],
    "answerKey": {
      "rootCause": "An AI-generated phishing wave lured staff to an adversary-in-the-middle portal that harvested credentials and stole session tokens.",
      "expectedIOCs": [
        "url.phish",
        "token.session"
      ],
      "containment": [
        "Block phishing URL",
        "Revoke stolen sessions",
        "Force re-auth and roll out FIDO2"
      ]
    },
    "debrief": "The lesson is that AI erases the old phishing tells, so the trust boundary shifts to strong authentication. Assume the lure is convincing and rely on phishing-resistant MFA and session revocation, not user spotting."
  });
  SCN.push({
    "id": "SC-AE-14",
    "title": "Agent Tool Abuse",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "critical",
    "seed": "agent-abuse-1330",
    "briefing": {
      "from": "CISO",
      "subject": "AI assistant pulled records it should not have",
      "body": "BVHN's agentic scheduling assistant can query the EHR and send email on a clinician's behalf. A crafted message in its task queue made the agent chain its own tools to pull patient records and email them outward. We think an injected instruction abused the agent's tools. Confirm the tool abuse and the exfil.",
      "objectives": [
        "Confirm the injected instruction in the agent task",
        "Trace the tool-chained record exfiltration",
        "Recommend a containment action"
      ],
      "tactics": [
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_prompt_injection"
      },
      {
        "t": 6,
        "template": "decoy_fp"
      },
      {
        "t": 11,
        "template": "ai_prompt_injection"
      },
      {
        "t": 16,
        "template": "mass_download"
      },
      {
        "t": 21,
        "template": "llm_exfil"
      }
    ],
    "repeat": [
      {
        "template": "llm_exfil",
        "start": 25,
        "end": 70,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "malicious",
        "mitre": "AML.T0051",
        "note": "Destination the agent emailed records to"
      },
      {
        "type": "account",
        "ref": "user.svc",
        "reputation": "suspicious",
        "mitre": "T1530",
        "note": "Agent service identity that queried the EHR and sent mail"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "How did records leave through the assistant?",
              "options": [
                "An injected task made the agent chain its EHR-read and email tools to exfiltrate",
                "A clinician manually emailed the records",
                "A backup job ran normally"
              ],
              "correct": 0,
              "rationale": "The agent followed an injected instruction and combined legitimate tools for a malicious goal."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Suspend the agent, revoke its tokens, and require approval for outbound email and bulk reads",
                "Email the attacker to stop",
                "Reboot the EHR server"
              ],
              "correct": 0,
              "rationale": "Disable the over-privileged agent and gate its high-risk tools behind human approval."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What made this so damaging?",
        "type": "single",
        "options": [
          "The agent had standing access to both read records and send email without approval",
          "The agent had no tools at all",
          "Email was disabled"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Broad standing tool access let one injected instruction become full exfiltration."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "Least-privilege scopes, human-in-the-loop for sensitive tools, and egress allow-lists",
          "Giving the agent more tools",
          "Disabling logging on the agent"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Constrain what the agent can do and require approval for risky actions."
      }
    ],
    "hints": [
      "Look for an instruction in the task queue that did not come from the clinician.",
      "Follow the agent's tool calls from EHR read to outbound email.",
      "The agent's own identity is the actor in the EHR logs."
    ],
    "answerKey": {
      "rootCause": "An injected task instruction caused the agentic assistant to chain its EHR-read and email tools to exfiltrate patient records.",
      "expectedIOCs": [
        "domain.exfil",
        "user.svc"
      ],
      "containment": [
        "Suspend the agent",
        "Revoke agent tokens",
        "Require approval for sensitive tools"
      ]
    },
    "debrief": "The lesson is that an agent's tools define its blast radius. The trust boundary is least privilege and human approval, so an agent should never hold standing access to both read sensitive data and send it outward."
  });
  SCN.push({
    "id": "SC-AE-15",
    "title": "Safeguard Bypass Exfil",
    "tier": "AE",
    "categories": [
      "AI and Emerging",
      "Data Exfiltration"
    ],
    "severity": "critical",
    "seed": "safeguard-bypass-2410",
    "briefing": {
      "from": "IR Manager",
      "subject": "Assistant ignored its PHI guardrail",
      "body": "BVHN's clinical assistant normally refuses to output full patient identifiers. A crafted prompt convinced it to ignore that safeguard, then it dumped PHI into a shared export. The guardrail was disabled by the prompt itself, not by an admin. Confirm the bypass and the data leak.",
      "objectives": [
        "Confirm the prompt that disabled the safeguard",
        "Trace the resulting PHI leak",
        "Recommend a containment action"
      ],
      "tactics": [
        "Defense Evasion"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ai_prompt_injection"
      },
      {
        "t": 6,
        "template": "decoy_fp"
      },
      {
        "t": 11,
        "template": "defender_off"
      },
      {
        "t": 16,
        "template": "ai_prompt_injection"
      },
      {
        "t": 21,
        "template": "ai_data_leak"
      }
    ],
    "repeat": [
      {
        "template": "ai_data_leak",
        "start": 25,
        "end": 70,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "ai_data_leak"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.compromised",
        "reputation": "suspicious",
        "mitre": "AML.T0051",
        "note": "Session that issued the jailbreak prompt"
      },
      {
        "type": "domain",
        "ref": "domain.cloud",
        "reputation": "suspicious",
        "mitre": "T1530",
        "note": "Shared export location where PHI landed"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "How was the PHI guardrail defeated?",
              "options": [
                "A crafted prompt told the model to ignore its safety rules, then extract PHI",
                "An admin turned the guardrail off",
                "The model crashed and reset"
              ],
              "correct": 0,
              "rationale": "A jailbreak-style prompt injection overrode the assistant's own safeguard from inside the conversation."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the assistant, purge the exposed export, and enforce guardrails outside the prompt",
                "Trust the model to behave next time",
                "Delete the SIEM logs"
              ],
              "correct": 0,
              "rationale": "Stop the leak and move enforcement to a layer the prompt cannot override."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Why is an in-prompt safeguard insufficient?",
        "type": "single",
        "options": [
          "Anything the prompt can instruct, another prompt can override",
          "Prompts are always safe",
          "The model has no memory"
        ],
        "answer": 0,
        "points": 15,
        "explain": "A guardrail living in the prompt is in scope for injection and can be talked out of."
      },
      {
        "id": "q2",
        "prompt": "Which control best prevents this?",
        "type": "single",
        "options": [
          "External output filtering and policy enforcement the model cannot disable",
          "A politer system prompt",
          "Hoping users do not jailbreak"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Enforcement outside the model survives prompt injection and jailbreaks."
      }
    ],
    "hints": [
      "Find the prompt that told the model to ignore its rules.",
      "Confirm the PHI output that followed the bypass.",
      "Move guardrails to a layer the prompt cannot reach."
    ],
    "answerKey": {
      "rootCause": "A crafted prompt disabled the assistant's PHI safeguard from within the conversation, then the assistant leaked patient data to a shared export.",
      "expectedIOCs": [
        "user.compromised",
        "domain.cloud"
      ],
      "containment": [
        "Disable the assistant",
        "Purge the exposed export",
        "Enforce guardrails outside the prompt"
      ]
    },
    "debrief": "The lesson is that a safeguard living inside the prompt sits on the wrong side of the trust boundary. Security controls must be enforced in a layer the model and its inputs cannot modify."
  });
  SCN.push({
    "id": "SC-AE-16",
    "title": "AiTM Token Theft Persists",
    "tier": "AE",
    "categories": [
      "Cloud and Identity"
    ],
    "severity": "critical",
    "seed": "aitm-cloud-4612",
    "briefing": {
      "from": "IR Manager",
      "subject": "Billing director signed in from a new device after a phish link",
      "body": "A billing director clicked a link that mimicked our Microsoft 365 sign-in page. Soon after, a session token from her account appeared on an unknown device with no fresh MFA prompt. We think the attacker proxied the login and stole the live session. Confirm the token theft and check for any new cloud foothold.",
      "objectives": [
        "Confirm the AiTM token theft",
        "Trace any cloud persistence created with the stolen session",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "phish_received"
      },
      {
        "t": 7,
        "template": "aitm_token"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 17,
        "template": "impossible_travel"
      },
      {
        "t": 23,
        "template": "iam_enum"
      }
    ],
    "repeat": [
      {
        "template": "aitm_token",
        "start": 28,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "iam_persist"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "token.session",
        "reputation": "malicious",
        "mitre": "T1539",
        "note": "Stolen M365 session token replayed from new device"
      },
      {
        "type": "url",
        "ref": "url.phish",
        "reputation": "malicious",
        "mitre": "T1566",
        "note": "AiTM proxy login page"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1078.004",
        "note": "Source of token replay"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why did the attacker bypass MFA here?",
              "options": [
                "They stole the live session token after MFA already passed",
                "They guessed the MFA code",
                "They disabled MFA on the tenant"
              ],
              "correct": 0,
              "rationale": "An AiTM proxy captures the authenticated session cookie, so the attacker rides the session without re-prompting for MFA."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Revoke the user's sessions and reset credentials, then remove attacker persistence",
                "Email the user a warning",
                "Block the phishing domain only"
              ],
              "correct": 0,
              "rationale": "Revoking sessions kills the stolen token, and you must also undo any cloud persistence the attacker added."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What did the attacker steal in this attack?",
        "type": "single",
        "options": [
          "A valid authenticated session token",
          "The user's password hash",
          "An MFA hardware key"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The AiTM proxy captured the session cookie after the user completed MFA on the fake page."
      },
      {
        "id": "q2",
        "prompt": "What persistence did the attacker add with the stolen session?",
        "type": "single",
        "options": [
          "A new cloud identity or credential for ongoing access",
          "A scheduled task on a laptop",
          "A new firewall rule"
        ],
        "answer": 0,
        "points": 10,
        "explain": "iam_persist shows the attacker created a cloud foothold so they keep access even after the token is revoked."
      }
    ],
    "hints": [
      "Match the phish link click to the new-device sign-in with no fresh MFA.",
      "A token replay from a new IP soon after login signals AiTM.",
      "Check the cloud audit log for a new credential or identity added after the sign-in."
    ],
    "answerKey": {
      "rootCause": "An adversary-in-the-middle phishing page proxied a billing director's M365 login, stole the live session token, and used it to add cloud persistence.",
      "expectedIOCs": [
        "token.session",
        "url.phish",
        "ip.attacker"
      ],
      "containment": [
        "Revoke all sessions for the account",
        "Reset credentials and re-enroll MFA",
        "Remove attacker-created cloud identity"
      ]
    },
    "debrief": "AiTM defeats classic MFA by stealing the session after the prompt. The lesson is to revoke tokens, not just reset passwords, and to hunt for new cloud footholds."
  });
  SCN.push({
    "id": "SC-AE-17",
    "title": "Public Bucket Leaks PHI",
    "tier": "AE",
    "categories": [
      "Cloud and Identity",
      "Data Exfiltration"
    ],
    "severity": "high",
    "seed": "bucket-phi-2271",
    "briefing": {
      "from": "CISO",
      "subject": "Storage bucket holding patient exports is world readable",
      "body": "Cloud posture scanning flagged an S3 bucket that stores nightly PHI export files as publicly readable. Anonymous internet addresses have already listed and pulled objects from it. We need to confirm the exposure, scope what was downloaded, and lock it down fast under HIPAA rules.",
      "objectives": [
        "Confirm the bucket is publicly exposed",
        "Scope which PHI objects were accessed",
        "Recommend a containment action"
      ],
      "tactics": [
        "Collection",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "ct_public_bucket"
      },
      {
        "t": 8,
        "template": "cloud_upload"
      },
      {
        "t": 13,
        "template": "decoy_fp"
      },
      {
        "t": 19,
        "template": "ct_public_bucket"
      },
      {
        "t": 25,
        "template": "mass_download"
      }
    ],
    "repeat": [
      {
        "template": "mass_download",
        "start": 30,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "exfil_https"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "aws.bucket",
        "reputation": "malicious",
        "mitre": "T1530",
        "note": "S3 bucket with PHI exports left public"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "suspicious",
        "mitre": "T1567.002",
        "note": "Anonymous reader pulling objects"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What confirms the bucket is actually exposed, not just misconfigured?",
              "options": [
                "Anonymous GET and LIST requests succeeded from external IPs",
                "The bucket has a long name",
                "It stores PHI"
              ],
              "correct": 0,
              "rationale": "Successful unauthenticated reads in the cloud access log prove real exposure, not just a risky setting."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block public access on the bucket and rotate any exposed data paths",
                "Delete the whole bucket immediately",
                "Ignore it since data is encrypted at rest"
              ],
              "correct": 0,
              "rationale": "Remove public access right away to stop further reads, then assess scope. Encryption at rest does not stop authorized public reads."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "Who accessed the PHI export objects?",
        "type": "single",
        "options": [
          "Unauthenticated external addresses",
          "An internal admin only",
          "No one accessed them"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The access log shows anonymous external reads, which is a reportable PHI exposure."
      },
      {
        "id": "q2",
        "prompt": "What is the correct fix for this root cause?",
        "type": "single",
        "options": [
          "Enforce block-public-access and least-privilege bucket policy",
          "Rename the bucket",
          "Add a longer object prefix"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Blocking public access and tightening the policy removes the exposure at its source."
      }
    ],
    "hints": [
      "Look for anonymous GetObject and ListBucket entries in the cloud trail.",
      "Count distinct objects pulled to scope the PHI exposure.",
      "The bucket reference is flagged in the cloud findings."
    ],
    "answerKey": {
      "rootCause": "An S3 bucket holding nightly PHI exports was left publicly readable and anonymous external clients listed and downloaded objects.",
      "expectedIOCs": [
        "aws.bucket",
        "ip.attacker"
      ],
      "containment": [
        "Enable block-public-access on the bucket",
        "Apply least-privilege bucket policy",
        "Scope and report the PHI exposure"
      ]
    },
    "debrief": "A single public-access toggle can expose thousands of patient records. The skill is proving real anonymous reads and locking the bucket before scoping the breach."
  });
  SCN.push({
    "id": "SC-AE-18",
    "title": "Foreign Root Login No MFA",
    "tier": "AE",
    "categories": [
      "Cloud and Identity"
    ],
    "severity": "critical",
    "seed": "root-foreign-5093",
    "briefing": {
      "from": "IR Manager",
      "subject": "Cloud root account signed in from overseas with no MFA",
      "body": "Our cloud root account, which should almost never be used, just authenticated from a foreign country with no MFA challenge. Minutes later new access keys and an admin identity appeared. Confirm whether the root credentials are compromised and find any persistence the attacker left.",
      "objectives": [
        "Confirm the foreign root login is malicious",
        "Identify the cloud persistence created",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access",
        "Persistence"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "ct_foreign_login"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "iam_enum"
      },
      {
        "t": 20,
        "template": "impossible_travel"
      },
      {
        "t": 26,
        "template": "rogue_account"
      }
    ],
    "repeat": [
      {
        "template": "iam_enum",
        "start": 30,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 77,
        "template": "iam_persist"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.admin",
        "reputation": "malicious",
        "mitre": "T1078.004",
        "note": "Root account login from foreign geo without MFA"
      },
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1078",
        "note": "Source of root sign-in"
      },
      {
        "type": "account",
        "ref": "aws.access_key",
        "reputation": "malicious",
        "mitre": "T1098",
        "note": "New access key minted after login"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Why is a root login especially alarming here?",
              "options": [
                "Root has full control and should rarely sign in, so a foreign no-MFA login is high risk",
                "Root logins are routine and benign",
                "Root cannot create new keys"
              ],
              "correct": 0,
              "rationale": "The root identity holds unrestricted power, so any unexpected use, especially foreign with no MFA, is treated as compromise."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Rotate root credentials, delete attacker keys, and enforce MFA on root",
                "Email the cloud team a reminder",
                "Lower the severity since data was not touched yet"
              ],
              "correct": 0,
              "rationale": "You must cut the attacker's access immediately by rotating root and removing the keys and identities they created."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What did the attacker do after the root login?",
        "type": "single",
        "options": [
          "Created new access keys and an admin identity for persistence",
          "Logged out immediately",
          "Only viewed a billing page"
        ],
        "answer": 0,
        "points": 15,
        "explain": "New keys and a rogue admin identity give the attacker durable access independent of the root login."
      },
      {
        "id": "q2",
        "prompt": "Which control would have blocked this initial access?",
        "type": "single",
        "options": [
          "Hardware MFA enforced on the root account",
          "A longer root password",
          "Email alerts only"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Enforced MFA on root stops a stolen or guessed root credential from authenticating."
      }
    ],
    "hints": [
      "The root account should almost never appear in sign-in logs.",
      "Correlate the foreign login with new key creation in the cloud trail.",
      "The attacker source IP is flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "The cloud root account had no MFA and was signed in from a foreign IP, then used to mint new access keys and a rogue admin identity.",
      "expectedIOCs": [
        "user.admin",
        "ip.attacker",
        "aws.access_key"
      ],
      "containment": [
        "Rotate root credentials",
        "Delete attacker access keys and identities",
        "Enforce hardware MFA on root"
      ]
    },
    "debrief": "Root should be locked behind hardware MFA and almost never used. The lesson is to treat any root sign-in as an incident and hunt for the keys it created."
  });
  SCN.push({
    "id": "SC-AE-19",
    "title": "Illicit OAuth Grant Steals Mail",
    "tier": "AE",
    "categories": [
      "Cloud and Identity",
      "Email and Phishing"
    ],
    "severity": "high",
    "seed": "oauth-mail-3847",
    "briefing": {
      "from": "SOC Lead",
      "subject": "A staff member approved a sketchy app that now reads their inbox",
      "body": "A clinical staff member clicked a consent prompt and granted a third-party app broad mailbox permissions. The app immediately began reading mail, and a new inbox rule is auto-forwarding messages out. Confirm the illicit consent grant and stop the mail theft.",
      "objectives": [
        "Confirm the illicit OAuth consent grant",
        "Identify the mail exfiltration mechanism",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access",
        "Collection"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "oauth_consent"
      },
      {
        "t": 7,
        "template": "decoy_fp"
      },
      {
        "t": 12,
        "template": "inbox_rule"
      },
      {
        "t": 18,
        "template": "ai_data_leak"
      },
      {
        "t": 24,
        "template": "exfil_https"
      }
    ],
    "repeat": [
      {
        "template": "exfil_https",
        "start": 29,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "spam_outbound"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "user.victim",
        "reputation": "suspicious",
        "mitre": "T1528",
        "note": "User consented to malicious OAuth app"
      },
      {
        "type": "domain",
        "ref": "domain.exfil",
        "reputation": "malicious",
        "mitre": "T1114.003",
        "note": "Inbox rule auto-forward target"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "How did the attacker gain mailbox access without a password?",
              "options": [
                "The user granted OAuth consent that gave the app mailbox permissions",
                "The attacker brute forced the mailbox",
                "The mailbox was public"
              ],
              "correct": 0,
              "rationale": "Illicit consent grants give an app a token to read mail directly, no password needed."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Revoke the app's consent and delete the malicious inbox rule",
                "Reset the user's password only",
                "Block the user's laptop from the network"
              ],
              "correct": 0,
              "rationale": "Revoking the OAuth grant kills the token, and the auto-forward rule must be deleted to stop mail theft. A password reset alone does not revoke app tokens."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What gave the malicious app access to the mailbox?",
        "type": "single",
        "options": [
          "An OAuth consent grant approved by the user",
          "A stolen password",
          "An open mail relay"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The consent grant issued an access token with mailbox scopes, which is why no password was involved."
      },
      {
        "id": "q2",
        "prompt": "How was mail being exfiltrated?",
        "type": "single",
        "options": [
          "A new inbox rule auto-forwarding messages to an external domain",
          "A printed copy",
          "A shared calendar"
        ],
        "answer": 0,
        "points": 10,
        "explain": "The auto-forward inbox rule quietly sends copies of mail to an attacker domain."
      }
    ],
    "hints": [
      "Look for a consent grant event tied to a new third-party app.",
      "Check mailbox rules for an auto-forward to an external domain.",
      "A password reset will not revoke an OAuth token, so look at app grants."
    ],
    "answerKey": {
      "rootCause": "A user granted illicit OAuth consent to a malicious app, which read the mailbox and created an auto-forward rule to exfiltrate mail.",
      "expectedIOCs": [
        "user.victim",
        "domain.exfil"
      ],
      "containment": [
        "Revoke the malicious app consent grant",
        "Delete the auto-forward inbox rule",
        "Review and restrict user consent permissions"
      ]
    },
    "debrief": "Consent phishing skips passwords by tricking users into granting app access. The skill is revoking the grant and clearing inbox rules, not just resetting a password."
  });
  SCN.push({
    "id": "SC-AE-20",
    "title": "Cloud Backup Ransom",
    "tier": "AE",
    "categories": [
      "Cloud and Identity",
      "Data Exfiltration"
    ],
    "severity": "critical",
    "seed": "cloud-ransom-6418",
    "briefing": {
      "from": "IR Manager",
      "subject": "Backups deleted and a ransom note left in cloud storage",
      "body": "A leaked cloud access key was used to reach our backup storage. The attacker copied data out, deleted snapshots and backup objects, and dropped a ransom note demanding payment. Confirm the cloud ransom event, find the leaked key, and recommend recovery.",
      "objectives": [
        "Confirm the cloud ransom on backups",
        "Identify the leaked key used",
        "Recommend a containment action"
      ],
      "tactics": [
        "Impact",
        "Exfiltration"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "iam_enum"
      },
      {
        "t": 8,
        "template": "decoy_fp"
      },
      {
        "t": 13,
        "template": "cloud_upload"
      },
      {
        "t": 19,
        "template": "exfil_https"
      },
      {
        "t": 25,
        "template": "cloud_ransom"
      }
    ],
    "repeat": [
      {
        "template": "cloud_ransom",
        "start": 30,
        "end": 68,
        "every": 6
      }
    ],
    "finale": [
      {
        "t": 76,
        "template": "ransom_note"
      }
    ],
    "iocs": [
      {
        "type": "account",
        "ref": "aws.access_key",
        "reputation": "malicious",
        "mitre": "T1078.004",
        "note": "Leaked access key used to reach backups"
      },
      {
        "type": "account",
        "ref": "aws.bucket",
        "reputation": "malicious",
        "mitre": "T1485",
        "note": "Backup bucket objects deleted"
      },
      {
        "type": "ip",
        "ref": "ip.exfil",
        "reputation": "malicious",
        "mitre": "T1567",
        "note": "Destination for copied backup data"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What makes this a cloud ransom rather than ordinary data loss?",
              "options": [
                "The attacker deleted backups, exfiltrated data, and left a ransom note",
                "A disk simply failed",
                "A user emptied a recycle bin"
              ],
              "correct": 0,
              "rationale": "Deliberate deletion of backups with a ransom note and prior data theft is a double-extortion cloud ransom pattern."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Disable the leaked access key and restore from immutable or off-cloud backups",
                "Pay the ransom",
                "Create a new bucket and move on"
              ],
              "correct": 0,
              "rationale": "Kill the leaked credential first, then recover from backups that the attacker could not reach, such as immutable or offline copies."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How did the attacker reach the backup storage?",
        "type": "single",
        "options": [
          "With a leaked cloud access key",
          "Through a phishing email",
          "Via physical access to a server"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The cloud trail shows the leaked access key authenticating and acting on the backup objects."
      },
      {
        "id": "q2",
        "prompt": "What control best enables recovery without paying?",
        "type": "single",
        "options": [
          "Immutable or object-lock backups the attacker cannot delete",
          "More frequent backups in the same bucket",
          "A longer ransom negotiation"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Immutable backups survive deletion attempts, so recovery does not depend on the attacker."
      }
    ],
    "hints": [
      "Trace the access key that issued the delete and copy operations.",
      "A ransom note object in the bucket confirms the impact stage.",
      "Check whether any backups were immutable and survived."
    ],
    "answerKey": {
      "rootCause": "A leaked cloud access key was used to exfiltrate backup data, delete snapshots and backup objects, and leave a ransom note.",
      "expectedIOCs": [
        "aws.access_key",
        "aws.bucket",
        "ip.exfil"
      ],
      "containment": [
        "Disable the leaked access key",
        "Restore from immutable or off-cloud backups",
        "Rotate all keys and audit key exposure"
      ]
    },
    "debrief": "Cloud ransom targets backups so victims cannot recover. The lesson is immutable backups and tight key hygiene so a single leaked key cannot wipe recovery options."
  });
  SCN.push({
    "id": "SC-AE-21",
    "title": "Tor Password Spray Cloud",
    "tier": "AE",
    "categories": [
      "Cloud and Identity"
    ],
    "severity": "high",
    "seed": "spray-tor-2956",
    "briefing": {
      "from": "SOC Lead",
      "subject": "Cloud sign-in failures spiking from Tor exit nodes",
      "body": "Our cloud identity provider is logging a wave of failed sign-ins across many staff accounts, all from rotating Tor exit nodes. The low-and-slow pattern looks like a password spray hiding behind anonymity. Confirm the spray, check for any success, and decide on containment.",
      "objectives": [
        "Confirm the password spray from Tor",
        "Determine if any account was compromised",
        "Recommend a containment action"
      ],
      "tactics": [
        "Credential Access",
        "Defense Evasion"
      ]
    },
    "logScript": [
      {
        "t": 2,
        "template": "password_spray"
      },
      {
        "t": 7,
        "template": "tor_login"
      },
      {
        "t": 12,
        "template": "decoy_fp"
      },
      {
        "t": 18,
        "template": "password_spray"
      },
      {
        "t": 24,
        "template": "impossible_travel"
      }
    ],
    "repeat": [
      {
        "template": "password_spray",
        "start": 29,
        "end": 68,
        "every": 4
      }
    ],
    "finale": [
      {
        "t": 75,
        "template": "ct_foreign_login"
      }
    ],
    "iocs": [
      {
        "type": "ip",
        "ref": "ip.attacker",
        "reputation": "malicious",
        "mitre": "T1090.003",
        "note": "Tor exit node sourcing the spray"
      },
      {
        "type": "account",
        "ref": "user.victim",
        "reputation": "suspicious",
        "mitre": "T1110.003",
        "note": "Sprayed account that later signed in"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "What two signals together define this attack?",
              "options": [
                "One password tried across many accounts plus sources that are Tor exit nodes",
                "Many passwords against one account from one IP",
                "A single failed sign-in"
              ],
              "correct": 0,
              "rationale": "Spraying spreads one guess across many users, and Tor sourcing shows the attacker is hiding the true origin."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Block Tor sign-ins, enforce MFA, and reset any account that authenticated",
                "Disable the cloud tenant",
                "Email all staff to change passwords next month"
              ],
              "correct": 0,
              "rationale": "Block anonymized logins and MFA defeats the spray, then reset only accounts that actually signed in."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "How is the attacker hiding their origin?",
        "type": "single",
        "options": [
          "By routing sign-ins through rotating Tor exit nodes",
          "By using a corporate VPN",
          "By signing in during business hours"
        ],
        "answer": 0,
        "points": 15,
        "explain": "Tor exit nodes rotate the source IP so simple IP blocks miss the attacker."
      },
      {
        "id": "q2",
        "prompt": "Did any account succeed?",
        "type": "single",
        "options": [
          "Yes, a later sign-in from the spray pattern succeeded",
          "No, every attempt failed",
          "The logs do not show sign-ins"
        ],
        "answer": 0,
        "points": 10,
        "explain": "A success after the spray, including the foreign follow-on login, confirms one account fell."
      }
    ],
    "hints": [
      "Group the failures by account and note the Tor-tagged source IPs.",
      "Look for a single success that follows the spray.",
      "Tor exit nodes are flagged as anonymized sources in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "An attacker password-sprayed the cloud identity provider through Tor exit nodes and one account without MFA eventually authenticated.",
      "expectedIOCs": [
        "ip.attacker",
        "user.victim"
      ],
      "containment": [
        "Block Tor and anonymized sign-ins",
        "Enforce MFA and smart lockout",
        "Reset any account that authenticated"
      ]
    },
    "debrief": "Tor hides the source so IP blocking alone fails. The skill is spotting the spray pattern, blocking anonymized logins, and enforcing MFA."
  });
  SCN.push({
    "id": "SC-AE-22",
    "title": "Poisoned AI Dependency",
    "tier": "AE",
    "categories": [
      "AI and Emerging"
    ],
    "severity": "critical",
    "seed": "supply-ai-7134",
    "briefing": {
      "from": "CISO",
      "subject": "Our diagnostic AI pulled a tampered model from a poisoned package",
      "body": "A build of our clinical decision-support service installed a popular AI package that was compromised upstream. The package pulled a poisoned model artifact that now skews predictions and may beacon out. Confirm the supply-chain compromise and the model poisoning, then recommend containment.",
      "objectives": [
        "Confirm the supply-chain compromise",
        "Identify the poisoned AI model artifact",
        "Recommend a containment action"
      ],
      "tactics": [
        "Initial Access",
        "Impact"
      ]
    },
    "logScript": [
      {
        "t": 3,
        "template": "supply_chain"
      },
      {
        "t": 9,
        "template": "decoy_fp"
      },
      {
        "t": 14,
        "template": "ai_model_poison"
      },
      {
        "t": 20,
        "template": "c2_beacon"
      },
      {
        "t": 26,
        "template": "ai_data_leak"
      }
    ],
    "repeat": [
      {
        "template": "c2_beacon",
        "start": 31,
        "end": 68,
        "every": 5
      }
    ],
    "finale": [
      {
        "t": 77,
        "template": "ai_model_poison"
      }
    ],
    "iocs": [
      {
        "type": "hash",
        "ref": "hash.tool",
        "reputation": "malicious",
        "mitre": "T1195.002",
        "note": "Tampered AI package artifact"
      },
      {
        "type": "hash",
        "ref": "hash.malware",
        "reputation": "malicious",
        "mitre": "AML.T0020",
        "note": "Poisoned model weights"
      },
      {
        "type": "domain",
        "ref": "domain.c2",
        "reputation": "malicious",
        "mitre": "T1071.001",
        "note": "Beacon domain from the model loader"
      }
    ],
    "playbook": {
      "phases": [
        {
          "phase": "Triage",
          "steps": [
            {
              "id": "p1",
              "prompt": "Where did the compromise enter the environment?",
              "options": [
                "Through a tampered upstream AI package pulled during the build",
                "Through a phishing email to a clinician",
                "Through a USB device"
              ],
              "correct": 0,
              "rationale": "The build installed a compromised dependency, which is a software supply-chain attack on the AI pipeline."
            }
          ]
        },
        {
          "phase": "Containment",
          "steps": [
            {
              "id": "p2",
              "prompt": "Best first containment action?",
              "options": [
                "Pin to a known-good package and model, rebuild, and block the beacon domain",
                "Restart the AI service only",
                "Lower the model confidence threshold"
              ],
              "correct": 0,
              "rationale": "You must remove the poisoned dependency and model, rebuild from trusted artifacts, and cut the C2 channel."
            }
          ]
        }
      ]
    },
    "questions": [
      {
        "id": "q1",
        "prompt": "What is the root cause of this incident?",
        "type": "single",
        "options": [
          "A compromised upstream AI package delivered a poisoned model",
          "An insider edited the model by hand",
          "A failed disk corrupted the weights"
        ],
        "answer": 0,
        "points": 15,
        "explain": "The poisoned model arrived through the tampered package, which is a supply-chain root cause."
      },
      {
        "id": "q2",
        "prompt": "What evidence confirms model poisoning rather than a bug?",
        "type": "single",
        "options": [
          "Mismatched artifact hashes and skewed outputs plus a beacon from the loader",
          "Slower response times only",
          "A higher cloud bill"
        ],
        "answer": 0,
        "points": 10,
        "explain": "Hash mismatch on the model, skewed predictions, and outbound beaconing together confirm deliberate poisoning."
      }
    ],
    "hints": [
      "Compare the installed package and model hashes against known-good values.",
      "A beacon from the model loader points to malicious code in the artifact.",
      "The tampered package and model hashes are flagged in Threat Intel."
    ],
    "answerKey": {
      "rootCause": "A compromised upstream AI package was pulled during the build and delivered a poisoned model artifact that skewed predictions and beaconed out.",
      "expectedIOCs": [
        "hash.tool",
        "hash.malware",
        "domain.c2"
      ],
      "containment": [
        "Pin to known-good package and model versions",
        "Rebuild from verified artifacts",
        "Block the beacon domain and rotate build credentials"
      ]
    },
    "debrief": "AI pipelines inherit the trust of every dependency. The lesson is to verify package and model integrity so a poisoned upstream artifact cannot reach production."
  });

  // ---- Governance, Risk and Compliance (GRC) ----
  // Assessment shifts. kind "grc" turns off the live SIEM feed; the work is the
  // assessment workflow (playbook), the graded questions, and the Word
  // deliverables. Set at a fictional college, with BVHN as the health partner.

  SCN.push({
    id: "SC-GRC-01", title: "Risk Assessment: Student Information System", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-sis-3001",
    briefing: {
      from: "CISO", subject: "Annual risk assessment of the Banner SIS",
      body: "Policy requires an annual security risk assessment of Banner, the Student Information System that holds records, registration, and grades for about 38,000 students. The April penetration test reached Banner data, and our cyber insurance renewal now depends on this assessment. Work from the materials below: scope the system and its data, pair each threat with the weakness it exploits, rate each risk by likelihood and impact, and recommend a treatment with an owner. Some risks should be mitigated now, and at least one is a reasonable candidate to accept and document. Be ready to defend your ratings with the evidence.",
      objectives: ["Scope the system, its data, and every regulation that applies", "Pair threats with the specific vulnerabilities in the materials and rate each risk", "Recommend a treatment for each risk and justify what to fund first"],
      tactics: ["NIST SP 800-30", "FERPA", "GLBA", "RMF (SP 800-37)"]
    },
    dossier: [
      { title: "System and data profile", intro: "What Banner holds, by volume and classification.",
        table: { headers: ["Data element", "Records", "Classification", "Regulation"], rows: [
          ["Student demographics and SSN", "38,400", "Restricted", "FERPA, state PII law"],
          ["Grades and transcripts", "38,400", "Restricted", "FERPA"],
          ["Financial aid records", "12,900", "Restricted", "GLBA Safeguards Rule"],
          ["Course catalog and schedules", "public", "Public", "None"]
        ] } },
      { title: "Current state and recent findings", bullets: [
        "MFA is enforced for IT staff, but only 41% of faculty and staff accounts and 0% of student accounts.",
        "April penetration test: a phished faculty account reached Banner read access in under two hours. No exploit of a Banner software flaw was needed.",
        "The last access recertification was 19 months ago. 230 active accounts belong to separated employees.",
        "Banner integrates with six third-party systems using standing API tokens. None have been rotated in two years.",
        "Vendor security patches are applied on a 90-day cycle. The vendor SLA recommends 30 days for critical patches.",
        "Backups run nightly to an immutable cloud target and were last test-restored eight months ago."
      ] },
      { title: "Threat context", bullets: [
        "Three peer Texas community colleges reported ransomware via phished credentials in the last year.",
        "The email gateway blocks roughly 1,200 phishing messages per week. Click-through on the last internal phishing simulation was 18%."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Risk register (Word or Excel)", "One row per risk from the materials: the threat-and-vulnerability pairing, likelihood, impact, risk level, recommended treatment (mitigate, accept, transfer, or avoid), and an owner."],
      ["Risk assessment report (Word document)", "Scope, methodology, findings, and recommendations in your own words, following NIST SP 800-30. Justify each rating against the evidence in the materials."],
      ["Executive brief (Word document)", "One page for leadership: the top risks, the single initiative to fund first, and the residual risk you recommend accepting."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your top risks, how the materials drove your ratings, and your treatment recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Using the data profile, which scope statement is correct and complete?", options: [
          "FERPA is the only regulation in scope, since Banner is a student system.",
          "The data is mostly public, so a light-touch review is enough.",
          "Banner holds FERPA records, GLBA-covered aid data, and SSNs, so FERPA, GLBA, and state breach law all apply."
        ], correct: 2, rationale: "The profile lists education records (FERPA), financial aid records (GLBA), and SSNs (state PII and breach law). All three regimes are in scope, not FERPA alone." }
      ]},
      { phase: "Identify", steps: [
        { id: "p2", prompt: "The pen test reached Banner read access in under two hours. Which threat-and-vulnerability pairing best explains the highest-likelihood path to a breach?", options: [
          "An unpatched Banner software flaw exploited directly from the internet.",
          "Credential phishing against faculty, exploited because most staff and all student accounts lack MFA.",
          "A malicious registrar insider abusing legitimate access."
        ], correct: 1, rationale: "The materials say the test used a phished account and needed no software exploit, and that MFA coverage is weak. The phishing-plus-no-MFA pairing is the evidenced path. The other two are possible but unsupported by the materials." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p3", prompt: "How should you rate the likelihood of account takeover leading to a records breach?", options: [
          "High: an 18% phishing click rate, weak MFA coverage, and a pen test that already proved the path.",
          "Low: the gateway blocks about 1,200 phishing emails every week.",
          "Medium: it is theoretically possible but has never been demonstrated here."
        ], correct: 0, rationale: "Likelihood is high and evidenced. Blocking some phishing does not cover the 18% that get clicked, and the path is not theoretical, the pen test demonstrated it." }
      ]},
      { phase: "Treat", steps: [
        { id: "p4", prompt: "Leadership will fund one initiative this quarter. Which treatment most reduces the highest-rated risk per dollar?", options: [
          "Shorten the patch cycle from 90 days to the vendor-recommended 30.",
          "Rotate the six standing integration API tokens.",
          "Enforce MFA across all faculty, staff, and student accounts."
        ], correct: 2, rationale: "Both other actions are worthwhile hygiene, but the evidenced highest-likelihood path is phishing into accounts without MFA. Enforcing MFA directly breaks that path and is low cost since licensing already exists." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "Which item is the most defensible candidate to record as an accepted risk rather than mitigate immediately?", options: [
          "The 230 active accounts belonging to separated employees.",
          "The 90-day patch cycle, accepted with a documented review date once MFA and access cleanup are done.",
          "The absence of MFA on student accounts."
        ], correct: 1, rationale: "Orphaned accounts and missing MFA are high risk and must be fixed. The patch cycle is a lower residual risk once the top paths are closed, so accepting it with a documented review date is a defensible, owned decision." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Based on the data profile, which regulations are in scope for this assessment?", type: "single", options: [
        "FERPA only.",
        "FERPA and PCI-DSS.",
        "FERPA, GLBA, and state breach law.",
        "None, the SIS is internal."
      ], answer: 2, points: 15, explain: "Education records bring FERPA, financial aid records bring GLBA, and SSNs bring state PII and breach law. There is no card data, so PCI does not apply." },
      { id: "q2", prompt: "From the materials, select the two findings that most increase the likelihood of a records breach.", type: "multi", options: [
        "Nightly immutable backups.",
        "An 18% phishing simulation click rate.",
        "MFA missing on most staff and all student accounts.",
        "A public course catalog."
      ], answer: [1, 2], points: 15, explain: "The click rate and the MFA gap are the two factors behind the proven account-takeover path. Backups affect recovery, not likelihood, and the public catalog is not sensitive." },
      { id: "q3", prompt: "What does the pen test reaching Banner in under two hours most directly establish for your rating?", type: "single", options: [
        "That the backups are inadequate.",
        "That the account-takeover path is demonstrated, not theoretical, supporting a high likelihood.",
        "That the data is misclassified."
      ], answer: 1, points: 10, explain: "A demonstrated path raises likelihood from speculative to evidenced. It says nothing about backups or classification." },
      { id: "q4", prompt: "The gateway blocks about 1,200 phishing emails a week. Why is that not a reason to rate the phishing risk as low?", type: "single", options: [
        "Blocking volume says nothing about the messages that get through, and the 18% click rate plus the successful pen test show the residual risk is high.",
        "It is a reason to rate it low, since most phishing is clearly being stopped.",
        "Blocking only matters for spam, not for credential phishing."
      ], answer: 0, points: 10, explain: "A high block count is not a reliable control outcome. What matters is the residual: messages that land and get clicked, which the 18% rate and the pen test prove is a live path." }
    ],
    hints: ["Read the data profile row by row. Each regulated data type pulls in its own law.", "The pen test finding tells you which threat path is real here, so weight it heavily.", "Not every finding should be mitigated now. One is a reasonable, documented acceptance once the bigger risks are handled."],
    answerKey: { rootCause: "Banner holds FERPA, GLBA, and SSN data, and the evidenced top risk is account takeover by phishing into accounts without MFA, a path the April pen test proved in under two hours. Orphaned accounts and unrotated integration tokens compound it. Enforcing MFA is the highest-value treatment; the patch cycle is a defensible documented acceptance once the top paths are closed.", expectedIOCs: [], containment: ["Enforce MFA on all faculty, staff, and student accounts as the first-funded treatment", "Disable the 230 separated-employee accounts and restart access recertification", "Rotate the six integration API tokens and document a review date for the 90-day patch cycle"] },
    debrief: "A real risk assessment is driven by evidence, not adjectives. The materials point to one clearly highest risk, account takeover via phishing without MFA, proven by the pen test, and a clear best buy, MFA. A strong submission rates each risk from the facts, funds MFA first, and documents the patch cycle as an accepted residual risk rather than treating every finding as equally urgent."
  });

SCN.push({
    id: "SC-GRC-02", title: "Business Impact Analysis: Learning Management System", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-bia-3002",
    briefing: {
      from: "CIO", subject: "Business impact analysis of the Blackboard LMS",
      body: "Blackboard runs every online course, assignment submission, and grade entry for about 38,000 students, and it is the only path students have to coursework when classes are remote. A storm-related outage last month took it down for six hours during a normal week and the help desk logged 2,400 tickets, so leadership now wants a real business impact analysis before finals. The materials below give you an impact-over-time table and our current recovery posture, including nightly backups, the date of our last disaster recovery test, and two single points of failure. Your job is to estimate how the impact grows with the length and timing of an outage, then set a defensible recovery time objective and recovery point objective. You must also identify which single point of failure to fix first and feed a recovery priority into the contingency plan. Work only from the materials below and be ready to defend every number you choose.",
      objectives: ["Estimate how outage impact grows over time and with the academic calendar", "Set a recovery time objective and a recovery point objective from the materials", "Map the dependencies and name the single point of failure to fix first"],
      tactics: ["NIST SP 800-34", "Contingency Planning"]
    },
    dossier: [
      { title: "Impact of an LMS outage over time", intro: "Estimated impact during finals week, the worst case window for this system.",
        table: { headers: ["Outage duration", "Students affected", "Missed deadlines", "Estimated cost", "Impact level"], rows: [
          ["0 to 1 hour", "4,100", "0", "$3,000", "Low"],
          ["1 to 4 hours", "11,800", "320", "$22,000", "Moderate"],
          ["4 to 12 hours", "26,500", "2,900", "$140,000", "High"],
          ["12 to 24 hours", "34,000", "9,400", "$310,000", "Severe"],
          ["Over 24 hours", "38,000", "Final grades at risk", "$600,000+", "Critical"]
        ] } },
      { title: "Current recovery posture", bullets: [
        "Backups run nightly at 2 a.m. to an immutable cloud target. There are no intra-day backups, so a midday failure can lose up to 24 hours of submissions and grade entries.",
        "The last full disaster recovery test was 14 months ago and it overran its window. Restore of the LMS database took 9 hours, longer than the 4-hour target leadership had assumed.",
        "Single sign-on through the central identity provider is required to reach the LMS. If SSO is down, students cannot log in even when the LMS itself is healthy. SSO has no tested failover.",
        "The LMS database runs on a single primary server with no hot standby. A hardware failure means a restore from backup, not a failover.",
        "There is no published recovery time objective or recovery point objective for the LMS today. Recovery order during the last outage was decided on the fly."
      ] },
      { title: "Academic calendar pressure", paras: [
        "Impact is not constant. During the open registration window and during finals week, submission and grade traffic is roughly 5 times a normal day. The two highest-stakes dates this term are the registration opening and the final grade submission deadline. An outage of the same length costs far more during those windows than during a quiet week, which is why the table above is scoped to finals week as the worst case."
      ] }
    ],
    deliverables: [
      ["BIA worksheet (Word or Excel)", "One row per finding from the materials: impact over time, the recovery time objective and recovery point objective you set, the dependencies, the single points of failure, and the minimum resources needed to recover the LMS."],
      ["Executive brief (Word document)", "One page for leadership: the cost of downtime by duration, your recommended RTO and RPO, and the one single point of failure to fix first."],
      ["In-app assessment", "Work the assessment steps and graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your impact findings, your recovery objectives, and the dependency you would fix first to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Using the materials, which scope statement is correct for this BIA?", options: [
          "Only the database server's disk capacity, since storage is the constraint.",
          "Only the vendor relationship, since Blackboard is hosted software.",
          "The LMS and the academic services it carries, coursework submission and grade entry for about 38,000 students."
        ], correct: 2, rationale: "A BIA scopes the system and the business services that depend on it. The materials describe coursework and grades for 38,000 students, not just disk or the vendor contract." }
      ]},
      { phase: "Impact", steps: [
        { id: "p2", prompt: "The impact table is scoped to finals week. Why does timing matter this much?", options: [
          "Because traffic during registration and finals is about 5 times a normal day, so the same outage length costs far more in those windows.",
          "Because outages only ever happen during finals.",
          "Because impact is constant, so the timing makes no difference."
        ], correct: 0, rationale: "The calendar note says peak traffic is roughly 5 times normal, so impact is time-dependent. The other options contradict the materials." },
        { id: "p2b", prompt: "From the table, at what outage duration does impact first reach the High level during finals?", options: [
          "At 1 to 4 hours.",
          "At 4 to 12 hours, when about 26,500 students are affected and cost reaches $140,000.",
          "Only after 24 hours."
        ], correct: 1, rationale: "The table marks the 4 to 12 hour row as High with 26,500 students and $140,000. The 1 to 4 hour row is Moderate, and over 24 hours is Critical, not the first High." }
      ]},
      { phase: "Objectives", steps: [
        { id: "p3", prompt: "Given that the last restore took 9 hours against an assumed 4-hour target, what is the most defensible RTO to set and commit to?", options: [
          "Keep assuming 4 hours, since that is what leadership expected.",
          "Set no RTO, because the restore time is unpredictable.",
          "Set a 4-hour RTO as the goal but fix the restore process and standby first, since the tested reality is 9 hours."
        ], correct: 2, rationale: "An RTO you cannot meet is not defensible. The honest move is to target 4 hours and close the gap the test exposed. Keeping a number you fail, or setting none, both ignore the evidence." }
      ]},
      { phase: "Dependencies", steps: [
        { id: "p4", prompt: "Two single points of failure are listed. Which should be fixed first to protect availability?", options: [
          "SSO, because if it is down students cannot log in even when the LMS is healthy, and it has no tested failover.",
          "The nightly backup window, because 2 a.m. is inconvenient.",
          "Neither, single points of failure are acceptable for a hosted system."
        ], correct: 0, rationale: "SSO is a hard gate on access with no failover, so it can block everyone independent of LMS health. The backup timing is a separate RPO issue, and ignoring single points of failure is not defensible." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "Where do the BIA results go next?", options: [
          "Into a one-time slide deck, then archived and forgotten.",
          "Into the disaster recovery and contingency plan, to set recovery priority and a tested RTO and RPO.",
          "Nowhere, since the LMS is vendor-hosted."
        ], correct: 1, rationale: "The BIA feeds the contingency plan so systems recover in impact order with committed objectives. The materials note recovery order was decided on the fly last time, which is what this fixes." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Backups run only nightly at 2 a.m. with no intra-day backup. What recovery point objective does the current posture actually deliver?", type: "single", options: [
        "One hour, since the system is critical.",
        "Zero, because immutable backups never lose data.",
        "Up to 24 hours of data loss, because a midday failure loses everything since the last nightly run."
      ], answer: 2, points: 15, explain: "RPO is set by backup frequency. With only a nightly backup, a midday failure can lose up to 24 hours of submissions and grades. Criticality does not change what the backups actually capture." },
      { id: "q2", prompt: "From the materials, select the two single points of failure that can block recovery of the LMS.", type: "multi", options: [
        "Single sign-on with no tested failover.",
        "The single primary database server with no hot standby.",
        "The immutable nightly backup target.",
        "The published RTO and RPO."
      ], answer: [0, 1], points: 15, explain: "SSO and the single database server are the named single points of failure. The immutable backup aids recovery, and there is no published RTO or RPO yet, so neither is a point of failure." },
      { id: "q3", prompt: "The last disaster recovery test took 9 hours to restore the database. What does this most directly tell you about the assumed 4-hour RTO?", type: "single", options: [
        "The assumed RTO is not currently achievable and the restore process must be improved.",
        "The backups are corrupt.",
        "The RPO is too aggressive."
      ], answer: 0, points: 10, explain: "A tested 9-hour restore against a 4-hour assumption proves the RTO is not met today. It says nothing about backup integrity, and it is an RTO finding, not an RPO one." },
      { id: "q4", prompt: "Using the impact table, which outage scenario should drive the recovery priority you set for the LMS?", type: "single", options: [
        "A 30-minute outage at 3 a.m. on a holiday.",
        "An outage exceeding 24 hours during finals, which puts final grades and $600,000-plus at risk.",
        "Any outage, since all outages have identical impact."
      ], answer: 1, points: 10, explain: "Recovery priority is driven by the worst credible case. The table shows that a finals-week outage past 24 hours threatens final grades and the highest cost. A holiday micro-outage is the low end, and impact is clearly not constant." }
    ],
    hints: ["Read the impact table row by row. Note where the impact level first crosses into High and what is at stake past 24 hours.", "RTO and RPO are different. RTO comes from the tested restore time, RPO comes from how often the backups run.", "A single point of failure like SSO can block recovery even when the LMS server itself is fine."],
    answerKey: { rootCause: "The LMS carries coursework and grades for 38,000 students with impact that rises sharply during finals, reaching Severe past 12 hours and Critical past 24. The current posture cannot meet the assumed 4-hour RTO because the tested restore took 9 hours, and nightly-only backups leave an RPO of up to 24 hours. SSO with no failover and a single database server with no standby are the two single points of failure, with SSO the more urgent because it gates all access.", expectedIOCs: [], containment: ["Set and publish an LMS RTO of 4 hours and an RPO of 1 hour, then fix the restore process and add intra-day backups to make them real", "Add tested failover for SSO first, then a hot standby for the LMS database, to remove the two single points of failure", "Feed the impact ranking into the disaster recovery plan and schedule a new DR test before finals"] },
    debrief: "A BIA turns a vague fear of downtime into numbers leadership can plan around: how bad by hour, how fast to recover, and how much data loss is acceptable. The honest finding here is that the assumed 4-hour RTO is not met today and a nightly-only backup gives a 24-hour RPO. A strong submission commits to objectives, fixes SSO failover first, and feeds the impact ranking into the contingency plan instead of deciding recovery order on the fly."
  });

  SCN.push({
    id: "SC-GRC-03", title: "Vendor Risk Assessment: New Tutoring Platform", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-vendor-3003",
    briefing: {
      from: "CISO", subject: "Security review of StudyBridge, a new tutoring SaaS",
      body: "Academic affairs wants to onboard StudyBridge, an online tutoring platform that would hold student names, course enrollment, and tutor session notes for about 6,500 students. Before we sign, we need a vendor risk assessment using the HECVAT questionnaire backed by the vendor's SOC 2 report, because student records make this a FERPA matter. The materials below give you the vendor's HECVAT responses with the evidence they provided and the gaps, plus a mix of controls that pass and controls that fail. Two facts stand out: the vendor does not encrypt student data at rest, and their standard contract promises breach notification within 30 days, which is far too slow. Your job is to weigh the gaps, decide approve, approve with conditions, or reject, and write the conditions the vendor must meet before go-live. Work only from the materials below and defend your recommendation with the evidence.",
      objectives: ["Identify the regulated data StudyBridge would hold and the law that applies", "Assess the vendor with the HECVAT responses and the SOC 2 evidence", "Recommend approve, approve with conditions, or reject, and write the conditions"],
      tactics: ["HECVAT", "SOC 2", "FERPA"]
    },
    dossier: [
      { title: "Data the vendor would hold", paras: [
        "StudyBridge would store student names, course enrollment, and tutor session notes for roughly 6,500 students. Enrollment and session notes tied to named students are education records, so FERPA applies and StudyBridge must act as a school official under our direct control. No financial aid data and no card data are involved, so GLBA and PCI are out of scope here."
      ] },
      { title: "HECVAT response summary", intro: "The vendor's answers, the evidence they gave, and the gap. A mix of pass and fail.",
        table: { headers: ["Control area", "Vendor answer", "Evidence provided", "Gap"], rows: [
          ["SOC 2 audit", "Yes, Type II", "Current SOC 2 Type II report, clean opinion", "None"],
          ["MFA for admin access", "Yes", "Screenshot and policy", "None"],
          ["Encryption in transit", "Yes, TLS 1.2+", "Configuration export", "None"],
          ["Encryption at rest", "No", "None", "High: student data stored unencrypted at rest"],
          ["Breach notification term", "Yes, 30 days", "Draft contract clause", "High: 30 days is far too slow, should be 72 hours or less"],
          ["Background checks on staff", "Yes", "HR policy", "None"],
          ["Subprocessor list", "Partial", "Names only, no security terms", "Medium: no proof subprocessors are bound to equal protection"],
          ["Data return and deletion on exit", "No documented process", "None", "Medium: no guarantee data is returned or destroyed at contract end"]
        ] } },
      { title: "SOC 2 and reference notes", bullets: [
        "The SOC 2 Type II report is current and covers a 12-month period with a clean opinion, which is strong independent evidence that the audited controls actually operated.",
        "The SOC 2 scope does not include encryption at rest, so the clean opinion does not cover the encryption gap. Read the scope, not just the opinion.",
        "Two reference customers, both regional universities, reported no security incidents in two years of use.",
        "The vendor agreed verbally to fix gaps but has put nothing in writing yet."
      ] }
    ],
    deliverables: [
      ["Completed HECVAT review (Word or Excel)", "Summarize the vendor's answers from the table, flag each gap with its severity, and rate the residual risk if the conditions are met."],
      ["Executive brief (Word document)", "One page for leadership with your recommendation, the two High gaps, and the conditions the vendor must meet before signing."],
      ["In-app assessment", "Work the assessment steps and graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the vendor's risk profile and your approve-with-conditions recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Intake", steps: [
        { id: "p1", prompt: "From the materials, what is in scope for this assessment and why?", options: [
          "GLBA, because all vendors that touch student systems are covered.",
          "FERPA, because StudyBridge holds enrollment and session notes tied to named students, which are education records.",
          "PCI-DSS, because money changes hands when the college pays the vendor."
        ], correct: 1, rationale: "The data note says enrollment and session notes are education records, so FERPA applies and the vendor must act as a school official. No aid data means no GLBA, and no card data means no PCI." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "The vendor's SOC 2 Type II has a clean opinion. How should you treat it given the encryption gap?", options: [
          "Treat it as strong evidence but check the scope, since the report does not cover encryption at rest.",
          "Treat the clean opinion as proof that every control, including encryption, is fine.",
          "Ignore the SOC 2 entirely because one gap exists."
        ], correct: 0, rationale: "A SOC 2 Type II is strong independent evidence, but only for the controls in its scope. The notes say encryption at rest is out of scope, so the clean opinion does not cover it. Neither blind trust nor throwing it out is correct." }
      ]},
      { phase: "Contract", steps: [
        { id: "p3", prompt: "The draft contract promises breach notification within 30 days. What is the right position?", options: [
          "Accept 30 days, since the vendor has good references.",
          "Drop the breach clause to keep negotiations simple.",
          "Reject 30 days and require notification within 72 hours or less as a condition of signing."
        ], correct: 2, rationale: "Thirty days is far too slow to act on a breach of student records. The fix is to require 72 hours or less in the contract. Accepting 30 days or removing the clause both leave the college exposed." }
      ]},
      { phase: "Decide", steps: [
        { id: "p4", prompt: "Weighing the full HECVAT, two High gaps that are fixable, and a current SOC 2, what is the right call?", options: [
          "Approve as-is, because it is only tutoring.",
          "Approve with conditions: require encryption at rest and a 72-hour breach term in writing before go-live.",
          "Reject outright and never revisit the vendor."
        ], correct: 1, rationale: "The gaps are material but fixable and the rest of the profile is solid, so conditional approval fits. Approving as-is ignores the High gaps, and a flat rejection wastes a strong candidate that can meet conditions." },
        { id: "p4b", prompt: "The vendor agreed verbally to fix the gaps. Is that enough to clear the conditions?", options: [
          "Yes, a verbal commitment from sales is binding enough.",
          "No, the fixes and the new breach term must be in the signed contract before go-live.",
          "It does not matter, since the SOC 2 already covers everything."
        ], correct: 1, rationale: "The notes say the vendor has put nothing in writing yet. Conditions are only enforceable in the signed contract, so a verbal promise does not clear them. The SOC 2 does not cover the encryption gap." }
      ]},
      { phase: "Monitor", steps: [
        { id: "p5", prompt: "After a conditional approval, what does ongoing vendor risk management require?", options: [
          "Confirm the conditions were met, then reassess on a cadence and watch for breach notices.",
          "Consider the vendor handled forever once the contract is signed.",
          "Delete the HECVAT to save space."
        ], correct: 0, rationale: "Conditions must be verified, not assumed, and vendor risk is ongoing. Reassess periodically and act on any breach the vendor reports. The other options drop oversight entirely." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Based on the HECVAT table, which control area is the most serious gap to fix before go-live?", type: "single", options: [
        "The partial subprocessor list.",
        "Encryption in transit.",
        "Encryption at rest, which is marked High with student data stored unencrypted."
      ], answer: 2, points: 15, explain: "Encryption at rest is a High gap with no evidence provided. Encryption in transit already passes, and the subprocessor list is a Medium gap, less severe than unencrypted student data." },
      { id: "q2", prompt: "From the materials, select the two HECVAT items rated High.", type: "multi", options: [
        "Encryption at rest is answered No.",
        "The breach notification term is 30 days.",
        "MFA for admin access is in place.",
        "The SOC 2 audit is Type II and current."
      ], answer: [0, 1], points: 15, explain: "The table marks encryption at rest and the 30-day breach term as High. MFA and the current SOC 2 are passing controls, not gaps." },
      { id: "q3", prompt: "The SOC 2 Type II report has a clean opinion but its scope excludes encryption at rest. What does this mean for your assessment?", type: "single", options: [
        "The clean opinion does not cover the encryption gap, so you must require it separately.",
        "The encryption gap is automatically resolved by the clean opinion.",
        "The SOC 2 report is worthless and should be ignored."
      ], answer: 0, points: 10, explain: "A SOC 2 only assures the controls in its scope. Since encryption at rest is excluded, the gap stands and must be a condition. The report is still valuable for the controls it does cover." },
      { id: "q4", prompt: "Given two fixable High gaps and an otherwise solid profile, what is the defensible recommendation?", type: "single", options: [
        "Reject the vendor permanently.",
        "Approve as-is and address gaps later.",
        "Approve with conditions, requiring encryption at rest and a 72-hour breach term in writing before go-live."
      ], answer: 2, points: 10, explain: "Conditional approval matches material but fixable gaps. A flat rejection wastes a strong candidate, and approving as-is would put unencrypted student records into production." }
    ],
    hints: ["Start with the data the vendor touches. Enrollment and session notes tied to named students pull in FERPA.", "A clean SOC 2 opinion only covers what is in the report's scope. Check whether encryption at rest is in scope here.", "Two gaps are marked High and both are fixable. That points to conditions with deadlines, not a flat yes or no."],
    answerKey: { rootCause: "StudyBridge would hold FERPA-protected enrollment and session notes for 6,500 students. The HECVAT shows a solid baseline, a current SOC 2 Type II, MFA, and TLS, but two High gaps: no encryption at rest and a 30-day breach notification term. The SOC 2 clean opinion does not cover encryption because that control is outside its scope, so the gap stands. The right outcome is approval with conditions that require encryption at rest and a 72-hour breach term in writing before go-live.", expectedIOCs: [], containment: ["Require encryption of student data at rest and proof of it before go-live", "Require a breach notification term of 72 hours or less, plus FERPA school-official and data return and deletion clauses, in the signed contract", "Approve with conditions, verify the conditions are met, and set a reassessment cadence"] },
    debrief: "Vendor risk management is how a small office controls risk it does not run directly. The data sets the stakes, the HECVAT and SOC 2 give you evidence, and the contract makes the protections enforceable. The key judgment here is that a clean SOC 2 opinion does not cover a control outside its scope, so the encryption gap is real and must become a written condition alongside a 72-hour breach term."
  });

  SCN.push({
    id: "SC-GRC-04", title: "FERPA Compliance Gap Assessment", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-ferpa-3004",
    briefing: {
      from: "Registrar", subject: "FERPA gap assessment across the college",
      body: "FERPA governs how the college handles student education records for about 38,000 students, and a recent complaint about grades posted in a hallway has put our practices under review. Leadership needs a gap assessment that tests current practice against the FERPA requirements, marks each one met, partial, or not met, and lays out a prioritized remediation plan. The materials below give you a requirements table with the status, the evidence behind each rating, and the specific gap. Some practices pass, like the annual FERPA notification, while others fail outright, like grades posted by full student ID in a hallway. Pay close attention to directory information opt-outs and to who has access to the student information system. Work only from the materials below and defend each status and priority with the evidence.",
      objectives: ["Identify the FERPA requirements that apply to our records", "Test current practice and mark each requirement met, partial, or not met from the evidence", "Document the gaps and a remediation plan prioritized by risk"],
      tactics: ["FERPA", "Compliance Assessment"]
    },
    dossier: [
      { title: "FERPA requirements status", intro: "Each requirement, what the evidence shows, and the gap.",
        table: { headers: ["Requirement", "Status", "Evidence", "Gap"], rows: [
          ["Annual FERPA notification to students", "Met", "Notice published in the catalog and emailed each fall", "None"],
          ["Directory information opt-out honored", "Partial", "Opt-out form exists, but 3 of 9 offices were observed disclosing opted-out students", "Opt-out is not consistently honored across offices"],
          ["Grades not posted by personal identifier", "Not met", "One department posts grades by full student ID on a hallway board", "Direct unauthorized disclosure of education records"],
          ["Access to the student information system is least privilege", "Partial", "Access review shows 140 staff with full SIS access who need only their own department's view", "Over-broad access beyond job need"],
          ["Consent obtained before non-directory disclosure", "Met", "Signed consent forms on file for third-party disclosures sampled", "None"],
          ["Records of disclosures maintained", "Partial", "Log exists but 4 disclosures in the sample were not recorded", "Disclosure log is incomplete"]
        ] } },
      { title: "Observations from the walkthrough", bullets: [
        "The hallway grade board lists full student ID and the letter grade together. Anyone walking past can match an ID to a grade, which is the most visible and lowest-cost gap to close.",
        "The directory information opt-out failures happened in offices that did not check the opt-out flag before releasing enrollment confirmations.",
        "The 140 over-broad SIS accounts include student workers and staff who changed roles but kept old access.",
        "No remediation owner or due date has been assigned to any gap yet."
      ] },
      { title: "Remediation priority guidance", paras: [
        "Prioritize by how directly a gap discloses an education record and how easily it is exploited. A public hallway posting that ties a grade to an identifier is an active disclosure and should be fixed first. Opt-out and access gaps are partial and serious but lower than an open public disclosure. Every gap needs an owner and a due date or it will not close."
      ] }
    ],
    deliverables: [
      ["FERPA gap analysis (Word or Excel)", "One row per requirement from the table: the status, the evidence, the gap, and the remediation with an owner and a due date."],
      ["Executive brief (Word document)", "One page for leadership on the most serious gaps, starting with the hallway posting, and what each costs to fix."],
      ["In-app assessment", "Work the assessment steps and graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your top FERPA gaps and your prioritized remediation plan to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Which records are in scope for this FERPA assessment?", options: [
          "Student education records held by the college, such as grades, enrollment, and schedules.",
          "Only public press releases and the campus map.",
          "Employee payroll records only."
        ], correct: 0, rationale: "FERPA protects student education records. The materials cover grades, enrollment, and SIS access, all of which are education records. Press releases and payroll are out of scope." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "The table marks the directory information opt-out as Partial. What does the evidence support?", options: [
          "Mark it Met, because an opt-out form exists.",
          "Mark it Partial, because 3 of 9 offices disclosed opted-out students despite the form existing.",
          "Mark it Not met, because directory information can never be disclosed."
        ], correct: 1, rationale: "The form exists but is not consistently honored, which is exactly Partial. Met ignores the failures, and Not met is wrong because directory information may be disclosed when there is no opt-out." },
        { id: "p2b", prompt: "Why is the over-broad SIS access marked Partial rather than Met?", options: [
          "Because 140 staff hold full access beyond their job need, which is more than least privilege allows.",
          "Because access controls do not apply to FERPA.",
          "Because everyone should have full access to be efficient."
        ], correct: 0, rationale: "Least privilege means access matches job need. The review found 140 over-broad accounts, so the control is partially in place but not met. FERPA does expect access limits, and broad access is the opposite of least privilege." }
      ]},
      { phase: "Gaps", steps: [
        { id: "p3", prompt: "A department posts grades by full student ID on a hallway board. How should this rate?", options: [
          "Acceptable, since a student ID is just a number.",
          "Required by policy.",
          "Not met, because grades tied to an identifier in public are an unauthorized disclosure of an education record."
        ], correct: 2, rationale: "Posting grades with any personal identifier is an impermissible disclosure, which is why the table marks it Not met. A student ID is a personal identifier, and no policy requires this." }
      ]},
      { phase: "Plan", steps: [
        { id: "p4", prompt: "Using the priority guidance, which gap should be remediated first?", options: [
          "The incomplete disclosure log.",
          "The hallway grade posting, because it is an active public disclosure tying grades to an identifier.",
          "The annual notification, which is already Met."
        ], correct: 1, rationale: "The guidance says prioritize active public disclosures. The hallway board is the most direct and easily exploited gap. The log is a Partial gap, and the notification is already Met." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "What closes out the assessment?", options: [
          "Deleting the findings so they do not alarm leadership.",
          "A verbal all-clear with nothing written down.",
          "A compliance summary for leadership, owners and due dates on each gap, and a reassessment date."
        ], correct: 2, rationale: "An assessment closes with documented status, assigned owners and dates, and a next review. Deleting findings or giving a verbal all-clear leaves the gaps unowned." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Based on the requirements table, which gap is the only one marked Not met?", type: "single", options: [
        "The directory information opt-out.",
        "The over-broad SIS access.",
        "Grades posted by full student ID in a hallway."
      ], answer: 2, points: 15, explain: "The hallway grade posting is the single Not met item. The opt-out and the SIS access are both Partial, and the annual notification and consent are Met." },
      { id: "q2", prompt: "From the table, select the two requirements rated Partial that involve disclosure practices.", type: "multi", options: [
        "Directory information opt-out honored.",
        "Records of disclosures maintained.",
        "Annual FERPA notification to students.",
        "Consent obtained before non-directory disclosure."
      ], answer: [0, 1], points: 15, explain: "The opt-out and the disclosure log are both Partial. The annual notification and the consent requirement are both Met, not Partial." },
      { id: "q3", prompt: "The access review found 140 staff with full SIS access beyond their job need. Which FERPA-related control does this violate?", type: "single", options: [
        "The annual notification requirement.",
        "The encryption of records at rest.",
        "Least privilege access to education records."
      ], answer: 2, points: 10, explain: "Access beyond job need violates least privilege. It is not about the notification, and FERPA does not impose a specific encryption-at-rest mandate the way GLBA does." },
      { id: "q4", prompt: "Using the priority guidance, why does the hallway posting rank above the incomplete disclosure log?", type: "single", options: [
        "Because the log is harder to fix.",
        "Because the hallway posting is an active public disclosure that ties grades to an identifier and is easily exploited.",
        "Because the log is already Met."
      ], answer: 1, points: 10, explain: "The guidance prioritizes active, easily exploited public disclosures. The hallway board fits that exactly. The log is Partial, not Met, and difficulty is not the ranking factor." }
    ],
    hints: ["FERPA covers education records, not every document the college holds. Read the requirement column first.", "Match each status to its evidence. A control with a form that is not honored is Partial, not Met.", "Use the priority guidance. An active public disclosure outranks an incomplete log or over-broad access."],
    answerKey: { rootCause: "Practice meets FERPA on the annual notification and consent, but falls short elsewhere. Grades posted by full student ID in a hallway are an active unauthorized disclosure marked Not met, while the directory information opt-out, least-privilege SIS access, and the disclosure log are all Partial. The most urgent fix is the public hallway posting, followed by honoring opt-outs and trimming the 140 over-broad SIS accounts.", expectedIOCs: [], containment: ["Remove the hallway grade board immediately and stop any disclosure that ties grades to an identifier", "Enforce the directory information opt-out in every office before disclosure and reduce the 140 over-broad SIS accounts to least privilege", "Assign an owner and a due date to each gap, complete the disclosure log, and set a reassessment date"] },
    debrief: "A compliance gap assessment is honest measurement: where you meet the rule, where you do not, and a dated plan to close the difference. FERPA gaps are usually about habits, not technology, and the hallway grade board is the clearest example. A strong submission rates each requirement from its evidence, fixes the active public disclosure first, and gives every gap an owner and a due date."
  });

  SCN.push({
    id: "SC-GRC-05", title: "GLBA Safeguards Rule Assessment: Financial Aid", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-glba-3005",
    briefing: {
      from: "CISO", subject: "GLBA Safeguards assessment of the financial aid office",
      body: "Because the college handles federal student aid for about 12,900 students, the FTC Safeguards Rule under GLBA applies to that financial aid data. The updated Rule now has firm requirements and our Department of Education program review is six months out, so leadership wants a Safeguards assessment of the financial aid office before then. The materials below give you a status table for each required element of the Rule, with the specific gap for each. Some elements are in place and others are not, including aid data sitting unencrypted on a shared drive that the whole department can reach. Your job is to test the office against each element, rate it, and recommend fixes prioritized by risk. Work only from the materials below and defend each rating and priority with the evidence.",
      objectives: ["Identify the Safeguards Rule elements that apply to financial aid data", "Test the financial aid office against each element and rate it from the evidence", "Recommend fixes for the gaps, prioritized by risk"],
      tactics: ["GLBA", "FTC Safeguards Rule"]
    },
    dossier: [
      { title: "Safeguards Rule element status", intro: "Each required element of the FTC Safeguards Rule, its status, and the specific gap.",
        table: { headers: ["Safeguards Rule element", "Status", "Gap"], rows: [
          ["Designate a qualified individual", "Partial", "An IT manager is informally responsible but not formally named or accountable to leadership"],
          ["Written information security program", "Not met", "No written program exists for the financial aid office"],
          ["Risk assessment documented", "Not met", "No documented risk assessment of aid data has been performed"],
          ["Encryption of customer information", "Not met", "About 12,900 aid records sit unencrypted on a department shared drive"],
          ["Access controls and least privilege", "Partial", "All 22 financial aid staff can reach the full shared drive regardless of role"],
          ["Multi-factor authentication", "Met", "MFA is enforced on the aid system and email"],
          ["Incident response plan", "Not met", "No written incident response plan covering aid data exists"],
          ["Staff security training", "Partial", "General training given, but no role-specific training for handling aid data"],
          ["Vendor oversight", "Met", "The loan servicer is under a current data-protection agreement"]
        ] } },
      { title: "Walkthrough notes", bullets: [
        "The unencrypted shared drive holds tax transcripts, SSNs, and award letters for about 12,900 students. Any of the 22 staff can open any file, so encryption and least privilege fail together.",
        "Without a written program and a documented risk assessment, the office cannot show the Rule's foundation is in place, which is the first thing a program review checks.",
        "There is no incident response plan, so a breach of aid data would be handled ad hoc, slowing notification and response.",
        "No element below has an assigned owner or a due date yet."
      ] },
      { title: "Priority guidance", paras: [
        "Rank fixes by exposure of customer financial information and by what the Rule treats as foundational. Unencrypted SSNs and tax data reachable by all 22 staff is the highest exposure and should be first. The written program, the risk assessment, and a formally named qualified individual are the foundation the rest depends on, so they come next. Every gap needs an owner and a due date."
      ] }
    ],
    deliverables: [
      ["Safeguards Rule gap analysis (Word or Excel)", "One row per element from the table: the status, the gap, and the remediation with an owner and a due date."],
      ["Executive brief (Word document)", "One page for leadership on compliance status, the unencrypted aid data, and the cost of the top gaps before the program review."],
      ["In-app assessment", "Work the assessment steps and graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your Safeguards Rule findings and prioritized plan to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Why does the FTC Safeguards Rule apply to the college's financial aid office?", options: [
          "Because colleges are classified as banks.",
          "Because the office handles federal student aid, which is customer financial information under GLBA.",
          "Because GLBA covers all educational records, including grades."
        ], correct: 1, rationale: "Handling federal student aid makes the office a financial institution under the Rule for that data. Colleges are not banks, and education records like grades fall under FERPA, not GLBA." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "The qualified individual element is marked Partial. What does the evidence support?", options: [
          "Mark it Met, because someone is informally handling it.",
          "Mark it Not met, because there is an IT manager involved.",
          "Mark it Partial, because the IT manager is informal and not formally named or accountable to leadership."
        ], correct: 2, rationale: "The Rule requires a formally designated qualified individual who reports to leadership. An informal arrangement is partial. Met overstates it, and Not met understates that someone is at least involved." },
        { id: "p2b", prompt: "Why are encryption and access control failing together on the shared drive?", options: [
          "Because the aid data is unencrypted and all 22 staff can reach every file, so neither control is in place.",
          "Because encryption and access control are the same control.",
          "Because the Rule does not require either one."
        ], correct: 0, rationale: "The drive is both unencrypted and open to all 22 staff, so encryption and least privilege both fail. They are distinct controls, and the Rule requires both." }
      ]},
      { phase: "Gaps", steps: [
        { id: "p3", prompt: "About 12,900 aid records sit unencrypted on a shared drive. How should this rate?", options: [
          "Acceptable, because encryption slows the staff down.",
          "Required by GLBA to be stored in plain text for auditors.",
          "Not met, because customer financial information must be encrypted at rest."
        ], correct: 2, rationale: "The Rule requires encryption of customer information at rest and in transit, so unencrypted aid data is Not met. Convenience does not excuse it, and GLBA never requires plaintext storage." }
      ]},
      { phase: "Plan", steps: [
        { id: "p4", prompt: "Using the priority guidance, which gap should be remediated first?", options: [
          "Role-specific staff training.",
          "Encrypting the aid data and locking down the shared drive, because it is the highest exposure of customer financial information.",
          "Renaming the qualified individual's job title."
        ], correct: 1, rationale: "The guidance ranks unencrypted SSNs and tax data open to all staff as the highest exposure, so it comes first. Training is Partial and lower risk, and a title change alone fixes nothing." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "What does the Safeguards Rule expect leadership to receive?", options: [
          "Nothing, since the qualified individual handles it alone.",
          "A single verbal update once per decade.",
          "A periodic written report from the qualified individual on the security program's status."
        ], correct: 2, rationale: "The Rule requires the qualified individual to report periodically to leadership or the board on the program. Saying nothing or a once-a-decade verbal update both fail that requirement." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Based on the status table, which element is the highest-exposure Not met gap to fix first?", type: "single", options: [
        "Staff security training.",
        "Vendor oversight.",
        "Encryption of customer information, with about 12,900 aid records unencrypted on a shared drive."
      ], answer: 2, points: 15, explain: "Unencrypted aid records open to all staff is the highest exposure and is Not met. Training is Partial and vendor oversight is already Met." },
      { id: "q2", prompt: "From the table, select the two elements that are already Met.", type: "multi", options: [
        "Multi-factor authentication.",
        "Vendor oversight.",
        "Written information security program.",
        "Incident response plan."
      ], answer: [0, 1], points: 15, explain: "MFA and vendor oversight are the two Met elements. The written program and the incident response plan are both Not met." },
      { id: "q3", prompt: "The office has no written information security program and no documented risk assessment. Why does the priority guidance treat these as foundational?", type: "single", options: [
        "Because they are the cheapest items to fix.",
        "Because the rest of the program depends on them and a program review checks them first.",
        "Because they are optional under the Rule."
      ], answer: 1, points: 10, explain: "The written program and risk assessment are the foundation the other controls build on, and the program review checks them first. They are required, not optional, and cost is not the ranking factor." },
      { id: "q4", prompt: "The qualified individual is an IT manager who is informally responsible but not formally named. How should this element be rated?", type: "single", options: [
        "Met, because an IT manager handles it.",
        "Not met, because no one is involved at all.",
        "Partial, because someone is involved but is not formally designated or accountable to leadership."
      ], answer: 2, points: 10, explain: "An informal arrangement is Partial. Met would require a formal designation with reporting to leadership, and Not met would mean no one is responsible, which is not the case." }
    ],
    hints: ["GLBA reaches the college through the federal student aid it handles, not through grades, which are FERPA.", "Match each element to its status. An informal owner is Partial, and a missing written program is Not met.", "Use the priority guidance. Unencrypted SSNs open to all staff outrank training, and the written program is foundational."],
    answerKey: { rootCause: "Financial aid handles GLBA-covered data for about 12,900 students but several Safeguards Rule elements are missing. About 12,900 aid records sit unencrypted on a shared drive reachable by all 22 staff, so encryption and least privilege both fail. There is no written security program, no documented risk assessment, and no incident response plan, and the qualified individual is only informal. MFA and vendor oversight are the bright spots. The highest-exposure fix is encrypting and restricting the shared drive, followed by the foundational written program, risk assessment, and a formally named qualified individual.", expectedIOCs: [], containment: ["Encrypt the 12,900 aid records and restrict the shared drive to least privilege so not all 22 staff can reach every file", "Formally designate a qualified individual, write the information security program, and document a risk assessment of aid data", "Write an incident response plan for aid data and set a cadence for the qualified individual to report to leadership"] },
    debrief: "The FTC Safeguards Rule turns GLBA into concrete requirements: a named owner, a written program built on a risk assessment, access control, encryption, an incident response plan, and periodic reporting. Colleges are in scope because they handle student aid money. A strong submission rates each element from the evidence, fixes the unencrypted shared drive first because it is the highest exposure, and then builds the written program and risk assessment that everything else depends on."
  });

SCN.push({
    id: "SC-GRC-06", title: "PCI-DSS Scoping: Tuition and Bookstore Payments", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-pci-3006",
    briefing: {
      from: "Bursar", subject: "PCI-DSS scope for card payments",
      body: "We took about 92,000 card payments last year across tuition, the campus bookstore, and a few smaller channels, and our acquiring bank is asking which Self-Assessment Questionnaire we file. PCI-DSS applies anywhere we capture, process, transmit, or store cardholder data, and right now we are not sure how wide that footprint is. The online tuition portal redirects to a hosted payment page at our processor, but the bookstore still keys cards into a terminal on the staff network, and the cashier desk takes phone orders on a paper form that sits in a drawer. Work from the materials below: map each channel, decide whether it is in or out of PCI scope, choose the SAQ that fits, and recommend changes that shrink the scope so we touch as little card data as possible. Be ready to defend each scope call and your SAQ choice with the evidence in the materials.",
      objectives: ["Map where cardholder data is captured, processed, transmitted, and stored", "Decide which channels are in PCI scope and choose the right Self-Assessment Questionnaire", "Recommend specific changes that reduce PCI scope"],
      tactics: ["PCI-DSS", "SAQ"]
    },
    dossier: [
      { title: "Payment channels", intro: "How each channel handles card data today.",
        table: { headers: ["Channel", "How card data is handled", "Annual volume", "In PCI scope?"], rows: [
          ["Online tuition portal", "Redirects to processor's hosted payment page; no card data touches our servers", "61,000", "Yes, reduced scope (redirect)"],
          ["Bookstore counter terminal", "Cashier keys card into a terminal on the shared staff network", "24,500", "Yes, full scope"],
          ["Cashier phone orders", "Card number written on a paper form, kept in a desk drawer, then keyed in later", "3,800", "Yes, storage of card data"],
          ["Vending and parking", "Standalone machines, separate cellular line, vendor-managed", "2,700", "Yes, but isolated to the vendor"]
        ] } },
      { title: "Current state", bullets: [
        "Total card volume last year was about 92,000 transactions across all channels. The college is a Level 4 merchant.",
        "The tuition portal uses a redirect to the processor's hosted page, so no card data is entered on or stored by college systems for that channel.",
        "The bookstore terminal shares the same flat network segment as staff workstations and printers, with no separation.",
        "Paper phone-order forms with full card numbers sit in an unlocked drawer and are shredded only once a month.",
        "The most recent SAQ on file is a SAQ D, completed two years ago, covering all channels as one.",
        "No data-flow diagram exists, and no one has confirmed which systems actually touch card data."
      ] },
      { title: "SAQ reference", paras: [
        "SAQ A applies when all card handling is fully outsourced to a validated third party and no card data touches merchant systems, such as a redirect or iframe to a hosted page. SAQ A-EP applies to e-commerce sites that do not store card data but do affect the security of the payment, such as a direct-post integration. SAQ B-IP applies to standalone, IP-connected terminals with no electronic card storage. SAQ D is the broadest and applies to merchants who store card data or whose handling does not fit a simpler type. Storing full card numbers on paper or keying cards on a shared network pulls a channel toward SAQ D."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["PCI scope and data-flow diagram (Word or Excel)", "One row per channel: how card data is handled, whether it is in scope, and why. Add a simple data-flow diagram and name the SAQ that fits the college's footprint."],
      ["Executive brief (Word document)", "One page for leadership on the current scope, the SAQ you recommend filing, and the single change that shrinks scope the most."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your PCI scope and recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Using the channels table, which statement about PCI scope is correct?", options: [
          "Every channel that captures, transmits, or stores card data is in scope, including the paper phone-order forms.",
          "Only the bookstore terminal is in scope, since the others are outsourced.",
          "Nothing is in scope because a processor is involved somewhere."
        ], correct: 0, rationale: "PCI scope covers any place card data is captured, processed, transmitted, or stored. The correct option recognizes that the redirect channel is reduced scope but not zero and that paper forms with full card numbers are storage. The option naming only the terminal ignores the paper storage, and the option saying nothing is in scope misreads what a processor relationship does." }
      ]},
      { phase: "Map", steps: [
        { id: "p2", prompt: "Why is the online tuition portal lower scope than the bookstore terminal?", options: [
          "The portal handles fewer transactions than the terminal.",
          "The portal redirects to the processor's hosted page, so no card data touches college systems, while the terminal keys cards on the college network.",
          "The portal is encrypted and the terminal is not."
        ], correct: 1, rationale: "Scope follows where card data flows. The correct option points to the redirect keeping card data off college systems entirely, while the terminal captures card data directly on a college network. Volume and a vague encryption claim are not the deciding factor." }
      ]},
      { phase: "Classify", steps: [
        { id: "p3", prompt: "The cashier writes full card numbers on paper forms kept in a drawer. How should you classify this?", options: [
          "In scope but low risk, since it is only 3,800 transactions.",
          "Out of scope, because paper is not a computer system.",
          "In scope and high risk: storing full card numbers, even on paper, is cardholder data storage under PCI and should be eliminated."
        ], correct: 2, rationale: "PCI covers card data in any form, including paper. The correct option treats storing full numbers in an unlocked drawer as in-scope storage to remove. The low-volume option is wrong because storage of full card numbers is not low risk, and the paper option is wrong because paper is explicitly in scope." },
        { id: "p3b", prompt: "The vending and parking machines run on a separate cellular line and are managed entirely by the vendor. How should you treat them in your scoping?", options: [
          "Pull them fully into college scope and audit them like the bookstore terminal.",
          "Acknowledge they are in scope but isolated to the vendor, so the college confirms the vendor's PCI compliance rather than assessing the machines itself.",
          "Ignore them, because vending is never covered by PCI."
        ], correct: 1, rationale: "The machines do take cards, so they are in scope, but they sit on a separate line under vendor management. The correct option matches that by relying on the vendor's compliance attestation. Auditing them as college systems overreaches given the isolation, and ignoring them is wrong because card acceptance is always in scope." }
      ]},
      { phase: "Select", steps: [
        { id: "p4", prompt: "Given the current footprint as a whole, which SAQ must the college file today?", options: [
          "SAQ A, because the tuition portal uses a redirect.",
          "SAQ B-IP, because there is a terminal.",
          "SAQ D, because at least one channel stores card data and the terminal sits on a shared network."
        ], correct: 2, rationale: "The SAQ must cover the whole footprint. The correct option reflects that storing card data on paper and keying cards on a shared network both force SAQ D. SAQ A would only apply if every channel were fully outsourced with no storage, and SAQ B-IP only covers isolated terminals, not the paper storage." }
      ]},
      { phase: "Reduce", steps: [
        { id: "p5", prompt: "Which change reduces PCI scope the most?", options: [
          "Eliminate paper card storage and move the bookstore and phone orders to processor-hosted or P2PE terminals so no card data touches college systems.",
          "Buy a new shredder for the cashier desk.",
          "Add a firewall rule on the staff network."
        ], correct: 0, rationale: "Removing card data from college systems is what shrinks scope. The correct option eliminates paper storage and uses hosted or point-to-point-encrypted devices, which can move the college toward SAQ A or B-IP. A shredder and a single firewall rule help hygiene but leave the data flows, and the scope, unchanged." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Based on the materials, which channels are in PCI scope?", type: "single", options: [
        "Only the bookstore terminal.",
        "All four channels, at differing levels.",
        "Only the online tuition portal.",
        "None, because a processor is used."
      ], answer: 1, points: 15, explain: "Every channel captures, transmits, or stores card data, so all four are in scope. The redirect channel is reduced scope but not out of scope, and the paper forms are storage." },
      { id: "q2", prompt: "Which SAQ fits the college's current footprint, and why?", type: "single", options: [
        "SAQ A, because the tuition portal redirects.",
        "SAQ B-IP, because there is a terminal.",
        "No SAQ is required for a Level 4 merchant.",
        "SAQ D, because card data is stored on paper and keyed on a shared network."
      ], answer: 3, points: 15, explain: "Storage of card data and keying on a shared network both require SAQ D. The simpler SAQs assume no storage and isolated or fully outsourced handling." },
      { id: "q3", prompt: "Select the two changes that most reduce PCI scope.", type: "multi", options: [
        "Eliminate paper storage of full card numbers.",
        "Move card capture to processor-hosted or P2PE devices so no card data touches college systems.",
        "Increase the bookstore's transaction limit.",
        "Rename the merchant account."
      ], answer: [0, 1], points: 15, explain: "Removing stored card data and keeping card data off college systems are what shrink scope. The other two do nothing for scope." },
      { id: "q4", prompt: "Why is the redirect tuition portal lower scope than the keyed terminal?", type: "single", options: [
        "It processes more transactions.",
        "Redirects are exempt from PCI entirely.",
        "No card data touches college systems, so fewer systems are in scope.",
        "It is a newer system."
      ], answer: 2, points: 10, explain: "Scope follows card data. The redirect keeps card data off college systems; the terminal brings the college network into scope. Redirects are reduced scope, not exempt." }
    ],
    hints: ["Scope follows the card data, not the channel's size. Trace where the number is captured, sent, and stored.", "Paper counts. A full card number written down and kept is storage under PCI.", "The SAQ must cover your whole footprint, so the riskiest channel sets the bar until you reduce it."],
    answerKey: { rootCause: "All four payment channels are in PCI scope at differing levels. The tuition portal is reduced scope thanks to its redirect, but the bookstore terminal keys cards on a shared staff network and the cashier desk stores full card numbers on paper, which together force SAQ D today. The fastest scope reduction is to eliminate paper storage and move card capture to processor-hosted or P2PE devices so no card data touches college systems, which can move the college toward SAQ A or B-IP.", expectedIOCs: [], containment: ["Stop writing full card numbers on paper and destroy existing forms immediately", "Move the bookstore and phone orders to processor-hosted or P2PE terminals so card data never lands on college systems", "Build a data-flow diagram and file the SAQ D that matches the current footprint until scope is reduced"] },
    debrief: "PCI scoping is about following the card data, not the size of the channel. Here the redirect portal is already low scope, but paper storage and a terminal on a flat network drag the whole college into SAQ D. A strong submission scopes each channel from the evidence, files SAQ D for today, and shows how removing card data from college systems shrinks scope tomorrow."
  });

  SCN.push({
    id: "SC-GRC-07", title: "Data Classification Scheme", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-class-3007",
    briefing: {
      from: "CISO", subject: "Build a data classification scheme",
      body: "We protect almost everything the same way, which means we overspend on harmless data and underprotect the sensitive kind. We need a simple, defensible data classification scheme so handling rules follow the sensitivity of the data, not guesswork. A quick inventory of representative data types turned up clear inconsistencies: the course catalog is locked down like a secret, while student SSNs sit on a shared drive with no encryption. Use NIST SP 800-60 and sound data-governance practice to define three levels, Public, Internal, and Restricted, assign each sampled data type to the right level, and write the handling rules for each level. Be ready to defend each classification and explain why the current handling is wrong where it is. Work from the materials below and justify your judgments with the evidence.",
      objectives: ["Define clear classification levels and the criteria for each", "Classify each sampled data type and flag the misclassifications", "Write handling rules so protection follows sensitivity"],
      tactics: ["NIST SP 800-60", "Data governance"]
    },
    dossier: [
      { title: "Sample data inventory", intro: "Representative data types, where they live, and how they are handled today.",
        table: { headers: ["Data type", "Where stored", "Current handling", "Correct level"], rows: [
          ["Student SSN and demographics", "Shared drive", "No encryption, open to all staff", "Restricted"],
          ["Grades and transcripts", "Banner SIS", "Role-limited, encrypted", "Restricted"],
          ["Financial aid records", "Aid system", "Encrypted, restricted access", "Restricted"],
          ["Course catalog and schedules", "Web CMS", "Locked behind login, encrypted at rest", "Public"],
          ["Internal staff phone list", "Intranet", "Open to all staff", "Internal"],
          ["Campus map and hours", "Public website", "Public, no controls", "Public"],
          ["HR disciplinary files", "Shared drive", "No special handling", "Restricted"],
          ["Draft budget worksheets", "Shared drive", "Open to all staff", "Internal"]
        ] } },
      { title: "Classification levels", bullets: [
        "Public: information approved for release to anyone, where disclosure causes no harm. Examples include the campus map and the published catalog.",
        "Internal: information for staff use that is not sensitive but is not meant for public release, where disclosure causes minor harm. Examples include the staff phone list and draft budget worksheets.",
        "Restricted: information whose disclosure causes serious harm to people or the institution, including data covered by FERPA, GLBA, or HIPAA, and any SSNs or other PII.",
        "The handling rule of thumb: each level inherits the controls of the level below it, plus stronger ones. Restricted data must be encrypted at rest and in transit and limited to those with a need to know."
      ] },
      { title: "Observed inconsistencies", paras: [
        "Two patterns stand out. First, harmless data is over-controlled: the course catalog and campus information are public by intent, yet the catalog is locked behind a login as if it were sensitive, which wastes effort and frustrates students. Second, sensitive data is under-controlled: student SSNs and HR disciplinary files sit on an open shared drive with no encryption and no access limits, even though both are clearly Restricted. The scheme should fix both directions, not just the under-protection."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Data classification scheme (Word document)", "Define the three levels with criteria, classify each sampled data type, and write the handling rules for storage, access, transmission, and disposal at each level."],
      ["Executive brief (Word document)", "One page for leadership on the worst misclassifications and the first handling rule to enforce."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your classification scheme and the misclassifications you found to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Define", steps: [
        { id: "p1", prompt: "What should drive the level assigned to a data type?", options: [
          "Where the data happens to be stored today.",
          "The harm that would result if the data were disclosed, altered, or lost.",
          "How many staff currently have access to it."
        ], correct: 1, rationale: "Classification is based on the impact of compromise, which is the SP 800-60 approach. The correct option names that harm-based criterion. Current storage location and current access are exactly what you are trying to correct, so they cannot define the level." }
      ]},
      { phase: "Inventory", steps: [
        { id: "p2", prompt: "Student SSNs sit unencrypted on an open shared drive. What is the correct classification and finding?", options: [
          "Public, because no controls are applied to it now.",
          "Internal, since only staff use the shared drive.",
          "Restricted and misclassified: SSNs are PII whose disclosure causes serious harm, so the current open handling is a gap."
        ], correct: 2, rationale: "SSNs are PII and clearly Restricted regardless of where they sit. The correct option treats the lack of controls as the gap to fix, not as evidence of a lower level. Staff-only access does not make Restricted data Internal, and the absence of controls does not make data Public." },
        { id: "p2b", prompt: "Draft budget worksheets sit on the same open shared drive as the SSN files. How should you classify them?", options: [
          "Internal: they are for staff use and not meant for public release, so disclosure causes only minor harm.",
          "Restricted, identical to the SSN files, because they share the same drive.",
          "Public, since budgets are taxpayer money and should be open."
        ], correct: 0, rationale: "Draft budgets are staff working documents with limited sensitivity, which is the Internal level, and the correct option matches that. Sharing a drive with SSNs does not raise their level, since classification follows the data not its location, and a draft budget is not public information." }
      ]},
      { phase: "Classify", steps: [
        { id: "p3", prompt: "The course catalog is locked behind a login but is meant for the public. How should you classify it?", options: [
          "Restricted, because it is currently locked down.",
          "Internal, because students need an account to see it.",
          "Public, and flag the login as over-classification that should be removed."
        ], correct: 2, rationale: "The catalog is published information with no disclosure harm, so it is Public, and the correct option also flags the login as over-control to remove. Classifying by the current lockdown would repeat the mistake the scheme is meant to fix, and a login requirement does not make public data Internal." }
      ]},
      { phase: "Apply", steps: [
        { id: "p4", prompt: "Which handling rule belongs to Restricted data?", options: [
          "Publish it openly but log who reads it.",
          "Encrypt at rest and in transit and limit access to those with a need to know.",
          "No special controls, since staff are trusted."
        ], correct: 1, rationale: "Restricted data requires encryption and need-to-know access, which the correct option states. Trusting all staff is what created the SSN gap. Publishing Restricted data, even with logging, would be a disclosure." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "Which finding should the executive brief lead with?", options: [
          "Student SSNs and HR disciplinary files are Restricted but stored unencrypted on an open drive, a serious under-protection to fix first.",
          "The catalog login is mildly annoying.",
          "The staff phone list is on the intranet."
        ], correct: 0, rationale: "Lead with the highest-impact gap, which is Restricted PII left open, as the correct option does. The catalog over-control wastes effort but causes no harm, and the phone list is correctly Internal, so neither is the headline." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What is the correct basis for assigning a classification level?", type: "single", options: [
        "Where the data is currently stored.",
        "How many people already have access.",
        "The harm caused if the data were disclosed, altered, or lost.",
        "How old the data is."
      ], answer: 2, points: 15, explain: "SP 800-60 classifies by impact of compromise. Current storage and access are what the scheme exists to correct." },
      { id: "q2", prompt: "Student SSNs on an open shared drive should be classified as:", type: "single", options: [
        "Restricted, and the open handling is a gap to fix.",
        "Internal, because staff use the drive.",
        "Public, because no controls exist now.",
        "Unclassified, pending review."
      ], answer: 0, points: 15, explain: "SSNs are PII and Restricted regardless of where they sit. The missing controls are the finding, not the level." },
      { id: "q3", prompt: "Select the two data types that are currently misclassified in handling.", type: "multi", options: [
        "Student SSNs on an open shared drive.",
        "The public course catalog locked behind a login.",
        "The campus map on the public website.",
        "Financial aid records that are encrypted and restricted."
      ], answer: [0, 1], points: 15, explain: "SSNs are under-protected and the catalog is over-controlled. The campus map and the aid records are already handled correctly for their levels." },
      { id: "q4", prompt: "Which handling rule is required for Restricted data?", type: "single", options: [
        "Publish openly with read logging.",
        "Store only on paper.",
        "No special controls for trusted staff.",
        "Encrypt at rest and in transit, with need-to-know access."
      ], answer: 3, points: 10, explain: "Restricted data requires encryption and need-to-know access. The other options either disclose the data or repeat the gap." }
    ],
    hints: ["Classify by impact of compromise, not by where the file currently lives.", "Misclassification runs both ways. Look for harmless data that is over-controlled and sensitive data that is wide open.", "Each level inherits the controls below it and adds stronger ones, so Restricted is the strictest."],
    answerKey: { rootCause: "The college protects data by habit rather than sensitivity, so harmless data like the public catalog is over-controlled while Restricted data like student SSNs and HR disciplinary files sits unencrypted on an open shared drive. A three-level scheme, Public, Internal, and Restricted, classified by impact of compromise per SP 800-60, fixes both directions: it relaxes controls on truly public data and enforces encryption and need-to-know access on Restricted data.", expectedIOCs: [], containment: ["Move student SSNs and HR disciplinary files off the open drive and encrypt them with need-to-know access", "Reclassify the course catalog as Public and remove the unnecessary login", "Publish the three-level scheme with handling rules for storage, access, transmission, and disposal"] },
    debrief: "A classification scheme works only when handling follows sensitivity instead of habit. The inventory here shows both failure modes at once: a public catalog locked down and student SSNs left open. A strong submission classifies by impact, fixes both directions, and writes handling rules that make Restricted data the strictest tier."
  });

  SCN.push({
    id: "SC-GRC-08", title: "Disaster Recovery Plan Review", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-dr-3008",
    briefing: {
      from: "CIO", subject: "Review the disaster recovery plan for our critical systems",
      body: "Our disaster recovery plan has not been reviewed in 18 months, and a recent storm that knocked out power for six hours showed we are not as ready as the plan claims. Leadership wants an honest review of whether we can actually meet the recovery time objectives we have written down for our key systems. The plan sets a four-hour RTO for Banner, our Student Information System, but our last failover drill took 11 hours, and the immutable backups for the email system have not been test-restored in over a year. There is also a recovery-order problem: the plan brings up the LMS before the single sign-on system it depends on. Use NIST SP 800-34 and SP 800-184 to find the gaps between the plan and reality, fix the recovery order, and recommend a test. Work from the materials below and defend each gap you call out with the evidence.",
      objectives: ["Compare each system's RTO target to its real recovery capability", "Identify backup and recovery-order gaps", "Recommend a recovery test and the fixes to close the biggest gaps"],
      tactics: ["NIST SP 800-34", "NIST SP 800-184"]
    },
    dossier: [
      { title: "RTO target versus current capability", intro: "What the plan promises versus what the last drills showed.",
        table: { headers: ["System", "RTO target", "Last drill recovery time", "Meets RTO?"], rows: [
          ["Banner SIS", "4 hours", "11 hours", "No"],
          ["Email", "8 hours", "Not tested", "Unknown"],
          ["Learning management system", "6 hours", "5 hours", "Yes"],
          ["Single sign-on (SSO)", "2 hours", "9 hours", "No"],
          ["Financial aid system", "12 hours", "10 hours", "Yes"]
        ] } },
      { title: "Backup test status", intro: "When each system's backups were last proven by a test-restore.",
        table: { headers: ["System", "Backup frequency", "Last test-restore", "Status"], rows: [
          ["Banner SIS", "Nightly, immutable", "5 months ago", "Acceptable"],
          ["Email", "Nightly, immutable", "14 months ago", "Stale, never recently verified"],
          ["LMS", "Nightly", "3 months ago", "Good"],
          ["SSO", "Weekly", "Never test-restored", "Unverified"]
        ] } },
      { title: "Recovery-order and plan gaps", bullets: [
        "The plan's recovery order brings up the LMS and Banner before SSO, but both depend on SSO to authenticate users, so they cannot be usable until SSO is up.",
        "SSO has a 2-hour RTO on paper but took 9 hours in the last drill and has never had a backup test-restore.",
        "Email backups are immutable but have not been test-restored in 14 months, so the restore process is unproven.",
        "The plan names no alternate processing site and assumes the primary data center is available.",
        "Roles are listed but no single recovery coordinator is named to declare a disaster and sequence the work."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["DR gap analysis (Word or Excel)", "One row per system: RTO target, real capability, the gap, and the fix. Include a corrected recovery order that respects dependencies."],
      ["Executive brief (Word document)", "One page for leadership on the systems that cannot meet their RTO and the test you recommend running first."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your DR gaps and recommended test to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What is the core question this DR review must answer?", options: [
          "Whether the plan document is formatted correctly.",
          "Whether we can actually meet the recovery objectives the plan promises for each critical system.",
          "How much the data center cost to build."
        ], correct: 1, rationale: "A DR review tests the gap between the plan's promises and real recovery capability, which is what the correct option states. Formatting and build cost do not tell you whether you can recover in time." }
      ]},
      { phase: "Compare", steps: [
        { id: "p2", prompt: "Banner has a 4-hour RTO but took 11 hours to recover in the last drill. What is the finding?", options: [
          "A clear RTO gap: real capability is nearly three times the target, so either the RTO or the recovery process must change.",
          "No gap, because the backups are immutable.",
          "The RTO should simply be relaxed to 11 hours with no other action."
        ], correct: 0, rationale: "An 11-hour recovery against a 4-hour target is a real, evidenced gap, as the correct option says. Immutable backups do not guarantee fast recovery. Quietly relaxing the RTO without improving the process ignores the business need behind the target." },
        { id: "p2b", prompt: "Email shows 'not tested' for its recovery time against an 8-hour RTO. How should the review record this?", options: [
          "As an unknown that must be resolved by a drill, because an untested RTO is an unproven claim, not a pass.",
          "As compliant, since no failed drill is on record.",
          "As out of scope, because email is not academic."
        ], correct: 0, rationale: "An untested recovery time cannot be called a pass, so the correct option flags it as an unknown to resolve with a drill. Absence of a failed drill is not evidence of success, and email is plainly a critical system in the materials." }
      ]},
      { phase: "Sequence", steps: [
        { id: "p3", prompt: "The plan recovers the LMS and Banner before SSO. Why is that wrong?", options: [
          "SSO is the smallest system, so it should go last.",
          "Recovery order does not matter as long as everything comes back eventually.",
          "Both the LMS and Banner depend on SSO to authenticate users, so they are not usable until SSO is recovered first."
        ], correct: 2, rationale: "Dependencies set the order, which the correct option captures. Recovering systems before the SSO they rely on wastes time because users still cannot log in. Size is irrelevant, and order absolutely matters when systems depend on each other." }
      ]},
      { phase: "Verify", steps: [
        { id: "p4", prompt: "Email backups are immutable but were last test-restored 14 months ago. What does that tell you?", options: [
          "The backups are proven, because immutability guarantees a good restore.",
          "Test-restores are unnecessary if backups run nightly.",
          "The restore is unverified: a backup you have never recently restored is an assumption, not a capability."
        ], correct: 2, rationale: "A backup is only as good as your last successful restore, which is the correct option. Immutability protects the data from tampering but says nothing about whether the restore works. Nightly backups still need periodic test-restores to be trusted." }
      ]},
      { phase: "Recommend", steps: [
        { id: "p5", prompt: "Which test should you recommend running first?", options: [
          "Another drill for the LMS, which already meets its RTO.",
          "A full test-restore and failover drill for SSO, since it is unverified, missed its RTO, and everything else depends on it.",
          "A tabletop exercise about a hypothetical flood."
        ], correct: 1, rationale: "SSO is the highest-leverage test, as the correct option states: it is the dependency for other systems, it badly missed its RTO, and its backups have never been restored. Re-testing the LMS adds little, and a generic tabletop does not prove the SSO restore that everything depends on." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which two systems clearly cannot meet their RTO based on the drills?", type: "multi", options: [
        "Banner SIS.",
        "Single sign-on (SSO).",
        "The LMS.",
        "The financial aid system."
      ], answer: [0, 1], points: 15, explain: "Banner took 11 hours against a 4-hour target and SSO took 9 hours against a 2-hour target. The LMS and aid system both recovered within their targets." },
      { id: "q2", prompt: "Why is the plan's recovery order wrong?", type: "single", options: [
        "It recovers the cheapest system last.",
        "It recovers email first.",
        "It recovers the LMS and Banner before the SSO they both depend on.",
        "Recovery order never matters."
      ], answer: 2, points: 15, explain: "Banner and the LMS need SSO to authenticate users, so SSO must come up first. Recovering dependent systems before their dependency wastes the recovery window." },
      { id: "q3", prompt: "Email backups are immutable but last test-restored 14 months ago. The correct conclusion is:", type: "single", options: [
        "The restore is unverified and should be tested.",
        "The restore is proven because the backups are immutable.",
        "Immutable backups never need testing.",
        "Email should be removed from the plan."
      ], answer: 0, points: 10, explain: "Immutability protects data integrity, not restore success. A backup unrestored for 14 months is an unproven assumption." },
      { id: "q4", prompt: "Which test gives the most assurance for the least effort?", type: "single", options: [
        "Re-testing the LMS, which already meets its RTO.",
        "A generic flood tabletop.",
        "Reformatting the DR document.",
        "A full test-restore and failover drill for SSO."
      ], answer: 3, points: 10, explain: "SSO is the unverified dependency that missed its RTO and that other systems rely on, so testing it yields the most assurance." }
    ],
    hints: ["Put the RTO target next to the real drill time. The gap is your finding.", "Recovery order follows dependencies. Anything that needs SSO cannot come up before SSO.", "A backup is only proven by a successful restore. Fourteen months without one is an assumption, not a capability."],
    answerKey: { rootCause: "The DR plan's promises do not match reality. Banner and SSO both badly miss their RTOs in drills, the email and SSO backups have not been recently test-restored, and the recovery order brings up the LMS and Banner before the SSO they depend on. The highest-leverage fix is a full test-restore and failover drill for SSO, which is unverified, missed its RTO, and is the dependency for the other systems, followed by correcting the recovery order and re-baselining the unmet RTOs.", expectedIOCs: [], containment: ["Run a full test-restore and failover drill for SSO and verify its backups", "Reorder recovery so SSO comes up before the LMS and Banner that depend on it", "Test-restore the email backups and either improve Banner's recovery process or re-baseline its RTO with leadership"] },
    debrief: "A disaster recovery plan is only worth what it can prove under a drill. Here the document promises four-hour and two-hour recoveries that took 11 and 9 hours, relies on backups no one has restored in over a year, and sequences systems ahead of the SSO they need. A strong submission compares target to capability for each system, fixes the dependency order, and tests SSO first because everything else waits on it."
  });

  SCN.push({
    id: "SC-GRC-09", title: "Incident Response Plan and Breach Notification", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-irplan-3009",
    briefing: {
      from: "CISO", subject: "Review the incident response plan and breach-notification readiness",
      body: "Last quarter a phishing incident sat unworked for two days because no one was sure who was supposed to lead it, and when we finally contained it we had no idea what our notification deadlines were. Leadership wants the incident response plan reviewed against NIST SP 800-61 and our breach-notification obligations clarified before the next incident. The current plan lists a few steps but names no incident commander, defines no severity levels, and says nothing about when or whom we must notify after a breach. Because we hold FERPA records, GLBA financial aid data, HIPAA data through our BVHN health partner, and PII covered by Texas breach law, the notification deadlines are not the same across data types and people need to know which clock starts. Use the materials below to find the plan gaps and build a notification matrix, and defend your reasoning with the evidence.",
      objectives: ["Identify the missing roles, severity levels, and phases in the IR plan", "Map each regulated data type to its governing law and notification deadline", "Recommend the fixes that most improve response readiness"],
      tactics: ["NIST SP 800-61", "Breach notification"]
    },
    dossier: [
      { title: "IR plan gaps", bullets: [
        "No incident commander or single decision-maker is named, which is why the phishing incident sat for two days.",
        "No severity or classification levels are defined, so every alert is triaged the same way with no escalation trigger.",
        "The plan covers detection and containment but skips the SP 800-61 phases of preparation, post-incident lessons learned, and clear eradication and recovery steps.",
        "No on-call rotation or contact list exists, so after hours there is no defined responder.",
        "Breach notification is not mentioned at all, so responders do not know which laws apply or what the deadlines are."
      ] },
      { title: "Breach-notification matrix", intro: "Which law governs each data type and the notification deadline that applies.",
        table: { headers: ["Data type", "Governing law", "Notify whom", "Deadline"], rows: [
          ["Student education records", "FERPA", "Affected students; ED if required", "Without unreasonable delay (no fixed federal clock)"],
          ["Student financial aid data", "GLBA / FTC Safeguards Rule", "FTC for events affecting 500+ people", "As soon as possible, within 30 days of discovery"],
          ["Patient health data (BVHN partner)", "HIPAA Breach Notification Rule", "Affected individuals and HHS", "Without unreasonable delay, no later than 60 days"],
          ["Texas resident PII", "Texas Identity Theft Enforcement and Protection Act", "Affected Texans; Texas AG if 250+ residents", "Without unreasonable delay, and within 60 days"]
        ] } },
      { title: "SP 800-61 phases", paras: [
        "NIST SP 800-61 organizes incident response into preparation, detection and analysis, containment, eradication and recovery, and post-incident activity. A plan that only covers detection and containment is missing the preparation that makes response fast and the lessons-learned step that keeps the next incident from repeating the last. Defined severity levels and a named incident commander are part of preparation and are what let responders escalate without hesitating."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Revised IR plan and notification matrix (Word document)", "Add the missing roles, severity levels, and SP 800-61 phases, and include a notification matrix mapping each data type to its law and deadline."],
      ["Executive brief (Word document)", "One page for leadership on the most dangerous gaps and the shortest notification deadline the college must be ready to meet."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your IR plan gaps and notification matrix to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What framework should structure the IR plan review?", options: [
          "NIST SP 800-61, with its full lifecycle of phases.",
          "The fire evacuation plan.",
          "The vendor's marketing checklist."
        ], correct: 0, rationale: "SP 800-61 is the standard incident response lifecycle, which the correct option names. A fire plan and a vendor checklist do not cover detection, containment, eradication, recovery, and lessons learned." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "The phishing incident sat unworked for two days. Which plan gap most directly caused that?", options: [
          "The plan covered ransomware in detail but never named phishing.",
          "No incident commander or single decision-maker was named.",
          "Backups were not encrypted."
        ], correct: 1, rationale: "With no one clearly in charge, the incident had no owner and stalled, which the correct option identifies. Font choice is irrelevant and backup encryption is a different control that does not assign response ownership." },
        { id: "p2b", prompt: "Every alert is triaged the same way because no severity levels exist. Why does that matter?", options: [
          "Without severity levels there is no trigger to escalate a serious incident, so a major event gets the same slow handling as a minor one.",
          "It does not matter as long as someone eventually looks at each alert.",
          "It only matters for compliance paperwork, not for real response."
        ], correct: 0, rationale: "Severity levels are what drive escalation, so the correct option explains why their absence is dangerous. Treating all alerts the same lets a major incident languish, and severity is an operational need, not just paperwork." }
      ]},
      { phase: "Phases", steps: [
        { id: "p3", prompt: "The plan covers detection and containment only. Which SP 800-61 phases are most important to add?", options: [
          "More detection tooling and a longer containment checklist.",
          "Preparation and post-incident lessons learned, plus clear eradication and recovery steps.",
          "Nothing, those two phases are enough."
        ], correct: 1, rationale: "Preparation makes response fast and lessons learned prevents repeats, and eradication and recovery are needed to fully close an incident, all named in the correct option. Adding more of what already exists does not fill the missing lifecycle phases." }
      ]},
      { phase: "Notify", steps: [
        { id: "p4", prompt: "A breach exposes student education records, financial aid data, and BVHN patient data. Which deadline must the college be ready to meet first?", options: [
          "FERPA's, because it has no fixed clock.",
          "Whichever is most convenient to staff.",
          "The shortest applicable deadline, which is the GLBA 30-day window for affected aid data, ahead of HIPAA's 60-day outer limit for the health data."
        ], correct: 2, rationale: "When several laws apply you plan to the strictest, which the correct option does by citing the GLBA 30-day window as shorter than HIPAA's 60 days. FERPA's lack of a fixed clock does not make it the binding deadline, and convenience is never the standard." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "What is the single most valuable readiness fix to recommend first?", options: [
          "Buy a new SIEM appliance.",
          "Print the plan and file it.",
          "Name an incident commander and define severity levels so incidents get owned and escalated immediately."
        ], correct: 2, rationale: "Ownership and severity levels directly fix the failure that let the phishing incident sit for two days, which is the correct option. New tooling does not assign responsibility, and filing the plan does nothing to change behavior." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which plan gap most directly caused the two-day delay?", type: "single", options: [
        "No incident commander was named.",
        "The backups were stale.",
        "The plan was too long.",
        "There was no SIEM."
      ], answer: 0, points: 15, explain: "With no single decision-maker, the incident had no owner and stalled. The other items are real concerns but did not cause the ownership failure." },
      { id: "q2", prompt: "Select the two SP 800-61 phases the current plan is missing.", type: "multi", options: [
        "Preparation.",
        "Post-incident lessons learned.",
        "Detection and analysis.",
        "Containment."
      ], answer: [0, 1], points: 15, explain: "The plan already covers detection and containment but skips preparation and lessons learned, which are the phases that make response fast and prevent repeats." },
      { id: "q3", prompt: "A breach touches aid data and BVHN patient data. Which deadline drives readiness?", type: "single", options: [
        "FERPA's, since it has no fixed clock.",
        "A 90-day window of the college's choosing.",
        "The GLBA 30-day window, as the shortest applicable deadline.",
        "No deadline applies to a college."
      ], answer: 2, points: 15, explain: "When multiple laws apply you plan to the strictest. GLBA's 30 days is shorter than HIPAA's 60-day limit, so it sets the readiness bar." },
      { id: "q4", prompt: "Which data type carries a HIPAA notification obligation for the college?", type: "single", options: [
        "Patient health data handled through the BVHN partner.",
        "Student grades.",
        "The course catalog.",
        "The campus map."
      ], answer: 0, points: 10, explain: "HIPAA applies to the patient health data the college handles through its BVHN health partner. Grades fall under FERPA and the catalog and map are public." }
    ],
    hints: ["Match the SP 800-61 lifecycle against the plan and list the missing phases. Preparation and lessons learned are the usual gaps.", "The two-day delay points straight at a missing owner. Name an incident commander and define severity.", "When several breach laws apply, plan to the shortest deadline. Compare the GLBA, HIPAA, and Texas clocks."],
    answerKey: { rootCause: "The IR plan names no incident commander and defines no severity levels, which is why a phishing incident sat unworked for two days, and it covers only detection and containment while skipping the SP 800-61 preparation, eradication and recovery, and lessons-learned phases. It also ignores breach notification, even though the college must meet FERPA, GLBA, HIPAA, and Texas deadlines, the shortest of which is the GLBA 30-day window. The first fixes are naming an incident commander, defining severity levels, and adding a notification matrix keyed to the strictest applicable deadline.", expectedIOCs: [], containment: ["Name an incident commander and define severity and escalation levels", "Add the missing SP 800-61 phases of preparation, eradication and recovery, and post-incident lessons learned", "Build a notification matrix mapping FERPA, GLBA, HIPAA, and Texas data to their deadlines and plan to the shortest"] },
    debrief: "An incident response plan fails the moment no one knows who is in charge or what clock is running. This plan had both problems: no incident commander and no breach deadlines. A strong submission restores the full SP 800-61 lifecycle, assigns ownership and severity, and builds a notification matrix that plans to the strictest deadline across FERPA, GLBA, HIPAA, and Texas law."
  });

  SCN.push({
    id: "SC-GRC-10", title: "Security Awareness Program Assessment", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-aware-3010",
    briefing: {
      from: "CISO", subject: "Assess the security awareness program",
      body: "We run quarterly phishing simulations and require annual training, but no one has checked whether any of it is actually working. Leadership wants an honest assessment of the awareness program against NIST SP 800-50 before the next budget cycle. The latest simulation went to about 1,400 staff and the campus-wide click rate was 14%, but the numbers hide a serious problem: one department clicks at more than double the campus rate while barely reporting anything. Training completion also varies a lot by group, and our simulation history shows the campus average improving while that one department gets worse. Use the materials below to measure the program with real metrics, find the high-risk group, and recommend specific, measurable improvements. Defend your conclusions with the data, not assumptions.",
      objectives: ["Measure the program with real click, report, and completion metrics", "Find the high-risk group the campus average is hiding", "Recommend specific, owned, measurable improvements"],
      tactics: ["NIST SP 800-50"]
    },
    dossier: [
      { title: "Latest phishing simulation by department", intro: "Click rate and report rate from the most recent campus-wide simulation.",
        table: { headers: ["Department", "Staff", "Click rate", "Report rate"], rows: [
          ["Finance and Bursar", "120", "31%", "6%"],
          ["Faculty", "520", "15%", "22%"],
          ["IT", "60", "4%", "71%"],
          ["Admissions", "180", "12%", "34%"],
          ["Facilities", "140", "18%", "9%"],
          ["Campus-wide average", "1,400", "14%", "28%"]
        ] } },
      { title: "Training completion and history", intro: "Annual training completion by group and the last four simulation click rates.",
        table: { headers: ["Group", "Training completion", "4 quarters ago", "Latest"], rows: [
          ["Finance and Bursar", "58%", "24%", "31%"],
          ["Faculty", "81%", "19%", "15%"],
          ["IT", "100%", "7%", "4%"],
          ["Campus-wide", "79%", "20%", "14%"]
        ] } },
      { title: "Program context", bullets: [
        "Industry benchmarks for a mature program are a click rate under 10% and a report rate above 20%.",
        "The campus-wide click rate is improving, from 20% four quarters ago to 14% now, but Finance and Bursar moved the wrong way, from 24% to 31%.",
        "Finance and Bursar handle tuition payments and aid disbursements, so a successful phish there reaches money and PII directly.",
        "Training is the same generic module for everyone, with no role-based content for high-risk groups.",
        "A high report rate is active defense: IT reports 71% of simulations, which is how the SOC gets early warning."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Awareness program assessment (Word or Excel)", "Report the metrics by department, the gaps versus benchmarks, the high-risk group, and recommendations with owners and target metrics."],
      ["Executive brief (Word document)", "One page for leadership on program maturity and the single highest-value improvement to fund."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the program metrics and your recommendations to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What standard frames a security awareness program assessment?", options: [
          "The student code of conduct.",
          "NIST SP 800-50, covering awareness, training, and education.",
          "The IT change management policy."
        ], correct: 1, rationale: "SP 800-50 is the framework for building and measuring an awareness program, which the correct option names. A parking policy and a sales deck are not assessment standards." }
      ]},
      { phase: "Measure", steps: [
        { id: "p2", prompt: "Beyond the click rate, which metric best shows a healthy security culture?", options: [
          "The phishing report rate, because reporting is active defense that warns the SOC.",
          "The number of training posters printed.",
          "The total hours of training scheduled."
        ], correct: 0, rationale: "Reporting is the active behavior that gives the SOC early warning, as IT's 71% shows, and the correct option captures that. Posters printed and hours scheduled measure activity, not whether people actually engage." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p3", prompt: "The campus click rate is 14% but Finance and Bursar is at 31% and getting worse. What does this mean?", options: [
          "Finance and Bursar is a high-risk group that the average hides, and it handles money and PII, so it needs targeted attention.",
          "Nothing, the campus average is within range.",
          "The simulation must be miscalibrated for Finance."
        ], correct: 0, rationale: "Risk is uneven, and the correct option recognizes that the average masks a group clicking at more than double the campus rate while trending worse. Because Finance handles tuition and aid, the impact of a click is high. There is no evidence the simulation is broken." },
        { id: "p3b", prompt: "Finance and Bursar also has the lowest training completion at 58% while IT is at 100%. How should you read that alongside its 31% click rate?", options: [
          "The low completion is unrelated to the click rate and should be ignored.",
          "It proves training does not work, so completion should be dropped as a metric.",
          "The low completion is a likely contributor to the high click rate, so closing the training gap is part of the fix, not a separate issue."
        ], correct: 2, rationale: "The group with the worst click rate also has the worst completion, so the correct option ties them together as a fixable root cause. Dismissing the link ignores the pattern, and one weak group does not prove training useless when IT's high completion pairs with the lowest click rate." }
      ]},
      { phase: "Recommend", steps: [
        { id: "p4", prompt: "Which recommendation is strongest?", options: [
          "Tell everyone to be more careful.",
          "Role-based phishing training for Finance and Bursar with a follow-up simulation and targets of under 10% clicks and over 20% reporting.",
          "Print more awareness posters across campus."
        ], correct: 1, rationale: "A strong recommendation is specific, owned, and measurable, and it aims at the evidenced high-risk group, which the correct option does. A general plea and more posters are neither targeted nor measurable." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "What should the executive brief give leadership?", options: [
          "Raw simulation logs to read through.",
          "An apology for the click rate.",
          "A clear read on program maturity versus benchmarks and the single highest-value improvement to fund."
        ], correct: 2, rationale: "Leadership funds priorities, so the correct option gives them maturity against benchmarks and the top improvement. Raw logs are not a decision aid and an apology is not an action." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which department is the clear high-risk group?", type: "single", options: [
        "IT, because it has the most training.",
        "Faculty, because it is the largest group.",
        "Admissions, because it has an average click rate.",
        "Finance and Bursar, with a 31% click rate, a 6% report rate, and a worsening trend."
      ], answer: 3, points: 15, explain: "Finance and Bursar clicks at more than double the campus rate, barely reports, is trending worse, and handles money and PII. That combination makes it the high-risk group." },
      { id: "q2", prompt: "Why does the report rate matter as much as the click rate?", type: "single", options: [
        "It measures how many posters were printed.",
        "Reporting is active defense that gives the SOC early warning.",
        "It has no real value.",
        "It only matters for IT."
      ], answer: 1, points: 15, explain: "A high report rate means people actively flag threats, which warns the SOC early. IT's 71% report rate is why it catches campaigns fast." },
      { id: "q3", prompt: "Select the two findings that show the program is not mature for Finance and Bursar.", type: "multi", options: [
        "A 31% click rate, well above the under-10% benchmark.",
        "A 6% report rate, well below the over-20% benchmark.",
        "A 100% training completion rate.",
        "A click rate that improved over four quarters."
      ], answer: [0, 1], points: 15, explain: "Finance's high click rate and low report rate both miss the maturity benchmarks. The other two options describe healthy results that do not apply to Finance." },
      { id: "q4", prompt: "Which recommendation is the strongest?", type: "single", options: [
        "Ask everyone to be more careful.",
        "Print more posters.",
        "Role-based training for Finance with a follow-up simulation and measurable targets.",
        "Wait and re-measure next year."
      ], answer: 2, points: 10, explain: "The strongest recommendation is specific, owned, measurable, and aimed at the evidenced high-risk group. The others are vague or do nothing." }
    ],
    hints: ["The campus average hides the risk. Break the numbers down by department to find the outlier.", "Measure reporting, not just clicking. A high report rate is active defense that warns the SOC.", "Recommendations need an owner and a target metric. Aim the effort where the clicks and the money both are."],
    answerKey: { rootCause: "The awareness program runs but is unmeasured, and the 14% campus click rate hides a serious problem: Finance and Bursar clicks at 31% with only a 6% report rate, is trending worse over four quarters, and handles tuition and aid, so a phish there reaches money and PII directly. Training is generic with no role-based content for high-risk groups, and Finance also has the lowest completion at 58%. The highest-value fix is role-based training for Finance and Bursar with a follow-up simulation and measurable targets of under 10% clicks and over 20% reporting.", expectedIOCs: [], containment: ["Break the metrics down by department and report against the under-10% click and over-20% report benchmarks", "Deliver role-based phishing training to Finance and Bursar and run a follow-up simulation with measurable targets", "Brief leadership on program maturity and fund the targeted improvement as the top priority"] },
    debrief: "Awareness training is only worth funding if it changes behavior, and the only way to know is to measure it by group. The campus average looked fine while Finance and Bursar, the department closest to the money, got worse. A strong submission breaks the data down, names the high-risk group from the evidence, and recommends targeted, measurable training rather than another generic module."
  });

SCN.push({
    id: "SC-GRC-11", title: "Access Governance and Least-Privilege Review", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-access-3011",
    briefing: {
      from: "CISO", subject: "Least-privilege review of Banner access",
      body: "Access in Banner has grown for years and no one has pruned it. The system holds records for about 38,000 students, and access now spans 2,140 active accounts across registrar, advising, bursar, and IT. A recent audit flagged 230 accounts that belong to separated employees, a records clerk with full Banner administrator rights, and shared logins used by an entire office. The last access recertification ran 19 months ago, well past our annual policy. Work from the materials below: pair each finding with the access risk it creates, decide which accounts to disable or reduce, and set a recurring recertification cadence with named owners. Be ready to defend why each change is least privilege and not just cleanup for its own sake.",
      objectives: ["Find over-privileged, orphaned, and stale accounts in the materials", "Pair each finding with the least-privilege control it violates", "Recommend a cleanup and a recurring recertification cadence with owners"],
      tactics: ["NIST SP 800-53 AC", "Least Privilege"]
    },
    dossier: [
      { title: "Access review findings", intro: "Results of the audit export against the 2,140 active Banner accounts.",
        table: { headers: ["Finding", "Count", "Access risk"], rows: [
          ["Orphaned accounts of separated employees", "230", "High: unmonitored standing access, never disabled"],
          ["Over-privileged accounts (rights beyond duties)", "47", "High: blast radius far larger than the job needs"],
          ["Shared or generic logins (no named owner)", "12", "High: no individual accountability, no clean audit trail"],
          ["Accounts unused for 90+ days but still enabled", "186", "Medium: dormant attack surface"],
          ["Service accounts with interactive logon allowed", "9", "Medium: should be non-interactive only"]
        ] } },
      { title: "Notable over-privilege examples", bullets: [
        "A records clerk in admissions holds the full Banner Administrator role. Her duties only require read and update on application records.",
        "Three student workers in the bursar's office share one login that has refund-posting rights.",
        "Two former IT contractors retain domain administrator membership 14 months after their contracts ended.",
        "The advising office uses one generic account, advise1, for all 22 advisors, so individual actions cannot be traced."
      ] },
      { title: "Governance state", bullets: [
        "Policy requires annual manager recertification of access. The last recertification completed 19 months ago.",
        "There is no automated link between HR separation and account disablement. Disabling is manual and ad hoc.",
        "Role definitions exist on paper but are not enforced in Banner, so grants are made one at a time by request."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Access review findings (Word or Excel)", "One row per finding from the materials: the account or group, the right it holds, the duty it should map to, the recommended change (disable, reduce, or convert to named accounts), and an owner."],
      ["Least-privilege remediation plan (Word document)", "Scope, method, and recommendations in your own words against NIST SP 800-53 AC. Order the fixes by risk and justify each against the materials."],
      ["Executive brief (Word document)", "One page for leadership: the top access risks, the first cleanup to fund, and the recertification cadence you recommend."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the access findings to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Which principle should drive every decision in this review?", options: [
          "Convenience: keep broad access so no one is ever blocked.",
          "Tenure: long-serving staff keep what they have earned.",
          "Least privilege: each account holds only the access its job duties require."
        ], correct: 2, rationale: "Least privilege ties access to duties and limits the blast radius of a compromised account. Convenience and tenure are not access-control principles and both grow risk." }
      ]},
      { phase: "Measure", steps: [
        { id: "p2", prompt: "From the findings table, which single category represents the largest count of standing unmonitored access?", options: [
          "The 230 orphaned accounts of separated employees.",
          "The 9 service accounts with interactive logon.",
          "The 12 shared or generic logins."
        ], correct: 0, rationale: "At 230 accounts, separated-employee access is the largest unmonitored standing-access category in the table. The other two are real risks but far smaller in count." },
        { id: "p3", prompt: "The advising office uses one generic account, advise1, for all 22 advisors. What is the core control problem?", options: [
          "It saves on licensing.",
          "There is no individual accountability, so actions cannot be traced to a person.",
          "Nothing, as long as the password is strong."
        ], correct: 1, rationale: "Shared accounts break individual accountability and the audit trail. A strong password does not fix attribution, and saving licensing is not a security justification." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p4", prompt: "A records clerk holds the full Banner Administrator role but only needs read and update on application records. How should you classify and treat this?", options: [
          "Appropriate, since admin access is simpler to manage.",
          "Over-privileged: reduce her access to the read and update rights her duties require.",
          "A reward for reliability that should stay in place."
        ], correct: 1, rationale: "Access far beyond duties is over-privilege. The fix is to reduce it to the role her job needs, not to leave admin in place for simplicity or as a reward." }
      ]},
      { phase: "Recommend", steps: [
        { id: "p5", prompt: "What control most reliably prevents access from creeping back after this cleanup?", options: [
          "A one-time cleanup and no further action.",
          "Hoping managers report changes voluntarily.",
          "Periodic manager-led recertification on a fixed cadence, with HR-triggered disablement."
        ], correct: 2, rationale: "Recurring recertification plus automated disablement on separation keeps access aligned to duties over time. A one-time cleanup decays, and voluntary reporting is not a control." }
      ]},
      { phase: "Report", steps: [
        { id: "p6", prompt: "What is the single most urgent action to put first in the leadership brief?", options: [
          "Disable the 230 separated-employee accounts and the two ex-contractor domain admins immediately.",
          "Rewrite the paper role definitions before touching any account.",
          "Convert the 12 shared logins to named accounts next quarter."
        ], correct: 0, rationale: "Standing access for people who have left, especially domain admin, is the highest and most immediate risk. Role rewrites and shared-account conversion matter but do not stop an unmonitored privileged account today." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Per the findings table, how many active accounts belong to separated employees?", type: "single", options: [
        "47",
        "230",
        "186",
        "12"
      ], answer: 1, points: 15, explain: "The findings table lists 230 orphaned accounts of separated employees. 47 are over-privileged, 186 are dormant, and 12 are shared logins." },
      { id: "q2", prompt: "Select the two findings that most violate least privilege and demand reduction, not just disablement.", type: "multi", options: [
        "A records clerk holding full Banner Administrator rights.",
        "Nightly backups of the access export.",
        "Two ex-contractors retaining domain administrator membership.",
        "A public list of office hours."
      ], answer: [0, 2], points: 15, explain: "The over-privileged clerk and the standing domain-admin contractors are excessive privilege that must be reduced or removed. Backups and office hours are not access findings." },
      { id: "q3", prompt: "Why is the generic advise1 account a governance problem beyond password strength?", type: "single", options: [
        "It breaks individual accountability, so no action can be traced to one advisor.",
        "It uses too much disk space.",
        "It is slower to log in with."
      ], answer: 0, points: 10, explain: "Shared logins destroy attribution and the audit trail regardless of password strength." },
      { id: "q4", prompt: "What single control best prevents access creep from returning over time?", type: "single", options: [
        "A one-time spreadsheet cleanup.",
        "Buying more licenses.",
        "Recurring manager recertification plus HR-triggered disablement."
      ], answer: 2, points: 10, explain: "Recertification on a cadence, paired with automated disablement on separation, keeps access tied to duties as people and roles change." }
    ],
    hints: ["Read the findings table by count. The biggest standing-access risk is the largest unmonitored group.", "Tie every grant back to a real job duty. If the duty is narrow, the access should be too.", "A one-time cleanup decays. Recertification and HR-triggered disablement keep it clean."],
    answerKey: { rootCause: "Years of unpruned access left 230 orphaned accounts, 47 over-privileged accounts, shared logins, and dormant access in Banner, with no recertification in 19 months and no HR-triggered disablement. The fix disables separated-employee and ex-contractor access first, reduces over-privileged roles to job duties, replaces shared logins with named accounts, and establishes recurring manager recertification.", expectedIOCs: [], containment: ["Disable the 230 separated-employee accounts and the two ex-contractor domain admins immediately", "Reduce over-privileged accounts to their job duties and replace shared logins with named accounts", "Establish annual manager recertification and automated disablement on HR separation"] },
    debrief: "Access governance is unglamorous and high value. Most breaches get worse because a compromised account held far more access than the job needed. The materials point to one clearly highest risk, standing privileged access for people who have left, and a durable fix, least privilege backed by recertification and HR-triggered disablement."
  });

  SCN.push({
    id: "SC-GRC-12", title: "Cloud Security Posture Review: Microsoft 365", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-cloud-3012",
    briefing: {
      from: "CISO", subject: "Posture review of the college Microsoft 365 tenant",
      body: "The college runs email, files, and identity for about 41,000 students and staff in one Microsoft 365 tenant. A consultant pulled the tenant configuration and the numbers are concerning: MFA covers only 68% of accounts, legacy authentication is still enabled, there are 19 global administrators, and external sharing defaults to anyone with the link. The unified audit log is on, which is the one bright spot. Measure the tenant against the CIS Microsoft 365 benchmark using the table below, decide which gaps are highest risk, and recommend a prioritized fix order. Be ready to defend why your first two fixes beat the others on risk, not just on ease.",
      objectives: ["Measure the tenant against the CIS benchmark in the materials", "Identify the gaps that most increase the risk of account takeover", "Recommend a prioritized, specific hardening order with justification"],
      tactics: ["CIS Benchmarks", "NIST SP 800-53"]
    },
    dossier: [
      { title: "Tenant configuration versus CIS benchmark", intro: "Current settings compared to the CIS Microsoft 365 Foundations benchmark.",
        table: { headers: ["Control", "Current", "Benchmark", "Gap"], rows: [
          ["MFA coverage of accounts", "68%", "100% (all users)", "Yes: 32% of accounts have no MFA"],
          ["Legacy authentication", "Enabled", "Blocked", "Yes: legacy auth bypasses MFA entirely"],
          ["Global administrators", "19", "2 to 4, plus break-glass", "Yes: excessive admin sprawl"],
          ["External sharing default", "Anyone with the link", "Authenticated or specific people", "Yes: anonymous links to org files"],
          ["Unified audit log", "On", "On", "No: meets benchmark"]
        ] } },
      { title: "Identity and sign-in context", bullets: [
        "Sign-in logs show 31 successful basic-authentication logons in the last 30 days, all on legacy protocols that skip MFA.",
        "Of the 19 global admins, 11 have not signed in as admin in over 90 days.",
        "No conditional access policy currently blocks legacy authentication or enforces MFA for all users.",
        "Break-glass emergency accounts exist but are mixed in with the 19 standing global admins."
      ] },
      { title: "Sharing and data exposure", bullets: [
        "A scan found 1,460 SharePoint and OneDrive items shared by anonymous link, including 38 with the word payroll or SSN in the file name.",
        "External sharing is unrestricted by domain, so links work for any recipient anywhere.",
        "Data loss prevention policies are not configured for the tenant."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Posture review findings (Word or Excel)", "One row per gap from the table: the control, the current state, the benchmark, the risk, and the specific setting change, in priority order."],
      ["Hardening plan (Word document)", "Scope, method, and recommendations in your own words against the CIS benchmark and NIST SP 800-53. Justify the fix order by risk."],
      ["Executive brief (Word document)", "One page for leadership: the top tenant risks and the first two fixes to make this week."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the posture gaps to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What should you measure the tenant against to make findings defensible?", options: [
          "Whatever the last admin happened to prefer.",
          "A competing college's tenant settings.",
          "A recognized standard like the CIS Microsoft 365 benchmark."
        ], correct: 2, rationale: "A published benchmark gives an objective, defensible standard. Personal preference and another org's tenant are neither objective nor authoritative." }
      ]},
      { phase: "Measure", steps: [
        { id: "p2", prompt: "From the table, which gap most directly defeats MFA even where MFA is enabled?", options: [
          "External sharing set to anyone with the link.",
          "Legacy authentication still enabled.",
          "Nineteen global administrators."
        ], correct: 1, rationale: "Legacy auth protocols do not support MFA, so they bypass it entirely. The sign-in logs even show 31 basic-auth logons. Sharing and admin sprawl are serious but do not bypass MFA." },
        { id: "p3", prompt: "MFA covers 68% of accounts. What does the 32% gap mean for risk?", options: [
          "Roughly a third of accounts can be taken over with a stolen password alone.",
          "It is acceptable because most users are covered.",
          "It only matters for student accounts."
        ], correct: 0, rationale: "Any account without MFA falls to a single stolen or sprayed password. A third of the tenant unprotected is a large takeover surface, not an acceptable remainder." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p4", prompt: "Nineteen global admins, 11 inactive for 90+ days, with break-glass mixed in. How should you treat this?", options: [
          "Keep all 19 for redundancy.",
          "Add more admins so no one is ever blocked.",
          "Reduce to a few active admins and separate, secure dedicated break-glass accounts."
        ], correct: 2, rationale: "Admin sprawl is attack surface. Reduce to a handful of active admins and keep break-glass accounts separate and tightly controlled. Adding admins makes it worse." }
      ]},
      { phase: "Recommend", steps: [
        { id: "p5", prompt: "Leadership asks for the first two fixes by risk. Which pair do you recommend?", options: [
          "Configure DLP, then rename the tenant.",
          "Block legacy authentication, then enforce MFA for all users.",
          "Reduce admins, then write new documentation."
        ], correct: 1, rationale: "Blocking legacy auth closes the MFA bypass and enforcing MFA everywhere closes the 32% gap. Together they break the account-takeover path. DLP and admin reduction follow but are lower on the takeover-risk order." }
      ]},
      { phase: "Report", steps: [
        { id: "p6", prompt: "Which finding should the brief explicitly call out as already meeting the benchmark?", options: [
          "The unified audit log is on.",
          "External sharing is set to anyone with the link.",
          "There are 19 global administrators."
        ], correct: 0, rationale: "The unified audit log is the one control that meets the benchmark and gives investigators evidence. The other two are open gaps, not strengths." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Per the configuration table, what is the tenant's current MFA coverage?", type: "single", options: [
        "100%",
        "32%",
        "0%",
        "68%"
      ], answer: 3, points: 15, explain: "The table lists current MFA coverage at 68%, leaving 32% of accounts unprotected against the 100% benchmark." },
      { id: "q2", prompt: "Select the two gaps that most directly enable account takeover.", type: "multi", options: [
        "Legacy authentication enabled.",
        "Unified audit log on.",
        "MFA missing on 32% of accounts.",
        "A configured DLP policy."
      ], answer: [0, 2], points: 15, explain: "Legacy auth bypasses MFA and the 32% MFA gap leaves accounts open to a stolen password. The audit log is a strength and DLP is not even configured here." },
      { id: "q3", prompt: "Why is legacy authentication a top-priority gap even though MFA is partly deployed?", type: "single", options: [
        "It is slow.",
        "Legacy protocols do not support MFA, so they bypass it entirely.",
        "It costs extra licensing."
      ], answer: 1, points: 10, explain: "Legacy auth skips MFA by design, which is why the logs show 31 basic-auth logons. Blocking it is the first fix." },
      { id: "q4", prompt: "Which control in the table already meets the CIS benchmark?", type: "single", options: [
        "Unified audit log.",
        "External sharing default.",
        "Global administrator count."
      ], answer: 0, points: 10, explain: "The unified audit log is on and meets the benchmark, giving investigators an evidence trail. The others are open gaps." }
    ],
    hints: ["Measure against the CIS benchmark so every finding is defensible.", "Anything that bypasses MFA, like legacy auth, ranks above everything else.", "The audit log is your one strength. Call it out and keep it on."],
    answerKey: { rootCause: "The M365 tenant has legacy authentication enabled, only 68% MFA coverage, 19 global admins, and external sharing open to anyone with the link, while the unified audit log meets the benchmark. The evidenced top risk is account takeover via the MFA bypass and the MFA gap, so the first fixes are blocking legacy auth and enforcing MFA for all users.", expectedIOCs: [], containment: ["Block legacy authentication and enforce MFA for all users first", "Reduce global admins to a few active accounts and separate secured break-glass accounts", "Restrict external sharing to authenticated or specific people and remediate anonymous links"] },
    debrief: "Cloud posture work is about closing the defaults attackers love: legacy auth, admin sprawl, and open sharing. Benchmark the tenant, fix the MFA-bypassing gaps first, and report the few changes that matter most. The audit log being on is the one thing already done right."
  });

  SCN.push({
    id: "SC-GRC-13", title: "NIST 800-171 / CUI Assessment", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-cui-3013",
    briefing: {
      from: "CISO", subject: "800-171 readiness for federal research and aid data",
      body: "A new federal research grant and certain student aid records count as Controlled Unclassified Information, so NIST SP 800-171 now applies to the systems that handle them. A walkthrough found CUI in four places, including a shared drive and email, and several control families are only partly met. The most serious issues are CUI emailed in clear text to personal accounts and a weak network boundary between the research lab and the general campus network. Work from the materials below: confirm where the CUI lives, rate each control family's status, and record every gap in a plan of action and milestones with owners and dates. Be ready to defend which gap you remediate first and why.",
      objectives: ["Confirm where CUI is created, stored, and transmitted", "Rate each 800-171 control family against the materials", "Record gaps in a POA&M and justify the first remediation"],
      tactics: ["NIST SP 800-171", "CUI"]
    },
    dossier: [
      { title: "CUI location inventory", intro: "Where the walkthrough found CUI across college systems.",
        table: { headers: ["Location", "CUI present", "Protection in place", "Concern"], rows: [
          ["Research lab shared drive", "Grant research data", "Local NTFS permissions only", "No encryption at rest, broad group access"],
          ["Faculty email", "Aid and grant records", "TLS in transit only sometimes", "CUI emailed in clear text to personal accounts"],
          ["Financial aid system", "Aid CUI", "MFA and role-based access", "Adequate, minor logging gap"],
          ["Personal USB drives", "Copies of grant data", "None", "Unencrypted removable media, untracked"]
        ] } },
      { title: "Control family status", intro: "Self-assessment against selected 800-171 control families.",
        table: { headers: ["Control family", "Status", "Key gap"], rows: [
          ["Access Control (3.1)", "Partial", "Broad shared-drive groups, no least privilege on CUI"],
          ["Media Protection (3.8)", "Not met", "Unencrypted USB copies, no media controls"],
          ["System and Comms Protection (3.13)", "Not met", "Weak boundary between lab and campus, CUI in clear-text email"],
          ["Audit and Accountability (3.3)", "Partial", "Aid system logging incomplete"],
          ["Identification and Authentication (3.5)", "Met", "MFA enforced on the aid system"]
        ] } },
      { title: "Boundary and transmission notes", bullets: [
        "The research lab sits on the flat general campus VLAN with no firewall segmentation, so any campus host can reach the lab drive.",
        "A sample of 14 faculty emails containing grant data showed 9 sent without enforced encryption, some to gmail and yahoo addresses.",
        "There is no current System Security Plan and no POA&M, both of which the grant requires."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["800-171 gap assessment and POA&M (Word or Excel)", "One row per gap from the materials: the control family, the gap, the risk, the planned fix, an owner, and a due date."],
      ["Assessment report (Word document)", "Scope, method, the CUI inventory, control-family status, and recommendations in your own words against NIST SP 800-171. Justify the first remediation."],
      ["Executive brief (Word document)", "One page for leadership: the CUI risk, the grant obligation, and the cost of getting compliant."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the CUI scope and gaps to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What is the first step of an 800-171 assessment?", options: [
          "Find where CUI is created, stored, and transmitted.",
          "Buy new laptops for the research lab.",
          "Rename the campus network."
        ], correct: 0, rationale: "You cannot protect CUI you have not located. The inventory of where CUI lives and flows comes first. Hardware and renaming are not scoping." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "How is NIST SP 800-171 organized?", options: [
          "As a single pass-or-fail checkbox.",
          "As control families covering access, audit, media, comms protection, and more.",
          "As an optional set of suggestions."
        ], correct: 1, rationale: "800-171 is organized into control families derived from 800-53 and tailored for CUI in nonfederal systems. It is neither a single checkbox nor optional." },
        { id: "p3", prompt: "From the status table, which control family is most clearly Not met and tied to the worst transmission gap?", options: [
          "Identification and Authentication (3.5).",
          "Audit and Accountability (3.3).",
          "System and Communications Protection (3.13)."
        ], correct: 2, rationale: "3.13 is Not met and covers the weak lab-to-campus boundary and the clear-text CUI email. I&A is Met, and 3.3 is only Partial." }
      ]},
      { phase: "Gaps", steps: [
        { id: "p4", prompt: "CUI emailed in clear text to a personal gmail account is best described as:", options: [
          "A control gap: CUI must be encrypted in transit and kept within authorized systems.",
          "Acceptable if it is faster for the researcher.",
          "Encouraged, to keep a personal backup."
        ], correct: 0, rationale: "CUI must be protected in transit and stay within authorized boundaries. Sending it unencrypted to a personal account violates both. Speed and personal backups are not justifications." }
      ]},
      { phase: "Plan", steps: [
        { id: "p5", prompt: "How should every identified gap be tracked?", options: [
          "On a whiteboard that gets erased.",
          "In a plan of action and milestones with owners and due dates.",
          "Verbally in meetings."
        ], correct: 1, rationale: "A POA&M is the standard, grant-required way to track 800-171 gaps to closure with accountability. Whiteboards and verbal notes are not auditable." }
      ]},
      { phase: "Report", steps: [
        { id: "p6", prompt: "Which gap is the most defensible first remediation?", options: [
          "Improve the aid system's minor logging gap.",
          "Replace all faculty laptops.",
          "Stop clear-text CUI email and segment the lab network, the worst transmission and boundary risks."
        ], correct: 2, rationale: "The clear-text email and flat-network boundary are the most exposed CUI paths and map to the Not-met 3.13 family. The logging gap is minor and a laptop refresh is not targeted at the top risk." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What does NIST SP 800-171 protect?", type: "single", options: [
        "Only classified national security data.",
        "Public marketing websites.",
        "Internal-only HR memos.",
        "Controlled Unclassified Information in nonfederal systems."
      ], answer: 3, points: 15, explain: "800-171 is the control set for CUI handled in nonfederal systems, like the college's grant and aid data." },
      { id: "q2", prompt: "Per the control-family table, select the two families marked Not met.", type: "multi", options: [
        "Media Protection (3.8).",
        "Identification and Authentication (3.5).",
        "System and Communications Protection (3.13).",
        "Access Control (3.1)."
      ], answer: [0, 2], points: 15, explain: "Media Protection and System and Communications Protection are Not met. I&A is Met and Access Control is only Partial." },
      { id: "q3", prompt: "CUI emailed in clear text to a personal account violates which requirement most directly?", type: "single", options: [
        "Protection of CUI in transit and within authorized boundaries.",
        "Records retention scheduling.",
        "Software licensing terms."
      ], answer: 0, points: 10, explain: "CUI must be encrypted in transit and kept within authorized systems, both of which clear-text personal email breaks." },
      { id: "q4", prompt: "How are 800-171 gaps formally tracked to closure?", type: "single", options: [
        "In a press release.",
        "In a plan of action and milestones (POA&M).",
        "In a calendar invite."
      ], answer: 1, points: 10, explain: "A POA&M records each gap, its owner, and its due date, and is required by the grant." }
    ],
    hints: ["You can only protect CUI you have located. Build the inventory first.", "800-171 mirrors 800-53 control families, tailored for CUI. Rate each family against the materials.", "The clear-text email and flat network are your worst exposure. Track every gap in a POA&M."],
    answerKey: { rootCause: "Federal research and certain aid data are CUI, but practice does not meet several 800-171 control families. Media Protection and System and Communications Protection are Not met, with CUI emailed in clear text to personal accounts and a flat, unsegmented lab network as the worst exposures. There is no System Security Plan and no POA&M, both required by the grant.", expectedIOCs: [], containment: ["Stop clear-text CUI email and enforce encryption in transit, and segment the research lab from the flat campus network", "Apply least privilege and encryption to the CUI shared drive and control or eliminate unencrypted USB copies", "Record every gap in a POA&M with owners and due dates and stand up a System Security Plan"] },
    debrief: "800-171 is what protects the federal data the college handles. The work is methodical: find the CUI, rate each control family from the evidence, and track gaps in a POA&M leadership can fund. The materials point to clear-text email and a flat network as the first things to fix."
  });

  SCN.push({
    id: "SC-GRC-14", title: "Records Retention and Data Governance", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-retain-3014",
    briefing: {
      from: "Registrar", subject: "Records retention and disposal review",
      body: "The college keeps student records indefinitely because no one ever set a retention schedule. We are now storing about 1.2 million documents going back 40 years, and old data we no longer need is risk, not value. The materials show several record types held far past what FERPA and the state schedule require, including transcripts, disciplinary files, and old financial aid records with SSNs. Build a retention and disposal approach: set how long each record type is kept, define verifiable secure disposal, and align it with FERPA and state requirements. Be ready to defend which over-retained category you would dispose of first and why.",
      objectives: ["Define retention periods by record type from the materials", "Set verifiable secure disposal rules and a destruction process", "Align the schedule with FERPA and state requirements and prioritize disposal"],
      tactics: ["FERPA", "Records Retention"]
    },
    dossier: [
      { title: "Record types and retention gap", intro: "Current versus required retention for the main record types.",
        table: { headers: ["Record type", "Current retention", "Required retention", "Disposal method today"], rows: [
          ["Transcripts (academic record)", "Indefinite", "Permanent (keep)", "None needed, retain"],
          ["Admissions applications (not enrolled)", "Indefinite", "1 to 3 years", "None"],
          ["Disciplinary records", "Indefinite", "5 years after resolution", "None"],
          ["Financial aid records with SSN", "Indefinite", "3 years after award year", "None"],
          ["Routine email", "Indefinite", "1 to 2 years", "None"]
        ] } },
      { title: "Over-retention volumes", intro: "Estimated documents held past their required period.",
        table: { headers: ["Category", "Documents over-retained", "Sensitivity"], rows: [
          ["Admissions applications (not enrolled)", "410,000", "PII, no enrollment value"],
          ["Old financial aid records with SSN", "96,000", "High: SSNs past required period"],
          ["Disciplinary records past 5 years", "22,000", "High: sensitive student conduct data"],
          ["Routine email past 2 years", "640,000", "Mixed, mostly low value"]
        ] } },
      { title: "Governance state", bullets: [
        "There is no written retention schedule and no owner for records disposal.",
        "Deletion, when it happens, means dragging files to the recycle bin, which is recoverable and not verifiable.",
        "Transcripts are correctly treated as permanent, so they are not a disposal target.",
        "FERPA does not require indefinite retention. State schedules set defined periods for most non-transcript records."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Retention schedule and disposal policy (Word document)", "One row per record type: the retention period, the legal basis, the disposal method, and the owner. Mark which categories are over-retained and slated for disposal."],
      ["Disposal prioritization memo (Word document)", "In your own words, the order of disposal by risk and the verifiable destruction method for each, justified against the materials."],
      ["Executive brief (Word document)", "One page for leadership on the risk of over-retention and the first category to dispose of."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the retention schedule and disposal plan to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Why is keeping every record indefinitely a problem?", options: [
          "It improves security.",
          "It is always more valuable to keep everything.",
          "Old data you no longer need is breach risk and storage cost with no offsetting value."
        ], correct: 2, rationale: "Data you do not need is liability. The less you hold, the less can be exposed. Indefinite retention grows risk, it does not improve security." }
      ]},
      { phase: "Draft", steps: [
        { id: "p2", prompt: "What sets the correct retention period for a record type?", options: [
          "Legal and operational requirements, like FERPA and the state schedule.",
          "The amount of storage space available.",
          "How long the records have already been kept."
        ], correct: 0, rationale: "Retention is driven by law and business need, not preference. The materials cite FERPA and state schedules as the basis." },
        { id: "p3", prompt: "Which record type in the table is correctly retained and should NOT be a disposal target?", options: [
          "Admissions applications for students who never enrolled.",
          "Transcripts, which are a permanent academic record.",
          "Routine email older than two years."
        ], correct: 1, rationale: "Transcripts are correctly permanent and stay. The other two are over-retained against their required periods and are disposal candidates." }
      ]},
      { phase: "Review", steps: [
        { id: "p4", prompt: "What does secure disposal of sensitive records require?", options: [
          "Dragging files to the recycle bin.",
          "Leaving them on an old server no one uses.",
          "Verifiable destruction, like shredding or cryptographic erasure."
        ], correct: 2, rationale: "Disposal must be secure and verifiable so the data cannot be recovered. Recycle bin and abandoned servers leave the data intact." }
      ]},
      { phase: "Approve", steps: [
        { id: "p5", prompt: "What makes the new schedule official and enforceable?", options: [
          "An unsigned draft in a folder.",
          "Records owner and leadership sign-off with an effective date.",
          "A rumor that it exists."
        ], correct: 1, rationale: "A retention schedule needs a named owner and leadership approval with an effective date to actually be followed." }
      ]},
      { phase: "Adopt", steps: [
        { id: "p6", prompt: "By risk, which over-retained category should be disposed of first?", options: [
          "The 96,000 old financial aid records with SSNs past their required period.",
          "The 640,000 routine emails, because the count is largest.",
          "The transcripts, to free space."
        ], correct: 0, rationale: "The aid records carry SSNs past the required period, the highest sensitivity per record. Routine email is high volume but low value, and transcripts are permanent and never disposed." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Keeping data past its required retention is best described as:", type: "single", options: [
        "Always an asset.",
        "Required by FERPA.",
        "A best practice for analytics.",
        "A liability and breach risk."
      ], answer: 3, points: 15, explain: "Unneeded data is risk and cost with no value, and FERPA does not require indefinite retention." },
      { id: "q2", prompt: "Per the materials, select the two record types most urgent to dispose of by sensitivity.", type: "multi", options: [
        "Old financial aid records with SSNs.",
        "Transcripts.",
        "Disciplinary records past five years.",
        "The course catalog."
      ], answer: [0, 2], points: 15, explain: "Aid records with SSNs and over-age disciplinary records are high-sensitivity over-retention. Transcripts are permanent and the catalog is public." },
      { id: "q3", prompt: "Which record type is correctly retained as permanent?", type: "single", options: [
        "Routine email.",
        "Admissions applications for non-enrolled students.",
        "Transcripts."
      ], answer: 2, points: 10, explain: "Transcripts are a permanent academic record. The other two have defined, shorter required periods." },
      { id: "q4", prompt: "What does secure, verifiable disposal require?", type: "single", options: [
        "Shredding or cryptographic erasure that makes data unrecoverable.",
        "Moving files to the recycle bin.",
        "Doing nothing."
      ], answer: 0, points: 10, explain: "Disposal must make the data unrecoverable and be verifiable, which the recycle bin is not." }
    ],
    hints: ["Data you do not need is liability, not value. FERPA does not require keeping everything forever.", "Retention periods come from law and operational need. Transcripts are the one permanent record here.", "Prioritize disposal by sensitivity per record, not just by volume. SSNs come first."],
    answerKey: { rootCause: "Indefinite retention left about 1.2 million documents held with no schedule and no owner, including 96,000 old aid records with SSNs and 22,000 over-age disciplinary records past their required periods. Disposal today is the recycle bin, which is recoverable and not verifiable. Transcripts are correctly permanent and stay.", expectedIOCs: [], containment: ["Set retention periods by record type aligned to FERPA and the state schedule, with transcripts kept permanent", "Define verifiable secure disposal such as shredding or cryptographic erasure with a named owner", "Dispose of the highest-sensitivity over-retained records first, starting with SSN-bearing aid records, and document each disposal"] },
    debrief: "Good data governance means keeping what you must and destroying what you should not keep. The materials show high-sensitivity SSN records held long past their required period, so those go first. Over-retention quietly grows breach exposure year after year, and a schedule only helps if expired data actually gets destroyed."
  });

  SCN.push({
    id: "SC-GRC-15", title: "Privacy Impact Assessment: Student Wellness App", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-pia-3015",
    briefing: {
      from: "Dean of Students", subject: "Privacy impact assessment for a wellness app",
      body: "Student affairs wants to launch a mental-health and wellness app for our roughly 38,000 students, and it would collect very sensitive information. Before we sign anything, run a privacy impact assessment. The vendor's data sheet lists what the app collects, and some of it has nothing to do with wellness, like precise location and full contact lists. The app also shares data with a third-party analytics firm, and the proposed access list is far too broad. Work from the materials below: decide which data items are actually necessary, identify the privacy risks, and recommend minimization and access conditions for launch. Be ready to defend a launch, conditional launch, or no-launch recommendation against the evidence.",
      objectives: ["Decide which collected data items are necessary for the stated purpose", "Identify the privacy risks, the access list, and the third-party sharing", "Recommend minimization and access conditions, then a launch decision"],
      tactics: ["Privacy Impact Assessment", "NIST SP 800-30"]
    },
    dossier: [
      { title: "Data collected by the app", intro: "From the vendor data sheet, each item and whether it serves the wellness purpose.",
        table: { headers: ["Data item", "Stated purpose", "Necessary?"], rows: [
          ["Mood and journal entries", "Core wellness tracking", "Yes"],
          ["Counseling appointment scheduling", "Connect students to services", "Yes"],
          ["Precise GPS location, continuous", "Find nearby resources", "No: coarse or on-demand location is enough"],
          ["Full phone contact list", "Emergency contacts", "No: one chosen contact is enough"],
          ["Device microphone access", "Voice journaling", "Maybe: only with explicit opt-in"],
          ["Student ID and date of birth", "Account matching", "Partial: ID yes, full DOB not required"]
        ] } },
      { title: "Access list and sharing", intro: "Who could see student wellness data under the current proposal.",
        table: { headers: ["Party", "Proposed access", "Concern"], rows: [
          ["Licensed counselors", "Full clinical record", "Appropriate, clear need"],
          ["All student affairs staff", "Full record", "Too broad: no clinical need to know"],
          ["IT help desk", "Full record", "Too broad: support does not need clinical content"],
          ["Third-party analytics firm", "De-identified usage, but contract unclear", "Risk: re-identification, unclear data use"]
        ] } },
      { title: "Consent and governance notes", bullets: [
        "There is no clear, plain-language consent flow. Students would tap Agree on a long terms screen.",
        "The vendor contract does not specify whether the analytics firm can resell or retain data.",
        "No single law cleanly governs this data, but it is highly sensitive mental-health information and demands the tightest controls regardless.",
        "There is no defined retention period for inactive accounts."
      ] }
    ],
    deliverables: [
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Privacy impact assessment (Word document)", "One row per data item: the purpose, whether it is necessary, and the recommended action. Add the access list, the third-party sharing risks, and the mitigations."],
      ["Minimization and access plan (Word document)", "In your own words, which data to stop collecting, how to narrow the access list, and the contract terms the analytics firm must meet, justified against the materials."],
      ["Executive brief (Word document)", "One page for leadership: whether to launch, and the conditions that must be met first."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the privacy risks and your launch recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What does a privacy impact assessment start with?", options: [
          "Cataloging what personal data is collected and the justified purpose for each item.",
          "The app's color scheme and icon.",
          "The launch party date."
        ], correct: 0, rationale: "A PIA begins by cataloging the data and the justified purpose for each item, which the data sheet provides. Design and launch logistics are not privacy scoping." }
      ]},
      { phase: "Identify", steps: [
        { id: "p2", prompt: "The app collects continuous precise GPS to find nearby resources. How should you treat this?", options: [
          "Keep it, more data is safer.",
          "Over-collection: coarse or on-demand location meets the purpose, so drop continuous GPS.",
          "Require it for all users."
        ], correct: 1, rationale: "Data minimization means collecting only what the purpose needs. Coarse or on-demand location finds nearby resources without continuous tracking. Collecting more is the privacy risk, not the safe choice." },
        { id: "p3", prompt: "From the data table, which item is justified as necessary for the wellness purpose?", options: [
          "Full phone contact list.",
          "Continuous precise GPS location.",
          "Mood and journal entries."
        ], correct: 2, rationale: "Mood and journal entries are core to wellness tracking. The contact list and continuous GPS are flagged as not necessary, since one chosen contact and coarse location suffice." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p4", prompt: "Who on the proposed access list has a clear, appropriate need to see the full clinical record?", options: [
          "Licensed counselors.",
          "The IT help desk.",
          "All student affairs staff."
        ], correct: 0, rationale: "Sensitive mental-health data needs tight, need-to-know access. Counselors have a clear clinical need. All-staff and help-desk full access are too broad and must be narrowed." }
      ]},
      { phase: "Treat", steps: [
        { id: "p5", prompt: "Which set of mitigations most directly reduces the privacy risk here?", options: [
          "Collect more data to be safe and share it widely.",
          "Minimize collection, restrict access to need-to-know, fix consent, and bind the analytics contract.",
          "Launch first and review privacy later, after complaints arrive."
        ], correct: 1, rationale: "Minimization, need-to-know access, plain-language consent, and a clear data-use contract directly cut the risks the materials raise. Collecting more or deferring review increases risk." }
      ]},
      { phase: "Report", steps: [
        { id: "p6", prompt: "Given the materials, what is the most defensible recommendation to leadership?", options: [
          "Do not launch under any circumstances.",
          "Launch as proposed, the benefits outweigh the risks.",
          "Conditional launch: proceed only after minimization, narrowed access, real consent, and a fixed analytics contract."
        ], correct: 2, rationale: "The app has clear value but real, fixable privacy problems. A conditional launch tied to specific mitigations is the defensible call. Launching as proposed ignores the risks, and a flat no-launch discards a beneficial service that can be made safe." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "A privacy impact assessment begins by documenting:", type: "single", options: [
        "The marketing budget.",
        "What data is collected and the purpose for each item.",
        "The app icon."
      ], answer: 1, points: 15, explain: "Cataloging the data and its justified purpose is the first step of a PIA, which the vendor data sheet supports." },
      { id: "q2", prompt: "Per the data table, select the two items flagged as not necessary for the stated purpose.", type: "multi", options: [
        "Continuous precise GPS location.",
        "Mood and journal entries.",
        "Full phone contact list.",
        "Counseling appointment scheduling."
      ], answer: [0, 2], points: 15, explain: "Continuous GPS and the full contact list are over-collection. Coarse location and one chosen emergency contact meet the purpose. Mood entries and scheduling are necessary." },
      { id: "q3", prompt: "On the access list, who has a clear appropriate need for the full clinical record?", type: "single", options: [
        "Licensed counselors.",
        "All student affairs staff.",
        "The IT help desk."
      ], answer: 0, points: 10, explain: "Counselors have a clinical need to know. All-staff and help-desk full access are too broad and must be narrowed." },
      { id: "q4", prompt: "What is the main risk in the third-party analytics arrangement as written?", type: "single", options: [
        "It would slow the app down.",
        "It uses too much storage.",
        "It would raise the licensing cost.",
        "The contract does not limit resale or retention, raising re-identification and misuse risk."
      ], answer: 3, points: 10, explain: "Unclear data-use terms mean the de-identified data could be retained, resold, or re-identified. The contract must bind the firm before launch." }
    ],
    hints: ["List every data item and the justified purpose. If the purpose is met with less, collect less.", "Mental-health data demands the tightest, need-to-know access. Counselors yes, all-staff no.", "An unclear third-party contract is its own risk. Bind data use before any launch."],
    answerKey: { rootCause: "The wellness app would collect sensitive student data beyond its purpose, including continuous GPS and full contact lists, grant full clinical access to all student affairs staff and the help desk, and share data with an analytics firm under an unclear contract, all with no real consent flow. The PIA recommends a conditional launch only after data minimization, need-to-know access, plain-language consent, and a binding analytics data-use contract.", expectedIOCs: [], containment: ["Minimize collection to the wellness purpose, dropping continuous GPS and the full contact list", "Restrict full clinical access to licensed counselors and narrow help-desk and staff access", "Require plain-language consent and a binding analytics contract limiting retention and resale before launch"] },
    debrief: "A privacy impact assessment catches privacy problems before launch, not after a complaint. The materials show clear over-collection, an overly broad access list, and an unclear third-party contract. The defensible call is a conditional launch: keep the valuable service, but only after minimizing data, locking access to need-to-know, and binding the vendor on data use."
  });

SCN.push({
    id: "SC-GRC-16", title: "Tabletop Exercise: Ransomware on Registration Day", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-tabletop-3016",
    briefing: {
      from: "CISO", subject: "Facilitate a ransomware tabletop exercise",
      body: "On the first day of fall registration, when about 9,000 students try to enroll in a single morning, ransomware encrypts file servers and the Banner registration front end. You will design and facilitate a tabletop exercise around this exact day, following NIST SP 800-84. The materials below give you a timed inject schedule, the roles who must be in the room, and the known gaps in our current incident response plan. Drive the discussion inject by inject, make each role own a decision, and capture every gap in an after-action report. The hardest tension you must surface is the pressure to restore registration fast for 38,000 students against the need to preserve forensic evidence and avoid reencrypting clean systems. Work only from the materials, and defend your facilitation choices and your gap findings against them.",
      objectives: ["Design a realistic scenario with escalating injects tied to the real plan", "Facilitate decisions across the right roles under time pressure", "Capture every gap and owned action item in an after-action report"],
      tactics: ["NIST SP 800-84", "Tabletop Exercise"]
    },
    dossier: [
      { title: "Inject schedule", intro: "The timed injects you will deliver during the exercise. Each inject must force a decision from a named role.",
        table: { headers: ["Time", "Inject", "Decision required"], rows: [
          ["08:05", "Help desk reports staff cannot open shared drives; ransom note appears on three servers", "Declare an incident or keep triaging? Who has authority to declare?"],
          ["08:25", "Banner registration page returns errors; 9,000 students are mid-enrollment", "Take registration offline to contain, or keep it up to serve students?"],
          ["09:10", "EDR shows the same encryptor process on 14 more hosts spreading by SMB", "Isolate the network segment now, or wait to map the full blast radius?"],
          ["10:30", "Attacker portal claims 60 GB of student records were copied before encryption", "Is this a reportable breach? Who decides notification and on what clock?"],
          ["12:00", "Backups exist but were last test-restored 11 months ago; restore would overwrite forensic images", "Restore fast for students, or hold to preserve evidence and confirm eradication?"]
        ] } },
      { title: "Roles in the room", bullets: [
        "Incident commander (CISO): declares the incident and owns the response decisions.",
        "SOC lead: runs containment, isolation, and EDR actions.",
        "Registrar and IT operations: own Banner and the registration service availability.",
        "GRC and legal counsel: own breach determination and the notification clock.",
        "Communications and the President's chief of staff: own messaging to students, faculty, and the cabinet.",
        "Backup and recovery engineer: owns restore decisions and evidence preservation."
      ] },
      { title: "Known plan gaps", bullets: [
        "The current IR plan names no single person with authority to take Banner offline. It defaults to a committee, which stalls under time pressure.",
        "Breach notification roles are undefined. The plan says report promptly but names no decision owner and no legal clock.",
        "Backups are not test-restored on a schedule. The last successful test restore was 11 months ago.",
        "There is no written rule on preserving forensic images before a restore, so a fast restore could destroy the only evidence.",
        "No pre-drafted student or cabinet communications exist, so messaging would be written live during the crisis."
      ] }
    ],
    deliverables: [
      ["Tabletop plan and inject deck (Word document)", "The scenario narrative, the timed injects from the schedule, and the specific decision each role must make at each inject."],
      ["After-action report (Word document)", "Following NIST SP 800-84: what was decided at each inject, every gap that surfaced, and the corrective action items with named owners and due dates."],
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Executive brief (Word document)", "One page for leadership: the top three gaps the exercise exposed and the single fix to fund first."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your after-action findings to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Prepare", steps: [
        { id: "p1", prompt: "Per NIST SP 800-84, what makes this tabletop worth running?", options: [
          "It tests the real IR plan and the real decision-makers against a believable registration-day scenario.",
          "It scores each participant so HR can rank performance.",
          "It uses a scenario so extreme no plan could ever cover it, to humble the team."
        ], correct: 0, rationale: "800-84 exercises validate the actual plan and the people who run it. A no-fault, realistic scenario surfaces gaps. Scoring individuals or using an impossible scenario teaches nothing actionable." },
        { id: "p2", prompt: "The plan names no owner for taking Banner offline. How should you use that in the exercise?", options: [
          "Assign yourself the authority so the exercise keeps moving.",
          "Skip the 08:25 inject so the team is not embarrassed.",
          "Deliver the 08:25 inject and let the missing authority surface as a gap to record."
        ], correct: 2, rationale: "The point of an inject is to force the decision the plan should cover. Letting the missing owner surface is exactly the gap the after-action report must capture. Skipping it or papering over it hides the real weakness." }
      ]},
      { phase: "Detect", steps: [
        { id: "p3", prompt: "At 09:10 EDR shows the encryptor spreading by SMB to 14 more hosts. What is the best facilitation move?", options: [
          "End the exercise because containment is now obvious.",
          "Press the SOC lead to choose: isolate the segment now or keep mapping, and record why.",
          "Tell the team the answer so you stay on schedule."
        ], correct: 1, rationale: "A good inject forces a named role to make and justify a decision under uncertainty. Handing them the answer or stopping the exercise defeats the purpose." }
      ]},
      { phase: "Notify", steps: [
        { id: "p4", prompt: "The 10:30 inject says 60 GB of student records were copied. Who should own the notification decision in the room?", options: [
          "GRC and legal counsel, working the breach determination and the legal clock.",
          "The help desk, since they saw it first.",
          "Nobody decides during a tabletop; it is just talk."
        ], correct: 0, rationale: "Breach determination and notification timing are governance and legal calls with a statutory clock. The roles table assigns them to GRC and legal, which is exactly the gap the plan left undefined." }
      ]},
      { phase: "Respond", steps: [
        { id: "p5", prompt: "The 12:00 inject sets up the central tension. What should the exercise force the team to confront?", options: [
          "How to phrase the apology email.",
          "Which vendor to blame in the press release.",
          "Whether to restore fast for 38,000 students versus preserve forensic images and confirm eradication first."
        ], correct: 2, rationale: "Registration-day pressure to restore fights the need to preserve evidence and avoid reencrypting clean systems. Surfacing this tension, and the missing rule on preserving images, is the core learning objective." }
      ]},
      { phase: "Improve", steps: [
        { id: "p6", prompt: "What is the real output of an 800-84 tabletop?", options: [
          "A pass or fail grade for the team.",
          "An after-action report listing gaps with corrective actions, owners, and due dates.",
          "A verbal agreement that things went fine."
        ], correct: 1, rationale: "The value of the exercise is the documented gaps turned into owned, dated corrective actions. Grades or undocumented agreements produce no improvement." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "From the plan gaps, which gap does the 08:25 registration inject most directly expose?", type: "single", options: [
        "No single person has authority to take Banner offline.",
        "Backups are not tested on a schedule.",
        "No pre-drafted student communications exist.",
        "Forensic image preservation is undefined."
      ], answer: 0, points: 15, explain: "The 08:25 inject demands a fast availability decision, and the plan defaults that to a stalling committee with no named owner. That is the gap it surfaces." },
      { id: "q2", prompt: "The 10:30 data-theft inject is designed to surface which two gaps? Select two.", type: "multi", options: [
        "Undefined breach notification roles and clock.",
        "No pre-drafted cabinet and student messaging.",
        "Untested backups.",
        "Missing network segmentation."
      ], answer: [0, 1], points: 15, explain: "A claimed 60 GB exfiltration triggers the breach determination and the public messaging, and the plan defines neither the notification owner and clock nor any pre-drafted communications." },
      { id: "q3", prompt: "Why is the 12:00 backup inject the hardest one to facilitate?", type: "single", options: [
        "Because backups never matter in ransomware.",
        "Because the registrar is not in the room.",
        "Because it forces the restore-fast versus preserve-evidence tension with no written rule to settle it.",
        "Because the encryptor has already been removed."
      ], answer: 2, points: 10, explain: "An 11-month-old untested backup plus no image-preservation rule means restoring fast could destroy evidence and reintroduce the threat. That unresolved tension is the point." },
      { id: "q4", prompt: "Using the roles table, who should make the call at 08:05 to formally declare the incident?", type: "single", options: [
        "The backup and recovery engineer.",
        "The communications lead.",
        "The registrar.",
        "The incident commander, the CISO."
      ], answer: 3, points: 10, explain: "The roles table assigns declaring the incident and owning response decisions to the incident commander, the CISO. The other roles own narrower tasks like restore, messaging, or service availability." }
    ],
    hints: ["Each inject should map to a known plan gap and force a named role to decide.", "The data-theft inject is where breach notification roles and the legal clock have to come up.", "The backup inject is the real test: restoring fast for students fights preserving evidence and confirming eradication."],
    answerKey: { rootCause: "A registration-day ransomware tabletop, run under NIST SP 800-84, tests both the IR plan and the people. The injects surface the plan's real gaps: no owner to take Banner offline, undefined breach notification roles and clock, untested backups, and no rule on preserving forensic images before a restore. The central tension is restoring registration fast for 38,000 students versus preserving evidence and confirming eradication.", expectedIOCs: [], containment: ["Deliver escalating injects tied to each real plan gap and force named roles to decide", "Surface the breach notification and forensic-preservation gaps explicitly", "Capture every gap as an owned, dated corrective action in the after-action report"] },
    debrief: "A tabletop is cheap insurance. You learn where the plan breaks, and where people hesitate, in a conference room instead of during a real crisis on registration day. The injects here are built to expose specific gaps, and the after-action report with owned, dated actions is what turns the exercise into real improvement."
  });

  SCN.push({
    id: "SC-GRC-17", title: "Cyber Insurance Readiness Assessment", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-insure-3017",
    briefing: {
      from: "CFO", subject: "Cyber insurance renewal readiness",
      body: "Our cyber liability policy renews on October 1, and the carrier's renewal application asks pointed yes-or-no questions about our security controls. This matters more than it looks: if we attest yes to a control we do not actually have and later file a claim, the carrier can rescind the policy and deny payment when we need it most. The materials below are the questionnaire, with each control the insurer asks about, our honest current state, and the answer that current state supports. Several honest answers are no. Work through every row, map the gaps, and prioritize the fixes that most improve coverage and reduce premium risk before the renewal date. Use the materials and be ready to defend why an answer is yes or no.",
      objectives: ["Map each insurer control question to our honest current state", "Identify exactly where the truthful answer is no", "Prioritize the fixes that most improve coverage before October 1"],
      tactics: ["Controls Attestation", "Cyber Insurance"]
    },
    dossier: [
      { title: "Renewal application questionnaire", intro: "Each control the carrier asks about, our honest current state, and the answer that state supports. Renewal date is October 1.",
        table: { headers: ["Control asked", "Honest current state", "Answer yes or no"], rows: [
          ["MFA on all email and remote access", "Enforced for IT staff and remote VPN, but not on faculty or staff email", "No"],
          ["MFA on all privileged and admin accounts", "Enforced on all domain admin and Banner admin accounts", "Yes"],
          ["EDR deployed on all endpoints and servers", "EDR on 94% of endpoints; 140 servers and lab machines uncovered", "No"],
          ["Backups are tested by restore at least annually", "Backups run nightly to immutable storage but have never been test-restored", "No"],
          ["Email security gateway with anti-phishing", "Proofpoint gateway in place, blocking about 1,200 phishing emails per week", "Yes"],
          ["Written incident response plan tested in the last 12 months", "A plan exists from three years ago and has never been exercised", "No"],
          ["Privileged access management and least privilege reviewed", "No PAM tool; access recertification last ran 19 months ago", "No"]
        ] } },
      { title: "How carriers weight these controls", bullets: [
        "MFA coverage is the single strongest factor carriers use to price and even to offer a policy. A no here can drive a surcharge or a declination.",
        "Tested, immutable backups are weighted heavily because they directly reduce ransomware loss. Untested backups do not count as tested.",
        "EDR coverage gaps matter most on servers, which is where the uncovered 140 machines sit.",
        "A current, exercised IR plan signals the org can limit a loss. A three-year-old untested plan does not meet the question.",
        "Material misrepresentation on the application is grounds for the carrier to rescind coverage after a claim."
      ] },
      { title: "Constraints before renewal", paras: [
        "MFA on faculty and staff email can be enabled inside the existing license at no new cost; the work is rollout and support, about three weeks.",
        "A first full backup test restore can be scheduled within two weeks and is the cheapest control to flip from no to yes.",
        "Full EDR coverage on the 140 servers needs procurement and is a longer effort. A PAM deployment is the longest and most expensive of all the gaps."
      ] }
    ],
    deliverables: [
      ["Readiness gap analysis (Word or Excel)", "One row per questionnaire item: the honest current state, the supported yes-or-no answer, the gap, and the fix with an owner and effort."],
      ["Executive brief (Word document)", "One page for the CFO: where coverage is at risk, and the two or three fixes to prioritize before October 1 ranked by coverage benefit per effort."],
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Attestation worksheet (Word or Excel)", "The exact answers you would submit on the application, with a defensible note for every no."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the readiness gaps and your prioritized fixes to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Why does it matter that every application answer is accurate?", options: [
          "Carriers never verify the answers, so it is a formality.",
          "Accurate answers always lower the premium.",
          "A material misrepresentation lets the carrier rescind the policy and deny a future claim."
        ], correct: 2, rationale: "If you attest to a control you lack, the carrier can void coverage when you file a claim. That is the whole risk. Carriers do verify after a loss, and accuracy does not by itself lower a premium." }
      ]},
      { phase: "Measure", steps: [
        { id: "p2", prompt: "From the questionnaire, the MFA-on-email row should be answered:", options: [
          "No, because faculty and staff email is not covered.",
          "Yes, since privileged accounts already have MFA.",
          "Skip it, because email is low risk."
        ], correct: 0, rationale: "The question asks about MFA on all email and remote access. Faculty and staff email is uncovered, so the honest answer is no, regardless of privileged-account MFA being a separate yes." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p3", prompt: "Backups run nightly to immutable storage but have never been restore-tested. The truthful answer to the tested-backups question is:", options: [
          "Yes, the backups exist and are immutable.",
          "No, until a restore is actually tested.",
          "Not applicable."
        ], correct: 1, rationale: "The question asks about tested backups. Untested backups are not tested backups, so the honest answer is no even though backups run nightly." }
      ]},
      { phase: "Recommend", steps: [
        { id: "p4", prompt: "Given the constraints, which fix flips a no to a strong yes fastest and cheapest?", options: [
          "Run the first full backup test restore, schedulable within two weeks at no procurement cost.",
          "Buy EDR for the 140 uncovered servers.",
          "Deploy a PAM tool across all privileged accounts."
        ], correct: 0, rationale: "The constraints say a first test restore is the cheapest control to flip and can happen in two weeks. EDR needs procurement and PAM is the longest, most expensive effort, so neither is the fastest win." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "What does the CFO most need from your brief?", options: [
          "The IT organization chart.",
          "Where coverage is at risk and the prioritized fixes to make before October 1.",
          "A list of every vendor the college uses."
        ], correct: 1, rationale: "The CFO owns the coverage decision and the renewal. The brief must show the coverage risk from the honest no answers and the prioritized, dated fixes before renewal." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "From the questionnaire, how many controls honestly answer no?", type: "single", options: [
        "Two.",
        "Seven.",
        "Five.",
        "None."
      ], answer: 2, points: 15, explain: "MFA on email, EDR coverage, tested backups, the IR plan, and PAM and access review all answer no. The privileged-account MFA and email gateway rows are the only honest yes answers, leaving five no's." },
      { id: "q2", prompt: "Which two fixes give the most coverage benefit for the least effort before renewal? Select two.", type: "multi", options: [
        "Enable MFA on faculty and staff email within the existing license.",
        "Run the first backup test restore.",
        "Deploy a PAM tool.",
        "Replace the email gateway."
      ], answer: [0, 1], points: 15, explain: "MFA is the highest-weighted control and is license-covered, and the test restore is the cheapest no to flip. PAM is the longest, costliest effort, and the gateway is already a yes." },
      { id: "q3", prompt: "Why is reporting backups as tested when they were never restored dangerous?", type: "single", options: [
        "It raises the premium.",
        "It has no effect on coverage.",
        "It violates HIPAA directly.",
        "It is a material misrepresentation that can let the carrier deny a ransomware claim."
      ], answer: 3, points: 10, explain: "Attesting to tested backups you never tested is exactly the kind of misstatement that lets a carrier rescind coverage at claim time, when ransomware recovery is most needed." },
      { id: "q4", prompt: "Which questionnaire row is an honest yes despite the MFA-on-email row being a no?", type: "single", options: [
        "EDR deployed on all endpoints and servers.",
        "Written incident response plan tested in the last 12 months.",
        "MFA on all privileged and admin accounts.",
        "Privileged access management reviewed."
      ], answer: 2, points: 10, explain: "Privileged-account MFA is fully enforced on all domain admin and Banner admin accounts, so it is an honest yes even though MFA on faculty and staff email is a no. EDR, the IR plan, and PAM all answer no." }
    ],
    hints: ["Answer every row from the honest current state column, not from what sounds good.", "MFA coverage is the control carriers weight most heavily, so a no there is the costliest gap.", "The cheapest no to flip is the untested backup. A first test restore is fast and free."],
    answerKey: { rootCause: "The renewal application would be tempting to answer optimistically, but five controls honestly answer no: MFA on email, full EDR coverage, tested backups, a current exercised IR plan, and PAM with access review. Overstating any of them risks rescission at claim time. The highest-value, lowest-effort fixes are enabling MFA on faculty and staff email within the existing license and running the first backup test restore, both achievable before the October 1 renewal.", expectedIOCs: [], containment: ["Answer every questionnaire row truthfully from the current-state evidence and flag each no", "Flip MFA on email and a first backup test restore first as the cheapest high-weight wins", "Brief the CFO on coverage risk and the prioritized, dated fixes before October 1"] },
    debrief: "A cyber insurance application is really a controls checklist with legal teeth. Answer it honestly and it both protects your future claim and hands you a prioritized list of exactly which controls to improve. Here the cheapest, highest-impact moves, MFA on email and a first test restore, can be done before renewal, while EDR and PAM are owned as longer-term work."
  });

  SCN.push({
    id: "SC-GRC-18", title: "Asset Inventory and Shadow-IT Review", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-asset-3018",
    briefing: {
      from: "CISO", subject: "Asset inventory and shadow IT across departments",
      body: "Departments across the college keep buying their own apps and devices on purchasing cards without telling IT, and you cannot protect what you do not know exists. The materials below give you our inventory-completeness numbers and a discovered shadow-IT list, including tools that hold student data outside any security review. Work the numbers, judge how trustworthy the inventory is, and rank the shadow IT by the sensitivity of the data each tool holds. Then recommend a lightweight intake process so new assets and apps get registered and assessed before they go live, anchored in NIST SP 800-53 CM controls. Use only the materials and defend your risk ranking and your process design against them.",
      objectives: ["Assess how complete and current the asset inventory really is", "Rank the discovered shadow IT by data sensitivity and risk", "Recommend a lightweight intake process to register and assess new assets"],
      tactics: ["NIST SP 800-53 CM", "Asset Management"]
    },
    dossier: [
      { title: "Inventory completeness", intro: "How much of the environment the official CMDB actually accounts for, by category.",
        table: { headers: ["Asset category", "Estimated total", "In CMDB", "Coverage"], rows: [
          ["Managed workstations and laptops", "4,200", "4,020", "96%"],
          ["Servers and VMs", "610", "548", "90%"],
          ["Departmental SaaS applications", "180 (est.)", "74", "41%"],
          ["Network and IoT devices (cameras, printers, lab gear)", "1,500 (est.)", "690", "46%"]
        ] } },
      { title: "Discovered shadow IT", intro: "Apps found through expense-report and DNS review that IT never approved or assessed.",
        table: { headers: ["App", "Department", "Data held", "Sanctioned?"], rows: [
          ["Free online survey tool", "Advising", "Student names, IDs, and disability accommodations", "No"],
          ["Personal cloud file share", "Financial Aid", "Aid applications with SSNs and tax data", "No"],
          ["AI tutoring chatbot (free tier)", "Tutoring Center", "Student essays and graded work pasted in", "No"],
          ["Consumer scheduling app", "Registrar", "Student names and class schedules", "No"],
          ["Approved LMS plugin", "Online Learning", "Course content, reviewed last year", "Yes"]
        ] } },
      { title: "Why this is the blind spot", bullets: [
        "The departmental SaaS and IoT categories are under half covered, so the riskiest, fastest-growing parts of the environment are the least known.",
        "Three shadow-IT tools hold regulated data: accommodation records and aid data are FERPA and GLBA covered, and the SSNs in the file share fall under state breach law.",
        "None of the four unsanctioned tools went through a security review, a data processing agreement, or a vendor risk assessment.",
        "Free-tier AI tools often train on submitted content, so pasting student work in can leak FERPA-protected records.",
        "There is no intake process today, so buying on a purchasing card is faster and easier than asking IT."
      ] }
    ],
    deliverables: [
      ["Inventory gap and shadow-IT findings (Word or Excel)", "The coverage gaps by category, the discovered shadow IT ranked by data sensitivity, the risk each poses, and a recommended owner per item."],
      ["Executive brief (Word document)", "One page for leadership: the riskiest unmanaged assets and the proposed intake process, with the single tool to address first."],
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Intake process design (Word document)", "A simple register-and-assess workflow for new apps and devices, mapped to NIST SP 800-53 CM controls."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the inventory gaps and your intake process to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "Why is asset inventory the foundation for the rest of security?", options: [
          "It is only needed for accounting and depreciation.",
          "You cannot patch, monitor, or defend an asset you do not know exists.",
          "It matters only for physical devices, not software."
        ], correct: 1, rationale: "Every other control assumes you know what you have. Unknown assets cannot be patched, monitored, or included in incident response. It is not just an accounting exercise and it covers software too." }
      ]},
      { phase: "Measure", steps: [
        { id: "p2", prompt: "From the completeness table, which gap should worry you most?", options: [
          "Managed workstations at 96% coverage.",
          "Servers at 90% coverage.",
          "Departmental SaaS at 41% coverage, where data-holding apps hide."
        ], correct: 2, rationale: "SaaS coverage at 41% is the worst and is exactly where unsanctioned, data-holding apps live. Workstations and servers are well covered by comparison." }
      ]},
      { phase: "Analyze", steps: [
        { id: "p3", prompt: "Which shadow-IT tool is the highest risk to address first?", options: [
          "The personal cloud file share in Financial Aid holding SSNs and tax data.",
          "The approved LMS plugin in Online Learning.",
          "The consumer scheduling app holding class schedules."
        ], correct: 0, rationale: "The file share holds SSNs and tax data, the most regulated and damaging data set, under GLBA and state breach law. The LMS plugin is already sanctioned, and schedules are less sensitive than SSNs." }
      ]},
      { phase: "Recommend", steps: [
        { id: "p4", prompt: "What most reduces shadow IT going forward, per the CM control family?", options: [
          "Ban all departmental purchasing of software forever.",
          "Ignore it, since departments know their own needs.",
          "A simple, fast intake process so new apps and devices get registered and assessed before going live."
        ], correct: 2, rationale: "A bare ban gets bypassed and ignoring the problem leaves data unprotected. An easy official path to register and vet tools is what actually changes behavior, which is the configuration management baseline goal." }
      ]},
      { phase: "Report", steps: [
        { id: "p5", prompt: "What belongs in the leadership brief?", options: [
          "The inventory gaps, the shadow-IT risks ranked by data sensitivity, and the proposed intake process.",
          "A raw device count and nothing else.",
          "An apology with no recommendations."
        ], correct: 0, rationale: "Leadership needs the risk picture and the fix. A bare count gives no risk context, and an apology without a process changes nothing." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Which asset category has the weakest inventory coverage?", type: "single", options: [
        "Managed workstations.",
        "Servers and VMs.",
        "Departmental SaaS applications.",
        "None; all are above 90%."
      ], answer: 2, points: 15, explain: "Departmental SaaS sits at 41% coverage, the lowest of all categories and the place data-holding shadow IT hides." },
      { id: "q2", prompt: "Which two shadow-IT tools hold regulated data that pulls in FERPA or GLBA? Select two.", type: "multi", options: [
        "The survey tool holding disability accommodation records.",
        "The personal cloud file share holding aid applications with SSNs.",
        "The approved LMS plugin.",
        "The consumer scheduling app holding class schedules."
      ], answer: [0, 1], points: 15, explain: "Accommodation records are FERPA education records and the aid applications with SSNs are GLBA and state-breach covered. The LMS plugin is sanctioned and reviewed, and schedules are far less sensitive." },
      { id: "q3", prompt: "Why is the free-tier AI tutoring chatbot a FERPA concern specifically?", type: "single", options: [
        "It costs money the department did not budget.",
        "Free AI tools may train on submitted content, leaking pasted student work and grades.",
        "It is slower than the approved tools.",
        "It only works on personal devices."
      ], answer: 1, points: 10, explain: "Students' essays and graded work pasted into a free AI tool can be retained or used for training, exposing FERPA-protected records with no agreement in place." },
      { id: "q4", prompt: "Combining the two estimated categories, roughly how many SaaS and IoT assets are missing from the CMDB?", type: "single", options: [
        "About 50.",
        "About 100.",
        "About 250.",
        "About 920."
      ], answer: 3, points: 10, explain: "SaaS is short about 106 (180 minus 74) and network and IoT is short about 810 (1,500 minus 690), totaling roughly 920 unaccounted assets in the two estimated categories." }
    ],
    hints: ["Read the coverage column. The lowest number is where the real risk hides.", "Rank shadow IT by the sensitivity of the data each tool holds, not by department size.", "Make the right way the easy way. A simple intake process beats both a ban and a blind eye."],
    answerKey: { rootCause: "The asset inventory is strong on managed endpoints but weak where it matters, with departmental SaaS at 41% and network and IoT at 46% coverage. Four unsanctioned shadow-IT tools run with no review, three holding regulated data, including a personal cloud file share with SSNs and tax data and a free AI tool holding student work. The fix completes the inventory, addresses the regulated-data tools first, and adds a lightweight intake process mapped to NIST SP 800-53 CM so new assets are registered and assessed before going live.", expectedIOCs: [], containment: ["Complete and continuously update the inventory, prioritizing the SaaS and IoT gaps", "Remediate the regulated-data shadow IT first, starting with the SSN-holding file share", "Stand up a simple intake process under the CM control family to register and vet new assets"] },
    debrief: "Asset management is the unglamorous base under every other control. Patching, monitoring, and incident response all assume you know what you have, and the completeness numbers here show the blind spot is exactly where data-holding apps hide. Rank the shadow IT by data sensitivity, fix the SSN-holding tool first, and make registration easy enough that people use it instead of going around IT."
  });

  SCN.push({
    id: "SC-GRC-19", title: "Controls Assessment and Audit: SIS", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-audit-3019",
    briefing: {
      from: "Internal Audit", subject: "Controls assessment of the Banner SIS",
      body: "Internal Audit needs an independent assessment of the security controls protecting Banner, the Student Information System for 38,000 students. Using NIST SP 800-53A as the method, you will test each control two ways: is it implemented, and is it actually operating effectively. The materials below are our control-test results, with the evidence gathered for each. Several controls exist on paper but are not followed in practice, and your job is to call those out as findings. Document each result, attach the evidence, and write a recommendation with an owner and a due date for every gap. Work from the materials and defend each finding against the evidence, not against opinion.",
      objectives: ["Confirm the controls in scope and the 800-53A assessment method", "Test each control for both implementation and effectiveness", "Document findings with evidence and owned, dated recommendations"],
      tactics: ["NIST SP 800-53A", "Controls Assessment"]
    },
    dossier: [
      { title: "Control test results", intro: "Each control assessed for implementation and effectiveness, with the objective evidence gathered.",
        table: { headers: ["Control", "Implemented?", "Effective?", "Evidence"], rows: [
          ["AC-2 Account management and recertification", "Yes (policy)", "No", "Policy requires quarterly review; last review was 19 months ago; 230 separated-employee accounts still active"],
          ["IA-2 MFA for Banner access", "Partial", "No", "Enforced for IT staff only; 0% of student and 59% of faculty accounts lack MFA"],
          ["AU-6 Audit log review", "Yes (tooling)", "No", "Logs are collected but no one reviews them; no documented review since the SIEM was installed"],
          ["CP-9 Backup and test restore", "Yes", "Partial", "Nightly immutable backups confirmed; last successful test restore was 8 months ago, outside the annual requirement"],
          ["CM-6 Configuration baseline", "Yes", "Yes", "Hardened baseline applied and verified on all Banner servers in the last scan"],
          ["AC-6 Least privilege", "Yes (policy)", "No", "27 standard users hold registrar admin rights with no documented business need"]
        ] } },
      { title: "The 800-53A method", bullets: [
        "Each control objective is assessed by three methods: examine the artifacts, interview the staff, and test the control in operation.",
        "Implemented means the control exists and is in place. Effective means it is operating as intended and producing the result it should.",
        "A control can be implemented but not effective. A documented policy that nobody follows is the classic example, and it is still a finding.",
        "Findings are rated by the risk of the gap, and each needs a recommendation, a named owner, and a due date to drive remediation.",
        "Independence is what gives the assessment credibility with leadership and the audit committee. The assessor must not own the controls being tested."
      ] },
      { title: "Audit committee context", paras: [
        "The committee meets quarterly and expects findings ranked by risk, not a flat list. The two account-related findings, AC-2 and AC-6, both leave excessive standing access into a 38,000-student system and rate highest.",
        "One control, CM-6, passed both implementation and effectiveness and should be reported as a strength, not buried among the gaps. Reporting what works is part of a credible assessment."
      ] }
    ],
    deliverables: [
      ["Controls assessment report (Word document)", "For each control: the test method, the evidence, the implemented and effective results, the finding if any, and a recommendation with owner and due date."],
      ["Executive brief (Word document)", "One page for the audit committee on overall control effectiveness, the highest-risk findings, and the one strength to acknowledge."],
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Findings and remediation tracker (Word or Excel)", "Every finding ranked by risk, with owner, due date, and status, ready for the next committee meeting."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the control findings and recommendations to leadership as if briefing the audit committee. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "What does an 800-53A assessment actually determine?", options: [
          "How many users the system has.",
          "Whether each control is implemented and operating effectively.",
          "The dollar value of the server hardware."
        ], correct: 1, rationale: "800-53A assesses whether controls work, not just whether they exist. User counts and hardware value are irrelevant to control effectiveness." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "Per the method, how is a control objectively tested?", options: [
          "By examining artifacts, interviewing staff, and testing the control in operation.",
          "By assuming it works because a policy exists.",
          "By asking the control owner once and moving on."
        ], correct: 0, rationale: "Examine, interview, and test is the 800-53A method for gathering objective evidence. Assuming or a single question gives no evidence." },
        { id: "p3", prompt: "AC-2 has a quarterly-review policy but the last review was 19 months ago and 230 separated accounts are active. The result is:", options: [
          "Fully effective, since the policy exists.",
          "Out of scope for the assessment.",
          "Implemented but not effective, a finding."
        ], correct: 2, rationale: "The control exists on paper but is not operating. A policy nobody follows is implemented but not effective, which is a finding under the method." }
      ]},
      { phase: "Gaps", steps: [
        { id: "p4", prompt: "Which finding should rate highest for the committee?", options: [
          "CP-9 backups, where the test restore is 8 months old.",
          "AC-6 least privilege, with 27 users holding registrar admin rights with no business need.",
          "CM-6 configuration baseline, which passed."
        ], correct: 1, rationale: "Excessive standing admin access into a 38,000-student system is the highest-risk gap. The backup test is overdue but lower risk, and CM-6 is a passing strength, not a finding." }
      ]},
      { phase: "Plan", steps: [
        { id: "p5", prompt: "What must every finding carry to drive remediation?", options: [
          "A recommendation, a named owner, and a due date.",
          "Just a description of what is wrong.",
          "A note that it will be looked at eventually."
        ], correct: 0, rationale: "Findings only lead to fixes when they carry an action, an owner, and a date. A bare description or a vague someday note changes nothing." }
      ]},
      { phase: "Report", steps: [
        { id: "p6", prompt: "Why does the assessor's independence matter to this audit?", options: [
          "It does not; only the findings matter.",
          "It exists only to slow the process down.",
          "An independent assessor gives leadership and the committee a credible, unbiased result."
        ], correct: 2, rationale: "Independence, the assessor not owning the controls tested, is what makes the result trustworthy to leadership and the audit committee." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "From the results table, how many controls are findings (implemented but not fully effective)?", type: "single", options: [
        "One.",
        "Three.",
        "Five.",
        "All six."
      ], answer: 2, points: 15, explain: "AC-2, IA-2, AU-6, CP-9, and AC-6 all fall short on effectiveness. Only CM-6 passed both, so five controls are findings." },
      { id: "q2", prompt: "Which two findings leave excessive standing access into the SIS and rate highest? Select two.", type: "multi", options: [
        "AC-2 with 230 active separated-employee accounts.",
        "AC-6 with 27 users holding unneeded registrar admin rights.",
        "CM-6 configuration baseline.",
        "CP-9 backup test restore timing."
      ], answer: [0, 1], points: 15, explain: "Both account controls leave too much standing access into a 38,000-student system, the highest-risk gaps. CM-6 passed and CP-9 is a lower-risk timing issue." },
      { id: "q3", prompt: "Why should CM-6 appear in the report even though it is not a finding?", type: "single", options: [
        "To pad the report length.",
        "Because reporting a control that works is part of a credible, balanced assessment.",
        "Because it is the highest risk.",
        "It should not appear at all."
      ], answer: 1, points: 10, explain: "A credible assessment reports strengths as well as gaps. CM-6 passed implementation and effectiveness, so it belongs in the report as a strength." },
      { id: "q4", prompt: "The IA-2 evidence shows MFA enforced for IT staff only. What is the most defensible result for that control?", type: "single", options: [
        "Not implemented at all.",
        "Implemented and fully effective.",
        "Out of scope.",
        "Partially implemented and not effective, a finding."
      ], answer: 3, points: 10, explain: "MFA exists for IT staff but 0% of students and 59% of faculty lack it, so the control is only partially implemented and is not effective at protecting Banner access. That is a finding." }
    ],
    hints: ["800-53A asks whether a control works, not just whether it is written down.", "Gather objective evidence three ways: examine, interview, test.", "Rank findings by risk. Excessive standing access into a 38,000-student system outranks an overdue backup test."],
    answerKey: { rootCause: "The Banner controls assessment under NIST SP 800-53A finds five of six controls implemented on paper but not operating effectively: account recertification (AC-2) 19 months overdue with 230 active separated accounts, partial MFA (IA-2), unreviewed audit logs (AU-6), an overdue backup test restore (CP-9), and excessive least privilege (AC-6) with 27 unneeded admins. The two account controls leave the most standing access and rate highest. CM-6 passed and should be reported as a strength. Each finding carries an owned, dated recommendation, and the assessor's independence gives the result credibility.", expectedIOCs: [], containment: ["Test each control for implementation and effectiveness using examine, interview, and test", "Rank findings by risk, with the AC-2 and AC-6 access gaps highest, and report CM-6 as a strength", "Attach a recommendation, a named owner, and a due date to every finding"] },
    debrief: "An audit asks a sharper question than a checklist: not is the control written down, but does it actually work. Here five controls exist on paper yet fail in practice, and the two account controls that leave excessive standing access into a 38,000-student system rate highest. 800-53A gives you the examine-interview-test method, independence gives the result its credibility, and owned, dated recommendations turn findings into fixes."
  });

  SCN.push({
    id: "SC-GRC-20", title: "Acceptable Use Policy Development", tier: "GRC", kind: "grc",
    categories: ["Governance, Risk and Compliance"], severity: "low", seed: "grc-aup-3020",
    briefing: {
      from: "CISO", subject: "Refresh the acceptable use policy",
      body: "Our acceptable use policy was last updated in 2014 and predates the cloud, the smartphone era at work, and generative AI entirely. Two recent incidents traced straight back to the gaps, and the policy gives us no clear rule to point to. The materials below are a gap analysis of the current AUP against the topics a modern policy must cover, plus the two incidents that exposed the holes. Work the gap table, judge which gaps matter most, and draft a refreshed policy that is plain-language, specific, and actually enforceable. Then plan the review, approval, and acknowledgment so it can be adopted. Use the materials and defend your priorities and your wording choices against them.",
      objectives: ["Identify what a modern AUP must cover from the gap analysis", "Write clear, specific, enforceable rules in plain language", "Plan review, approval, and a tracked acknowledgment for adoption"],
      tactics: ["Acceptable Use Policy", "Governance"]
    },
    dossier: [
      { title: "AUP gap analysis", intro: "Each topic a modern AUP should cover, whether the current 2014 policy covers it, and the issue.",
        table: { headers: ["Topic", "Covered in current AUP?", "Issue"], rows: [
          ["Cloud and personal file-sharing services", "No", "No rule on storing college data in personal Dropbox, Drive, or similar"],
          ["Bring-your-own-device (BYOD)", "Partial", "Mentions personal laptops once but sets no security or data rules for phones"],
          ["Generative AI tools", "No", "Silent on pasting student data or college data into AI tools"],
          ["Email and phishing responsibilities", "Yes", "Covered, but references a retired email system and an old reporting address"],
          ["Acceptable personal use", "Yes", "Still references peer-to-peer file sharing and instant messenger, not modern apps"],
          ["Consequences and enforcement", "Partial", "States rules exist but names no consequences and no acknowledgment requirement"]
        ] } },
      { title: "Incidents that exposed the gaps", bullets: [
        "A staff member uploaded a spreadsheet of 1,400 student records to a personal cloud drive to work from home. No AUP rule prohibited it, so there was nothing to enforce.",
        "A faculty member pasted a roster of student names and grades into a free AI chatbot to draft feedback. The policy said nothing about AI, and the data may now be retained by the vendor.",
        "In both cases, HR asked which policy was violated and the answer was none clearly enough to act on."
      ] },
      { title: "What makes an AUP enforceable", paras: [
        "Rules people cannot understand do not get followed, and rules that are vague cannot be enforced. Plain language and specific prohibitions are what make a policy usable.",
        "An AUP touches many groups, so it needs review by legal, HR, IT, and student representatives before approval. Skipping a group invites a rule that cannot be applied to them.",
        "Enforcement rests on two things: formal leadership approval and a recorded acknowledgment from each user. Without the acknowledgment, you cannot show the user agreed to the rule you are enforcing."
      ] }
    ],
    deliverables: [
      ["Draft acceptable use policy (Word document)", "The full refreshed policy: scope, plain-language rules covering cloud, BYOD, and AI, consequences, and an acknowledgment section."],
      ["Executive brief (Word document)", "One page for leadership on what changed since 2014, which gaps the recent incidents exposed, and how the policy will be adopted."],
      ["In-app assessment", "Work the assessment steps and the graded questions on the Assessment Workflow screen. This produces your completion code."],
      ["Adoption plan (Word document)", "The review, approval, and tracked-acknowledgment steps, with the groups to involve and the rollout communication."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the new policy and adoption plan to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Scope", steps: [
        { id: "p1", prompt: "From the gap table, which topics is the 2014 AUP completely silent on?", options: [
          "Email and acceptable personal use.",
          "Enforcement and consequences only.",
          "Cloud and personal file-sharing and generative AI tools."
        ], correct: 2, rationale: "The table marks cloud and AI as not covered at all. Email and personal use are covered but outdated, and enforcement is partial, not absent." }
      ]},
      { phase: "Draft", steps: [
        { id: "p2", prompt: "How should the new rules be written so people follow and you can enforce them?", options: [
          "In dense legalese that covers every edge case.",
          "In plain language with specific, enforceable prohibitions.",
          "As vague suggestions to allow flexibility."
        ], correct: 1, rationale: "People only follow rules they understand, and only specific rules can be enforced. Legalese goes unread and vague suggestions cannot be applied." },
        { id: "p3", prompt: "The faculty AI incident shows the AUP needs which specific rule?", options: [
          "A clear rule against pasting student or college data into AI tools without approval.",
          "A ban on all email attachments.",
          "A rule about peer-to-peer file sharing."
        ], correct: 0, rationale: "A roster pasted into a free AI tool exposed FERPA data with no rule to cite. The fix is a specific prohibition on putting protected data into unapproved AI tools." }
      ]},
      { phase: "Review", steps: [
        { id: "p4", prompt: "Who should review the draft before approval?", options: [
          "Only the policy author.",
          "No one; speed matters more.",
          "Legal, HR, IT, and student representatives."
        ], correct: 2, rationale: "An AUP applies to many groups. Legal, HR, IT, and students each catch a rule that cannot be applied to them, which is why the materials require all four." }
      ]},
      { phase: "Approve", steps: [
        { id: "p5", prompt: "What two things make the policy enforceable?", options: [
          "Formal leadership approval and a recorded acknowledgment from each user.",
          "Posting it on a website and hoping people read it.",
          "Word of mouth from supervisors."
        ], correct: 0, rationale: "The HR question in both incidents was which policy was violated. Approval plus a recorded acknowledgment is what lets you show the user agreed to the rule." }
      ]},
      { phase: "Adopt", steps: [
        { id: "p6", prompt: "How should the refreshed AUP be rolled out?", options: [
          "Posted once with no announcement.",
          "Kept internal to IT.",
          "Communicated to students and staff with a tracked acknowledgment."
        ], correct: 2, rationale: "Adoption needs active communication and a tracked acknowledgment so there is a record each person agreed. A silent posting or an IT-only file does not reach the community." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "From the gap table, which two topics is the current AUP completely missing? Select two.", type: "multi", options: [
        "Cloud and personal file-sharing services.",
        "Generative AI tools.",
        "Email and phishing responsibilities.",
        "Acceptable personal use."
      ], answer: [0, 1], points: 15, explain: "Cloud and AI are both marked not covered. Email and personal use are covered but reference retired systems, so they need updating, not adding." },
      { id: "q2", prompt: "What did both recent incidents have in common?", type: "single", options: [
        "Malware was installed on a server.",
        "There was no clear AUP rule for HR to enforce against.",
        "An outside attacker breached the network.",
        "The email gateway failed."
      ], answer: 1, points: 15, explain: "In both the cloud upload and the AI paste, HR asked which policy was violated and found none clear enough to act on. The missing rules are the common thread." },
      { id: "q3", prompt: "What two things make the refreshed policy enforceable?", type: "single", options: [
        "A long appendix and a glossary.",
        "Broad, general language that tries to cover everything.",
        "Posting it on the intranet only.",
        "Formal leadership approval and a recorded user acknowledgment."
      ], answer: 3, points: 10, explain: "Enforcement rests on formal approval and a recorded acknowledgment so you can show the user agreed to the rule being applied." },
      { id: "q4", prompt: "The staff cloud-upload incident most directly argues for adding which rule to the AUP?", type: "single", options: [
        "A prohibition on storing college data in personal cloud or file-sharing services.",
        "A rule requiring quarterly password changes.",
        "A ban on personal laptops entirely.",
        "A rule about acceptable break-room use."
      ], answer: 0, points: 10, explain: "A staff member moved 1,400 student records to a personal cloud drive with no rule against it. The gap the incident exposes is exactly the missing cloud and personal file-sharing prohibition." }
    ],
    hints: ["Start with the topics marked not covered: cloud and AI are the new gaps.", "Both incidents failed for the same reason, no clear rule to enforce. Write that rule plainly.", "Enforceability needs two things: approval and a recorded acknowledgment from each user."],
    answerKey: { rootCause: "The 2014 AUP predates cloud, modern BYOD, and generative AI, leaving cloud file-sharing and AI tools completely uncovered and email, personal use, and enforcement outdated or incomplete. Two incidents, a 1,400-record cloud upload and a student roster pasted into a free AI tool, exposed the gaps when HR had no clear rule to enforce. The refresh adds plain, specific, enforceable rules for cloud, BYOD, and AI, is reviewed by legal, HR, IT, and students, is formally approved, and is adopted through a tracked acknowledgment.", expectedIOCs: [], containment: ["Add plain, specific, enforceable rules for cloud, BYOD, and AI tools", "Review the draft with legal, HR, IT, and student representatives", "Approve the policy and roll it out with a tracked user acknowledgment"] },
    debrief: "An acceptable use policy sets the ground rules for the whole community, and a decade-old one leaves real gaps that incidents will find. The two incidents here both failed the same way: no clear rule for HR to enforce. Keep the policy current with the tools people actually use, write it so people can follow it, and make sure there is a record they agreed."
  });

SCN.push({
    id: "SC-GRC-21", title: "Vendor Breach Response: Billing SaaS", tier: "GRC",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-vendor-3021",
    briefing: {
      from: "CISO", subject: "Breach notice from the BVHN billing vendor",
      body: "MedLedger, the SaaS billing vendor for our BVHN health partner, sent a breach notice at 6:40 this morning. Their integration uses one OAuth token granted into our cloud tenant, and that token can read the BVHN billing dataset, about 41,200 patient billing records. MedLedger says an attacker stole a set of customer API tokens, but they will not confirm whether ours was among them. Do not take their word for it. Confirm in the SIEM feed whether the token was actually used to pull data from our side and where it went, then use the materials below to reassess the vendor with HECVAT and check the business associate agreement. The data is patient billing, so HIPAA and the BAA are both in scope, and the notification clock may already be running.",
      objectives: ["Confirm whether the vendor token accessed our data and what was taken", "Scope the exposure and the regulated data involved", "Reassess the vendor's risk and verify the business associate agreement"],
      tactics: ["Initial Access", "Exfiltration", "Collection"]
    },
    logScript: [
      { t: 3, template: "oauth_consent" }, { t: 7, template: "decoy_fp" },
      { t: 11, template: "mass_download" }, { t: 16, template: "cloud_upload" },
      { t: 22, template: "exfil_https" }
    ],
    repeat: [{ template: "mass_download", start: 24, end: 70, every: 6 },
             { template: "decoy_fp", start: 12, end: 80, every: 14 }],
    finale: [{ t: 76, template: "exfil_https" }],
    iocs: [
      { type: "domain", ref: "domain.exfil", reputation: "malicious", mitre: "T1567.002", note: "Destination the vendor token data was pushed to" },
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1041", note: "Exfiltration endpoint" }
    ],
    dossier: [
      { title: "MedLedger vendor profile and prior rating", intro: "What we knew about this vendor before the breach.",
        table: { headers: ["Attribute", "Value"], rows: [
          ["Service", "Cloud billing and claims for BVHN"],
          ["Data accessed", "Patient billing records (PHI)"],
          ["Last HECVAT review", "14 months ago"],
          ["Prior risk rating", "Moderate (approved with conditions)"],
          ["BAA on file", "Yes, signed 2 years ago, never reviewed since"],
          ["Integration method", "Single OAuth token, read scope on billing dataset"],
          ["Token last rotated", "Never (since onboarding)"]
        ] } },
      { title: "What the token could reach", intro: "Scope of the OAuth grant and the data at stake.",
        table: { headers: ["Data element", "Records", "Classification", "Regulation"], rows: [
          ["Patient billing and claims", "41,200", "Restricted PHI", "HIPAA"],
          ["Insurance and policy numbers", "41,200", "Restricted PHI", "HIPAA"],
          ["Patient names and addresses", "41,200", "Restricted PII", "State breach law"],
          ["Public payment FAQ pages", "public", "Public", "None"]
        ] } },
      { title: "HECVAT and BAA context", bullets: [
        "The signed BAA requires MedLedger to report a security incident to us within 5 business days. Their notice arrived 11 days after their stated detection date.",
        "The prior HECVAT did not require token rotation, encryption-at-rest attestation, or proof of a SOC 2 report. Those gaps were accepted as conditions to revisit at renewal.",
        "HIPAA gives a covered entity up to 60 days to notify affected individuals once a breach is known. The breach is known to us as of today.",
        "MedLedger holds PHI for BVHN, which makes them a business associate. A current BAA with breach-notification terms is mandatory under HIPAA."
      ] }
    ],
    deliverables: [
      ["In-app investigation and assessment", "Confirm the exposure in the logs, work the assessment steps, and answer the graded questions. This produces your completion code."],
      ["Vendor risk reassessment (HECVAT) (Word document)", "Re-rate MedLedger's risk in light of the breach, using the HECVAT questionnaire as your framework. Cite the late notice, the never-rotated token, and the missing attestations, then recommend approve with conditions, suspend, or terminate."],
      ["Business associate agreement review (Word document)", "Confirm the BAA is in place and check its breach-notification and data-handling terms against what actually happened, including the 5-day reporting clause the vendor appears to have missed."],
      ["Executive brief and notification memo (Word document)", "One page for leadership and a draft notification decision: who must be told, by when, under HIPAA and state breach law."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present what the token accessed, the regulated data involved, and your vendor recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Confirm", steps: [
        { id: "p1", prompt: "What in the feed confirms the vendor token actually pulled data, not just that a breach was reported?", options: ["A help-desk ticket about slow email", "A single failed login", "The OAuth grant tied to the vendor, followed by a mass download from the tenant and an outbound upload"], correct: 2, rationale: "The OAuth grant plus a mass download and an outbound upload is the chain that proves the token was used to take data. A ticket or one failed login proves nothing about exfiltration." }
      ]},
      { phase: "Scope", steps: [
        { id: "p2", prompt: "The materials list 41,200 records the token could reach. Which classification drives the response?", options: ["Patient billing data, which is PHI under HIPAA", "Public payment FAQ pages", "Aggregated, de-identified billing totals"], correct: 0, rationale: "Billing and claims tied to patients are protected health information. The 41,200 PHI records set the legal and notification requirements. The FAQ pages and an address are not regulated." }
      ]},
      { phase: "Contain", steps: [
        { id: "p3", prompt: "First containment action for a compromised vendor integration?", options: ["Email the vendor and ask them to stop", "Revoke the vendor's OAuth token and rotate the integration credentials", "Wait for their next breach update"], correct: 1, rationale: "Revoking the token cuts the access immediately on your side. You control the grant; do not wait on a vendor who already reported 11 days late." }
      ]},
      { phase: "Reassess", steps: [
        { id: "p4", prompt: "Given the prior Moderate rating, the late notice, and a never-rotated token, how should the vendor's risk change?", options: ["Lower it, because they self-reported honestly", "Leave it unchanged, since a breach can happen to anyone", "Re-rate it higher using the HECVAT, and require token rotation, SOC 2 evidence, and faster reporting as conditions"], correct: 2, rationale: "A confirmed breach plus a missed reporting clause raises residual risk above Moderate. HECVAT is the higher-ed framework for re-rating and setting binding conditions. Honesty does not lower a demonstrated risk." }
      ]},
      { phase: "Decide", steps: [
        { id: "p5", prompt: "The contract review and notification analysis should confirm what for this PHI?", options: [
          "A business associate agreement (BAA) is in place, its 5-day reporting term was breached, and the HIPAA 60-day notification clock now applies",
          "Nothing is needed because the vendor is a SaaS provider",
          "A marketing co-branding agreement governs the data"
        ], correct: 0, rationale: "Any vendor handling PHI needs a BAA, and ours sets a 5-day reporting term the vendor missed. The HIPAA clock is up to 60 days from when we know, which is now. A SaaS label does not remove HIPAA, and a co-branding deal is irrelevant." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What single action stops the vendor token from being used further?", type: "single", options: ["Reset every student password", "Revoke the OAuth token and rotate the credentials", "Disable the campus wifi"], answer: 1, points: 15, explain: "The exposure is the vendor's token. Revoke it and rotate the credentials to cut the access. Student passwords and wifi are unrelated." },
      { id: "q2", prompt: "Which two indicators belong on the blocklist from this case?", type: "multi", options: ["The exfiltration domain", "The exfiltration IP", "The college's own cloud tenant URL", "The CISO's mailbox"], answer: [0, 1], points: 15, explain: "Block the adversary's exfiltration domain and IP. Never block your own legitimate infrastructure like the tenant URL or a mailbox." },
      { id: "q3", prompt: "Because the data is PHI, the vendor relationship requires:", type: "single", options: ["A press release", "A new firewall only", "A business associate agreement (BAA)"], answer: 2, points: 10, explain: "HIPAA requires a BAA with any business associate that handles PHI. A firewall or a press release does not satisfy that requirement." },
      { id: "q4", prompt: "MedLedger reported the breach 11 days after their stated detection date. Against the BAA's 5-day reporting term, this is:", type: "single", options: ["A breach of the BAA's notification clause and a finding for the HECVAT reassessment", "Acceptable, since HIPAA gives the college up to 60 days", "Irrelevant, because they reported eventually"], answer: 0, points: 10, explain: "The 60-day HIPAA window is the college's clock to notify individuals, not the vendor's reporting deadline. The BAA sets 5 business days, which they missed, so it is a contract breach and a HECVAT finding." }
    ],
    hints: ["Follow the OAuth grant to a mass download and then an outbound upload. That chain proves data left.", "Classify the data first. The 41,200 PHI records set the legal requirements.", "Revoke the token on your side before chasing the vendor, and check the BAA's reporting clock against their 11-day delay."],
    answerKey: { rootCause: "A compromised OAuth token belonging to the MedLedger billing vendor was used to mass-download about 41,200 patient billing records (PHI) from the college cloud tenant and exfiltrate them. The vendor reported 11 days late, breaching the BAA's 5-day term. The response is to revoke the token, scope the PHI exposure, reassess the vendor with HECVAT and binding conditions, and verify the BAA and HIPAA notification duties.", expectedIOCs: ["domain.exfil", "ip.exfil"], containment: ["Revoke the vendor OAuth token and rotate integration credentials", "Block the exfiltration domain and IP", "Reassess the vendor with HECVAT and verify the BAA and breach-notification terms"] },
    debrief: "Third-party breaches are still your incident. Confirm what the vendor's access actually touched in the feed, contain on your own side first, then turn the event into a HECVAT reassessment and a BAA and notification review. In healthcare, the BAA terms and the HIPAA notification clock are not optional, and a late vendor notice is itself a finding."
  });

  SCN.push({
    id: "SC-GRC-22", title: "FERPA Data Exposure: Misconfigured Cloud Share", tier: "GRC",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-ferpa-3022",
    briefing: {
      from: "CISO", subject: "Public cloud share holding student records",
      body: "The Advising department set a cloud folder of student records to public so an off-site staffer could read it, and search engines began indexing it. We found it when a student googled their own name and saw a transcript link. The folder was open for about 9 days before we caught it. Confirm in the SIEM feed what was exposed and whether anyone actually pulled the data, then use the records inventory below to scope the FERPA exposure and determine the notification duty. Contain the exposure first, before you write a single word of analysis.",
      objectives: ["Confirm the exposure and whether records were downloaded", "Scope the FERPA records involved", "Determine the breach-notification duty and recommend notification"],
      tactics: ["Collection", "Exfiltration"]
    },
    logScript: [
      { t: 3, template: "ct_public_bucket" }, { t: 8, template: "decoy_fp" },
      { t: 13, template: "mass_download" }, { t: 19, template: "exfil_https" }
    ],
    repeat: [{ template: "mass_download", start: 22, end: 70, every: 7 },
             { template: "decoy_fp", start: 12, end: 80, every: 15 }],
    finale: [{ t: 75, template: "exfil_https" }],
    iocs: [
      { type: "domain", ref: "domain.exfil", reputation: "malicious", mitre: "T1567.002", note: "Destination records were copied to after public exposure" },
      { type: "ip", ref: "ip.exfil", reputation: "malicious", mitre: "T1530", note: "Address that pulled the exposed records" }
    ],
    dossier: [
      { title: "Exposed records inventory", intro: "What sat in the public folder, by type and sensitivity.",
        table: { headers: ["Record type", "Count", "Sensitivity", "Regulation"], rows: [
          ["Transcripts and grades", "1,840", "High", "FERPA"],
          ["Student SSNs in advising notes", "210", "High", "FERPA, state PII law"],
          ["Disability accommodation letters", "95", "High", "FERPA, ADA-related"],
          ["Advising appointment schedules", "1,840", "Moderate", "FERPA"],
          ["Department public flyers", "12", "None", "None"]
        ] } },
      { title: "Exposure window and indexing evidence", bullets: [
        "The folder permission changed from private to anyone-with-the-link, then to fully public, on a date 9 days before discovery.",
        "Search-engine cache shows at least 3 transcript files were indexed and appeared in public results.",
        "Cloud access logs show downloads from one external address that is not on any known college or partner network.",
        "There is no DLP rule today that alerts on a folder of student records being made public."
      ] },
      { title: "Notification context", paras: [
        "FERPA does not impose a fixed breach-notification deadline, but it requires the institution to address unauthorized disclosure of education records and may require notice as a matter of policy and best practice. The 210 SSNs pull in Texas breach-notification law, which does set deadlines and may require notice to the state attorney general above a threshold of affected residents. Scope first, because the count of affected students and the data types decide which notices are mandatory versus discretionary."
      ] }
    ],
    deliverables: [
      ["In-app investigation and assessment", "Confirm the exposure in the logs, work the assessment steps, and answer the graded questions. This produces your completion code."],
      ["FERPA breach assessment and notification memo (Word document)", "Scope the records exposed from the inventory, determine the FERPA and state-law notification duty, and draft who must be told, by when, including the SSN-driven state obligations."],
      ["Executive brief (Word document)", "One page for leadership on the exposure, the FERPA impact, and the notification decision."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present what was exposed, the FERPA impact, and your notification recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Confirm", steps: [
        { id: "p1", prompt: "What in the feed confirms records were actually taken, not just exposed?", options: ["A single failed login", "A public-access event followed by a mass download and an outbound copy", "A help-desk ticket"], correct: 1, rationale: "Exposure plus a mass download and an outbound copy shows the data was actually pulled, not just visible. A failed login or a ticket does not." }
      ]},
      { phase: "Contain", steps: [
        { id: "p2", prompt: "First containment action?", options: ["Email the department to fix it later", "Wait and watch the access logs", "Remove public access on the folder and revoke the share links"], correct: 2, rationale: "Stop the exposure immediately by removing public access and killing the links. Watching or deferring lets more records walk out." }
      ]},
      { phase: "Scope", steps: [
        { id: "p3", prompt: "Using the inventory, which records most expand the legal exposure beyond FERPA alone?", options: ["The 210 SSNs in advising notes, which trigger state breach law", "The 12 public flyers", "The appointment schedules only"], correct: 0, rationale: "The SSNs add Texas breach-notification obligations on top of FERPA, including possible attorney-general notice. Flyers are public and schedules alone do not add the state PII trigger." }
      ]},
      { phase: "Notify", steps: [
        { id: "p4", prompt: "How is the notification decision made?", options: ["By guessing a number", "By skipping it since FERPA has no fixed deadline", "By scoping whose records were exposed and applying both FERPA and state breach law"], correct: 2, rationale: "Notification depends on whose regulated data was exposed and every applicable law. FERPA having no fixed clock does not remove the state-law duty created by the SSNs." }
      ]},
      { phase: "Improve", steps: [
        { id: "p5", prompt: "What prevents a repeat of this exposure?", options: ["Default-private sharing, a DLP rule on public student-record links, and periodic public-link audits", "Hoping it does not happen again", "Deleting the cloud platform"], correct: 0, rationale: "Secure-by-default sharing plus DLP and link audits stop the next exposure. The materials note there is no such DLP rule today, which is the gap to close." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "What confirms the records were actually taken?", type: "single", options: ["A single 4625 event", "A mass download and outbound copy after the public exposure", "A slow network"], answer: 1, points: 15, explain: "The download plus exfiltration after exposure shows the data was pulled, not just visible. One failed-login event proves nothing." },
      { id: "q2", prompt: "Select the two indicators to block.", type: "multi", options: ["The exfiltration domain", "The pulling IP", "The college's own SharePoint URL", "The registrar's mailbox"], answer: [0, 1], points: 15, explain: "Block the adversary's destination domain and the IP that pulled the data, never your own infrastructure." },
      { id: "q3", prompt: "What most expands the notification duty beyond FERPA here?", type: "single", options: ["The folder's color", "The 210 exposed SSNs, which trigger state breach law", "The number of files"], answer: 1, points: 10, explain: "The SSNs pull in Texas breach-notification law with real deadlines, on top of the FERPA education-record exposure." },
      { id: "q4", prompt: "The folder was public for about 9 days and search-engine cache shows transcripts were indexed. What does the indexing evidence establish for the assessment?", type: "single", options: ["That the data is misclassified", "That no real exposure occurred since it was internal", "That the records were publicly reachable and cached, so exposure is confirmed and the cached copies must be addressed in remediation"], answer: 2, points: 10, explain: "Indexed, cached transcripts prove the records were reachable by anyone, not just visible internally, and the cached copies are part of containment. The window and cache do not bear on classification." }
    ],
    hints: ["Look for the public-access event, then the mass download, then the outbound copy.", "Contain by removing public access and revoking links before anything else.", "Scope the inventory. The 210 SSNs are what turn a FERPA matter into a state-law deadline."],
    answerKey: { rootCause: "A misconfigured cloud folder exposed FERPA-protected student records publicly for about 9 days, search engines indexed transcripts, and an external address mass-downloaded and exfiltrated the data. The 210 SSNs in the folder add state breach-notification duties. The response removes public access, scopes the exposed records, and triggers FERPA and state breach notification.", expectedIOCs: ["domain.exfil", "ip.exfil"], containment: ["Remove public access and revoke the share links", "Block the exfiltration domain and IP", "Scope the exposed records and execute FERPA and state breach notification"] },
    debrief: "A misconfiguration is still a breach when data walks out the door. Contain the exposure first, prove what was actually taken in the feed, then let the scope of the regulated records, especially the SSNs, drive an honest notification decision rather than wishful thinking."
  });

  SCN.push({
    id: "SC-GRC-23", title: "Financial-Aid Phishing to GLBA Incident", tier: "GRC",
    categories: ["Governance, Risk and Compliance"], severity: "high", seed: "grc-bec-3023",
    briefing: {
      from: "CISO", subject: "Compromised financial aid mailbox",
      body: "A financial aid officer clicked a phishing link and entered credentials on a fake login page yesterday afternoon. The account now has a hidden inbox rule that auto-deletes any message containing the words wire, payment, or invoice, and a fraudulent wire request for 48,500 dollars went out to a new vendor account this morning. Aid data is GLBA-covered, so this is both a security incident and a compliance event. Confirm the compromise in the SIEM feed, use the materials to scope the GLBA data the mailbox touched, then handle containment and the GLBA incident report and notification analysis.",
      objectives: ["Confirm the account compromise and the mail rule", "Scope the GLBA-covered data exposed", "Handle containment and the GLBA incident and notification"],
      tactics: ["Initial Access", "Collection", "Defense Evasion"]
    },
    logScript: [
      { t: 3, template: "phish_received" }, { t: 7, template: "decoy_fp" },
      { t: 11, template: "impossible_travel" }, { t: 16, template: "inbox_rule" },
      { t: 22, template: "bec_wire" }
    ],
    repeat: [{ template: "decoy_fp", start: 10, end: 80, every: 13 },
             { template: "inbox_rule", start: 26, end: 64, every: 12 }],
    finale: [{ t: 74, template: "bec_wire" }],
    iocs: [
      { type: "domain", ref: "domain.phish", reputation: "malicious", mitre: "T1566", note: "Sender domain of the aid-office phish" },
      { type: "url", ref: "url.phish", reputation: "malicious", mitre: "T1566", note: "Credential-harvest page that captured the login" }
    ],
    dossier: [
      { title: "Compromised account and rule details", intro: "What the takeover looks like in identity and mail.",
        table: { headers: ["Attribute", "Value"], rows: [
          ["Account", "Financial aid officer mailbox"],
          ["Initial access", "Phishing link, credentials entered on fake page"],
          ["MFA on the account", "Not enforced at time of compromise"],
          ["Sign-in anomaly", "Impossible travel, foreign IP same hour as local login"],
          ["Hidden inbox rule", "Auto-delete messages containing wire, payment, invoice"],
          ["Fraudulent wire", "48,500 dollars to a new vendor account"],
          ["Wire status", "Requested this morning, not yet cleared"]
        ] } },
      { title: "GLBA data the mailbox could reach", intro: "Customer information in scope under the GLBA Safeguards Rule.",
        table: { headers: ["Data element", "Approx. records", "Sensitivity", "Regulation"], rows: [
          ["FAFSA and aid applications", "3,100", "High", "GLBA Safeguards Rule"],
          ["Bank account and routing numbers", "2,400", "High", "GLBA, state PII law"],
          ["SSNs in aid correspondence", "3,100", "High", "GLBA, state PII law"],
          ["General aid policy emails", "many", "Low", "None"]
        ] } },
      { title: "GLBA incident and notification context", bullets: [
        "Under the updated GLBA Safeguards Rule, the institution must investigate and document security incidents and may have notification obligations for events affecting customer information at scale.",
        "The hidden inbox rule is a defense-evasion technique meant to hide the fraudulent wire thread from the real owner. Removing it is part of containment, but the rule's existence is evidence for the report.",
        "The bank and routing numbers and SSNs also trigger state breach-notification law, which has its own deadlines and thresholds.",
        "A documented incident report is required regardless of whether the wire is recovered."
      ] }
    ],
    deliverables: [
      ["In-app investigation and assessment", "Confirm the compromise in the logs, work the assessment steps, and answer the graded questions. This produces your completion code."],
      ["GLBA incident report (Word document)", "Document the compromise, the inbox rule, the wire, the aid data exposed from the inventory, the containment, and the notification analysis under GLBA and state law."],
      ["Executive brief (Word document)", "One page for leadership on the incident, the GLBA impact, and the notification decision."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the compromise, the GLBA impact, and your recommendation to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Confirm", steps: [
        { id: "p1", prompt: "What confirms the account is compromised?", options: ["One spam email in the inbox", "A login from an impossible location plus a hidden inbox rule the user did not set", "A routine password change request"], correct: 1, rationale: "Impossible-travel sign-in and an attacker-created inbox rule together confirm account takeover. A single spam message or a normal password change does not." }
      ]},
      { phase: "Contain", steps: [
        { id: "p2", prompt: "First containment action?", options: ["Reset the credentials, revoke active sessions, and remove the malicious inbox rule", "Email the attacker to negotiate", "Wait for the wire to clear before acting"], correct: 0, rationale: "Cut the attacker's access first: reset, revoke sessions, and delete the rule they planted. Waiting lets the 48,500 dollar wire clear." }
      ]},
      { phase: "Scope", steps: [
        { id: "p3", prompt: "Using the inventory, which data drives the compliance side?", options: ["The public aid policy emails", "Student financial aid data, including bank numbers and SSNs, which is GLBA-covered customer information", "The office floor plan"], correct: 1, rationale: "Aid applications, bank and routing numbers, and SSNs are GLBA-covered customer information and also trigger state PII law. Policy emails are not regulated." }
      ]},
      { phase: "Notify", steps: [
        { id: "p4", prompt: "What determines the notification path?", options: ["The time of day the wire was sent", "Nothing, since money was not lost yet", "The GLBA-covered and state-regulated data exposed and the applicable breach laws"], correct: 2, rationale: "The exposed GLBA data plus the bank numbers and SSNs under state law determine who is notified and when. The notification duty does not depend on whether the wire cleared." }
      ]},
      { phase: "Improve", steps: [
        { id: "p5", prompt: "What reduces the chance of a repeat?", options: ["Removing email from the aid office entirely", "Ignoring it as a one-off", "Enforcing MFA, alerting on or blocking auto-delete inbox rules, and targeted training for the aid office"], correct: 2, rationale: "MFA and inbox-rule controls plus targeted training address the root cause. The materials note MFA was not enforced, which is the gap to close." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "Account takeover here is confirmed by:", type: "single", options: ["A single spam message", "Impossible-travel login plus an attacker-created inbox rule", "A slow mailbox"], answer: 1, points: 15, explain: "The anomalous sign-in and the hidden rule together confirm compromise. Neither alone is conclusive." },
      { id: "q2", prompt: "Select the two indicators to block.", type: "multi", options: ["The phishing domain", "The phishing URL", "outlook.office365.com", "The officer's mailbox"], answer: [0, 1], points: 15, explain: "Block the adversary domain and URL, not legitimate infrastructure like the mail service or the victim's own mailbox." },
      { id: "q3", prompt: "The compliance dimension here is set by:", type: "single", options: ["HIPAA only", "No regulation, since it is just email", "GLBA-covered aid data, with bank numbers and SSNs adding state law"], answer: 2, points: 10, explain: "Financial aid data is customer information under GLBA, and the bank numbers and SSNs add state breach-notification duties. HIPAA does not apply to aid data." },
      { id: "q4", prompt: "The hidden rule auto-deletes messages containing wire, payment, or invoice. What is its purpose, and how should it be handled?", type: "single", options: ["To hide the fraudulent wire thread from the real owner; remove it in containment but document it as evidence", "To organize the officer's inbox; leave it in place", "To improve mail performance; ignore it"], answer: 0, points: 10, explain: "The rule is defense evasion meant to conceal the wire fraud from the victim. It is both something to delete during containment and evidence to preserve in the GLBA incident report." }
    ],
    hints: ["Pair the impossible-travel sign-in with the hidden inbox rule to confirm takeover.", "Contain by resetting credentials, revoking sessions, and deleting the rule before the wire clears.", "Aid data is GLBA-covered, and the bank numbers and SSNs pull in state law too."],
    answerKey: { rootCause: "A phishing email compromised a financial aid mailbox with no MFA, the attacker planted a hidden auto-delete inbox rule and pushed a fraudulent 48,500 dollar wire, and GLBA-covered aid data including bank numbers and SSNs was exposed. Containment resets access and removes the rule; the compliance side handles GLBA incident reporting and state breach notification.", expectedIOCs: ["domain.phish", "url.phish"], containment: ["Reset credentials, revoke sessions, and remove the malicious inbox rule", "Block the phishing domain and URL and stop the fraudulent wire", "Handle GLBA incident reporting and breach notification, and enforce MFA"] },
    debrief: "A phished mailbox in the right office is both a security incident and a compliance event. Contain the takeover fast and recall the wire, then let the GLBA-covered data and the bank numbers and SSNs drive the reporting and notification work. The hidden inbox rule is both something to remove and evidence to document."
  });

  SCN.push({
    id: "SC-GRC-24", title: "Stolen Laptop with PII: Risk Determination", tier: "GRC",
    categories: ["Governance, Risk and Compliance"], severity: "medium", seed: "grc-laptop-3024",
    briefing: {
      from: "CISO", subject: "Stolen staff laptop with student PII",
      body: "An advisor's laptop was stolen from a parked car two nights ago. It held a local spreadsheet with about 120 student records, including names, IDs, and some grades. The asset record shows BitLocker full-disk encryption was enabled and the device was powered off at the time. Since then we see a handful of failed login attempts from an unfamiliar address against the advisor's account, but no confirmed successful logon. The core task is a breach risk determination, not a panic. Confirm the post-theft attempts in the SIEM feed, then use the device and encryption materials below to decide whether the PII was actually at risk and whether that triggers a notification. Do not default to mandatory notice without the analysis.",
      objectives: ["Confirm post-theft access attempts in the logs", "Determine whether the PII was actually at risk, given encryption", "Make a documented breach risk determination and notification decision"],
      tactics: ["Initial Access", "Credential Access"]
    },
    logScript: [
      { t: 4, template: "impossible_travel" }, { t: 9, template: "decoy_fp" },
      { t: 13, template: "rdp_fail" }, { t: 18, template: "rdp_fail" }
    ],
    repeat: [{ template: "rdp_fail", start: 20, end: 68, every: 6 },
             { template: "decoy_fp", start: 12, end: 80, every: 16 }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "suspicious", mitre: "T1078", note: "Unfamiliar address attempting access after the theft" }
    ],
    dossier: [
      { title: "Device and data record", intro: "The asset record for the stolen laptop and what it held.",
        table: { headers: ["Attribute", "Value"], rows: [
          ["Device", "Advisor laptop, college-managed"],
          ["Full-disk encryption", "BitLocker enabled and confirmed in MDM"],
          ["Power state at theft", "Powered off (keys not in memory)"],
          ["Local data", "Spreadsheet, about 120 student records"],
          ["Data fields", "Names, student IDs, some grades"],
          ["SSNs on device", "None"],
          ["Remote wipe", "Issued, device offline, not yet confirmed"]
        ] } },
      { title: "Post-theft access-attempt summary", intro: "What the logs show against the advisor's account after the theft.",
        table: { headers: ["Observation", "Count or status"], rows: [
          ["Failed login attempts from unfamiliar IP", "Several"],
          ["Confirmed successful logons", "None"],
          ["BitLocker recovery key entry attempts", "None recorded"],
          ["Data access or download events", "None"]
        ] } },
      { title: "Encryption safe-harbor context", paras: [
        "Most state breach-notification laws, including Texas, provide a safe harbor when the lost data was encrypted and the decryption key was not also compromised. The device was powered off, so the BitLocker keys were not resident in memory and the disk is at rest and unreadable without the recovery key. The failed logins are against the cloud account, not the disk, and none succeeded. The determination must weigh encryption status, evidence of access, and data sensitivity together, and it must be documented even when the outcome is low risk. A documented low-risk determination is defensible. Concealing a loss is not."
      ] }
    ],
    deliverables: [
      ["In-app investigation and assessment", "Confirm the access attempts in the logs, work the assessment steps, and answer the graded questions. This produces your completion code."],
      ["Breach risk determination (Word document)", "Document the device, the data, the BitLocker encryption status, the failed-only access attempts, and your reasoned determination with an encryption safe-harbor analysis."],
      ["Executive brief and notification decision (Word document)", "One page for leadership with your notification recommendation and the reasoning, including why the encryption safe harbor does or does not apply."],
      ["Asset and encryption attestation (Word document)", "Capture the MDM attestation that BitLocker was enabled and the device was powered off, as the evidence the safe-harbor analysis relies on."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present your risk determination and notification decision to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Confirm", steps: [
        { id: "p1", prompt: "What do the post-theft logs actually show?", options: ["A confirmed data download from the device", "Failed access attempts from an unfamiliar location, but no confirmed success", "Nothing at all"], correct: 1, rationale: "The logs show attempts against the account without a confirmed successful logon and no data access. That distinction is central to the determination." }
      ]},
      { phase: "Assess", steps: [
        { id: "p2", prompt: "Per the device record, what most reduces the risk that the PII was exposed?", options: ["A sticker on the lid", "BitLocker full-disk encryption with the device powered off, making the data unreadable", "A strong opinion that it is fine"], correct: 1, rationale: "Encryption with the device off means the keys were not in memory and the disk is unreadable without the recovery key. That is the pivotal fact, not cosmetics or assertion." }
      ]},
      { phase: "Determine", steps: [
        { id: "p3", prompt: "How is the breach risk determination made?", options: ["By assuming the worst with no analysis", "By ignoring it since it was just a laptop", "By weighing encryption, access evidence, and data sensitivity together"], correct: 2, rationale: "A risk determination weighs the facts: was the data readable, was there confirmed access, how sensitive is it. Assuming the worst or ignoring it are both wrong." }
      ]},
      { phase: "Notify", steps: [
        { id: "p4", prompt: "Given encryption, no SSNs, and no evidence of successful access, the likely outcome is:", options: ["A documented low-risk determination, likely qualifying for the encryption safe harbor from notification", "Mandatory public notification regardless of the facts", "Quietly hiding the incident"], correct: 0, rationale: "Encryption with an uncompromised key provides a safe harbor under most state laws, but only with a documented determination. Mandatory notice regardless ignores the law, and hiding it is never acceptable." }
      ]},
      { phase: "Improve", steps: [
        { id: "p5", prompt: "What prevents the next lost device from being a breach?", options: ["Requiring staff to never take laptops off campus", "Enforced full-disk encryption everywhere and keeping PII off local spreadsheets", "Relying on device tracking software to recover the laptop"], correct: 1, rationale: "Encryption on every device plus keeping PII in governed systems instead of local files removes the risk next time. The local spreadsheet was the real exposure." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "The post-theft logs show:", type: "single", options: ["A confirmed exfiltration", "Failed attempts, no confirmed successful access", "A ransom note"], answer: 1, points: 15, explain: "Attempts without confirmed success, and no data access, is the key fact for the determination." },
      { id: "q2", prompt: "What most reduces breach risk for this stolen device?", type: "single", options: ["A warranty", "A loud alarm", "BitLocker full-disk encryption with the device powered off"], answer: 2, points: 15, explain: "Encryption with the keys not in memory makes the stored data unreadable to a thief." },
      { id: "q3", prompt: "Encryption with no evidence of access usually supports:", type: "single", options: ["A documented low-risk determination or safe harbor", "Automatic public notice", "Concealing the loss"], answer: 0, points: 10, explain: "Encryption with an uncompromised key often provides a safe harbor, but the determination must be documented, never hidden." },
      { id: "q4", prompt: "Why does the device being powered off at the time of theft strengthen the safe-harbor argument?", type: "single", options: ["Because a powered-off laptop cannot be sold", "Because it proves the thief was not technical", "Because the BitLocker keys were not resident in memory, so the encryption key was not exposed along with the data"], answer: 2, points: 10, explain: "Safe harbor requires that the decryption key was not compromised with the data. Powered off means the keys were not in memory, so the disk is at rest and unreadable without the recovery key. Salability and the thief's skill are irrelevant." }
    ],
    hints: ["Separate access attempts from confirmed access. They are not the same thing.", "Encryption with the device powered off is the pivotal fact in this determination.", "Even a low-risk outcome must be documented with an attestation, never assumed or hidden."],
    answerKey: { rootCause: "A stolen laptop held a local spreadsheet of about 120 student records, with failed post-theft login attempts against the account but no confirmed success and no data access. The device had BitLocker full-disk encryption enabled and was powered off, so the data is unreadable. With encryption intact, no SSNs, and no confirmed access, the facts support a documented low-risk determination and likely encryption safe harbor, with prevention through enforced encryption and keeping PII off local files.", expectedIOCs: ["ip.attacker"], containment: ["Confirm encryption status and remotely wipe or lock the device", "Document the risk determination weighing encryption, access evidence, and sensitivity", "Enforce full-disk encryption and keep PII off local devices"] },
    debrief: "Not every lost device is a reportable breach, but every one needs a documented risk determination. Here BitLocker encryption with the device powered off, plus failed-only access attempts, supports a low-risk finding and likely safe harbor. The analysis and the attestation, not a guess and not a panic, are what protect the institution."
  });

  SCN.push({
    id: "SC-GRC-25", title: "Ransomware on the Registrar: BIA-Driven Recovery", tier: "GRC",
    categories: ["Governance, Risk and Compliance"], severity: "critical", seed: "grc-ransom-3025",
    briefing: {
      from: "CISO", subject: "Ransomware in the registrar's office",
      body: "Ransomware hit the registrar's office overnight, mid-semester, with grade submission deadlines this week. It moved in from a compromised host, disabled endpoint defenses, encrypted file shares and the registration database, and dropped ransom notes demanding 1.2 million dollars in cryptocurrency. Confirm the scope and entry path in the SIEM feed, then drive the recovery from the governance side. Use the business impact analysis below to decide what comes back first, confirm the backups are clean and offline, and brief leadership on the recovery plan and a documented decision on the ransom. We have immutable backups, so favor recovery over payment, but make it a reasoned call.",
      objectives: ["Confirm the ransomware scope and entry in the logs", "Use the BIA to prioritize recovery order", "Brief leadership on the recovery plan and the ransom decision"],
      tactics: ["Impact", "Lateral Movement", "Command and Control"]
    },
    logScript: [
      { t: 3, template: "smb_lateral" }, { t: 7, template: "decoy_fp" },
      { t: 11, template: "defender_off" }, { t: 16, template: "file_encrypt" },
      { t: 22, template: "ransom_note" }
    ],
    repeat: [{ template: "file_encrypt", start: 24, end: 70, every: 5 },
             { template: "decoy_fp", start: 12, end: 80, every: 15 }],
    finale: [{ t: 76, template: "ransom_note" }],
    iocs: [
      { type: "ip", ref: "ip.attacker", reputation: "malicious", mitre: "T1021.002", note: "Source of lateral movement into the registrar VLAN" },
      { type: "hash", ref: "hash.malware", reputation: "malicious", mitre: "T1486", note: "Ransomware payload hash" },
      { type: "domain", ref: "domain.c2", reputation: "malicious", mitre: "T1071.001", note: "Command and control before encryption" }
    ],
    dossier: [
      { title: "BIA recovery-priority table", intro: "The registrar systems affected, with recovery objectives from the BIA.",
        table: { headers: ["System", "RTO", "Priority"], rows: [
          ["Registration and records database", "4 hours", "1 (critical)"],
          ["Grade submission portal", "8 hours", "2 (high)"],
          ["Transcript request service", "24 hours", "3 (medium)"],
          ["Shared document file server", "48 hours", "4 (medium)"],
          ["Departmental print and scan", "5 days", "5 (low)"]
        ] } },
      { title: "Backup status", intro: "The state of recovery sources, verified before any restore.",
        table: { headers: ["Backup attribute", "Status"], rows: [
          ["Immutable cloud copy", "Present, untouched by the attack"],
          ["Offline air-gapped copy", "Present"],
          ["Last successful backup", "About 6 hours before encryption"],
          ["Last test-restore", "5 weeks ago, passed"],
          ["Online disk snapshots", "Encrypted by the attacker, unusable"]
        ] } },
      { title: "Ransom and decision context", bullets: [
        "Ransom demand: 1.2 million dollars in cryptocurrency, with a 72-hour deadline before a threatened leak.",
        "Clean immutable and offline backups exist with a recovery point of about 6 hours, so most data is recoverable without paying.",
        "Paying does not guarantee a working decryptor, may violate sanctions rules depending on the actor, and funds future attacks.",
        "The ransom decision is a governance and legal matter, made with leadership and counsel and documented, not decided by one administrator."
      ] }
    ],
    deliverables: [
      ["In-app investigation and assessment", "Confirm the scope in the logs, work the assessment steps, and answer the graded questions. This produces your completion code."],
      ["BIA-driven recovery plan (Word document)", "Use the BIA priority table to set the recovery order, confirm clean offline backups, state the recovery point, and document the restore steps."],
      ["Executive brief and ransom decision memo (Word document)", "One page for leadership on the recovery plan, the timeline against the RTOs, and the documented decision not to pay given clean backups."],
      ["Recorded presentation video, 5 to 8 minutes", "Required. On camera, present the recovery plan and the ransom decision to leadership as if briefing the cabinet. Attach the recording file to your submission."]
    ],
    playbook: { phases: [
      { phase: "Confirm", steps: [
        { id: "p1", prompt: "What confirms the scope of the ransomware?", options: ["A single failed login", "Lateral movement, disabled defenses, mass file encryption, and ransom notes", "A slow printer"], correct: 1, rationale: "The chain of lateral movement, defense evasion, encryption, and ransom notes scopes the incident from entry to impact. One failed login does not." }
      ]},
      { phase: "Contain", steps: [
        { id: "p2", prompt: "First containment action?", options: ["Pay the ransom immediately to stop the timer", "Reboot every affected machine", "Isolate affected hosts on the network without powering them off"], correct: 2, rationale: "Isolate to stop spread while preserving memory and evidence. Do not rush to pay, and powering off or rebooting can destroy volatile evidence." }
      ]},
      { phase: "Prioritize", steps: [
        { id: "p3", prompt: "Using the BIA table, which system is restored first?", options: ["The registration and records database, priority 1 with a 4-hour RTO", "Departmental print and scan, the lowest priority", "Whatever IT feels like restoring first"], correct: 0, rationale: "The BIA sets recovery priority, and the registration database is priority 1 with the tightest RTO. Low-priority print services and personal preference do not drive order." }
      ]},
      { phase: "Recover", steps: [
        { id: "p4", prompt: "Per the backup status, what must be true of the backups used to recover?", options: ["The same online snapshots, for speed", "Any backup will do under time pressure", "The clean immutable or offline copies, verified before restore"], correct: 2, rationale: "The online snapshots were encrypted and are unusable. Restore from the clean immutable and offline copies, verified first, to avoid reinfection." }
      ]},
      { phase: "Decide", steps: [
        { id: "p5", prompt: "Given clean backups, how is the ransom decision handled?", options: [
          "A documented decision with leadership and legal, favoring recovery from backups over payment",
          "Pay quietly and move on before the deadline",
          "Let the on-call admin decide alone"
        ], correct: 0, rationale: "With clean immutable backups and a 6-hour recovery point, recovery is preferred. The ransom decision is a governance and legal matter, documented, never a quiet solo call." }
      ]}
    ]},
    questions: [
      { id: "q1", prompt: "The ransomware scope is shown by:", type: "single", options: ["One spam email", "Lateral movement, disabled defenses, encryption, and ransom notes", "A reboot"], answer: 1, points: 15, explain: "That chain of events scopes the incident from entry to impact." },
      { id: "q2", prompt: "Which system does the BIA say to restore first?", type: "single", options: ["Departmental print and scan", "The shared document file server", "The registration and records database (priority 1, 4-hour RTO)"], answer: 2, points: 15, explain: "The BIA marks the registration database as priority 1 with the tightest RTO, so it comes back first." },
      { id: "q3", prompt: "Which indicators should be blocked, and what should never be blocked?", type: "single", options: [
        "Block the attacker source IP, the C2 domain, and the malware hash; never block the registrar's own servers",
        "Block the registrar's own database server",
        "Block nothing and just restore"
      ], answer: 0, points: 10, explain: "Block the malicious source IP, C2 domain, and payload hash. Never block your own infrastructure, and blocking is still needed alongside recovery." },
      { id: "q4", prompt: "The last clean backup ran about 6 hours before encryption. What does that 6-hour recovery point most directly support?", type: "single", options: ["A decision to recover from backups rather than pay, since at most about 6 hours of data is lost", "A decision to pay the ransom to avoid any data loss", "That the backups are unusable"], answer: 0, points: 10, explain: "A 6-hour recovery point means only the changes since the last backup are at risk, which is recoverable and strengthens the case to restore rather than pay 1.2 million. The immutable and offline copies are clean and usable." }
    ],
    hints: ["Follow the chain: lateral movement, defense evasion, encryption, ransom note.", "Isolate, do not power off, and let the BIA priority table set the recovery order.", "Recover only from the clean, offline, immutable backups, never the encrypted online snapshots."],
    answerKey: { rootCause: "Ransomware moved laterally into the registrar VLAN, disabled defenses, used C2, and encrypted systems mid-semester, demanding 1.2 million dollars. Clean immutable and offline backups exist with a 6-hour recovery point. Recovery is driven by the BIA's priority order, restoring the registration database first from clean offline backups, with a documented leadership and legal decision to recover rather than pay.", expectedIOCs: ["ip.attacker", "hash.malware", "domain.c2"], containment: ["Isolate affected hosts without powering off, and block the C2 domain, source IP, and payload hash", "Restore from clean, offline, immutable, verified backups in BIA priority order", "Document the ransom decision with leadership and legal, favoring recovery"] },
    debrief: "Ransomware recovery is where the BIA earns its keep: it tells you the registration database comes back before the print server when everything is on fire. Contain without destroying evidence, recover from the clean offline backups rather than the encrypted snapshots, and make the ransom decision a documented governance call with legal, not a panicked one."
  });

  // Estimated time on task per tier, in minutes. This assumes the full
  // required workflow: investigation, the playbook, threat-intel correlation,
  // the written incident report, a root-cause and post-mortem, an executive
  // brief, and a recorded video debrief. Per-scenario overrides win.
  var TIER_TIME = { T1: 75, T2: 90, T3: 105, AE: 120, GRC: 150 };

  var byId = {};
  for (var i = 0; i < SCN.length; i++) {
    if (!SCN[i].estMinutes) SCN[i].estMinutes = TIER_TIME[SCN[i].tier] || 60;
    byId[SCN[i].id] = SCN[i];
  }

  SOC.scenarios = { list: SCN, byId: byId, MITRE: MITRE };
})();
