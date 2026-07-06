# soc range

**A free, browser-based Security Operations Center where cybersecurity students work realistic, graded analyst shifts.**
A simulated SOC that runs entirely in the browser: a live SIEM feed, an animated global threat map, hands-on analyst drills, forensics and detection labs, and full incident workflows — all against fictional data, with no server and no setup.

> Designed and authored by **Professor Rizwan Virani.**

---

## What this is

SOC Range is a browser-based Security Operations Center training platform for aspiring and early-career blue-team analysts. Students work realistic, graded SOC shifts against fully simulated data for a fictional healthcare network, Brazos Valley Health Network. They triage a live SIEM feed, hunt indicators, correlate activity on a global threat map, work incidents through MITRE ATT&CK-aligned playbooks, and deliver a post-mortem. It is completely free, requires no account, and runs fully client-side with no server, database, or API keys.

## What this is not

- **Not** a live-fire range or a red-team tool. All data is simulated, and every activity is for **defense, detection, and incident response**.
- **Not** a certification exam or a replacement for CompTIA's official objectives — though the work maps to **CySA+ (CS0-004)** readiness.
- **Not** a gradebook. Progress and signed completion codes stay on your own device.

---

## At a glance

| | |
| --- | --- |
| **Type** | SOC analyst training platform |
| **Audience** | Aspiring and early-career SOC analysts |
| **Content** | 125 scenarios (100 operational + 25 GRC), an Analyst Skills Lab with 500+ drills, forensics / detection / Splunk / live-response labs, and a 20-challenge CTF |
| **Cost** | Free and open-source |
| **Accounts** | None — progress is stored locally in your browser |
| **Runtime** | Runs fully client-side in the browser; no server, database, or API keys |
| **Maps to** | CompTIA CySA+ (CS0-004) and DoD DCWF work roles |

## Features

| Area | What you get |
| --- | --- |
| **Analyst workstation** | A live, deterministic SIEM feed across Windows, Syslog, Firewall, AWS CloudTrail, and web logs; an animated global threat map; a threat-intel screen; MITRE-aligned incident playbooks with a written rationale per step; an analyst notebook; and an auto-built investigation summary. |
| **Analyst Skills Lab** | 500+ drills built from the scenarios across triage, timeline reconstruction, indicator extraction, pivoting, ATT&CK mapping, incident writeups, and regex parsing — each graded instantly and mapped to a DCWF work role. |
| **Forensic Lab** | Rebuild an attack from disk artifacts when the SIEM goes blind. |
| **Detection Engineering Lab** | Write Sigma rules, graded on recall and false positives. |
| **Splunk Lab** | A working in-browser SPL interpreter with 15 graded hunts. |
| **Live Response Simulator** | Branching, timed incidents scored as a letter grade, with a graded after-action report. |
| **Capture the Flag arena** | 20 challenges across log, network, web, crypto, cloud, and identity. |
| **Progress & grading** | XP, ranks, streaks, badges, a CySA+ readiness dashboard, an optional class leaderboard, a reference library of Word deliverable templates, and signed completion codes for Blackboard. |
| **Instructor console** | A live inject launcher and a completion-code verifier. |

## How to use it

1. **Open the launcher**, sign in with your name, and pick a shift by tier.
2. **Work the SIEM feed** — pin the evidence that matters and hunt indicators.
3. **Open an incident** and work the MITRE-aligned playbook, writing your rationale at each step.
4. **Complete your Word deliverables** from the auto-built investigation summary.
5. **Submit the signed completion code** in Blackboard.
6. **Drill the specific techniques** a shift will test in the Skills Lab and the CTF arena.

Instructors reach the console at `instructor.html` (passphrase: ciso).

## Run it locally

The site is fully static — no build step. Serve the folder with any static web server, because the app uses a Web Worker and modern browser APIs that do not run from a `file://` path:

```bash
# from the repository root:
python -m http.server 8106
# then open http://localhost:8106
```

Do not open the `.html` files straight from disk — served that way they cannot load the `css/` and `js/` folders and appear as unstyled text. Best experienced on a desktop or laptop in Google Chrome.

## Project structure

```
.
├── index.html              # launcher: tiered scenario tiles and sign-in
├── soc.html                # the analyst workstation
├── detect.html             # Detection Engineering Lab (Sigma)
├── splunk.html             # Splunk SPL lab
├── response.html           # Live Response branching simulator
├── skills.html             # Analyst Skills Lab
├── forensics.html          # Forensic Lab
├── ctf.html                # Capture the Flag arena
├── certs.html · profile.html · leaderboard.html · library.html · instructor.html
├── LICENSE                 # dual license (MIT code + CC BY-NC-SA content)
├── README.md
├── css/
│   └── soc.css             # shared design system, dark & light
├── js/
│   ├── scenarios.data.js   # the scenario library (single source of truth)
│   ├── log-engine.js       # SIEM log templates and renderer
│   ├── actions.js          # reusable analyst-action grading toolkit
│   ├── skills.data.js      # Skills Lab drill catalog
│   ├── sigma.js · spl.js   # detection and SPL engines
│   └── …                   # entities, dataset, gamification, theme, and more
├── data/                   # generated scenario JSON
├── library/templates/      # downloadable Word deliverables
├── integrations/           # optional Google Apps Script leaderboard backend
└── build/                  # Node build scripts
```

## License

This project is **dual-licensed**:

- The **software framework and interface code** are licensed under the **MIT License**.
- The **educational content** (scenarios, log templates, playbooks, lab data, and document templates) is licensed under the **Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International License** (CC BY-NC-SA 4.0).

See the [LICENSE](LICENSE) file for full terms.

---

*This is a personal educational resource. All views and content are entirely my own and do not represent the views, positions, endorsements, or policies of my employer or of any other person, organization, or institution. Product and technology names referenced — including Splunk, Microsoft, AWS, MITRE ATT&CK, and CompTIA CySA+ — are trademarks of their respective owners, used here only to identify the tools and skills this resource teaches. All scenarios, logs, and indicators are fictional and original. Released for academic use.*
