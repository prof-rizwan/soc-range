// Shared legal footer notice, injected on every SOC Range page so the
// licensing block renders on every page view. Uses the site theme variables.
(function () {
  function build() {
    if (document.getElementById("legal-notice")) return;
    var f = document.createElement("footer");
    f.id = "legal-notice";
    // Negative top margin pulls the footer up over the container's large bottom
    // padding so the gap above it matches the exam sites (~46px). The top divider
    // lives on an inner wrapper so it and the license divider share the same edges.
    f.setAttribute(
      "style",
      "max-width:1180px;margin:-44px auto 40px;padding:0 22px;font-size:13px;line-height:1.7;color:var(--ink-faint);text-align:left"
    );
    // Match the footer's width and side padding to whatever content container
    // this page uses, so the divider lines up with the content above it on every
    // page regardless of that page's width. Falls back to the 1180px default
    // (set above) on pages with no standard wrapper, like the workstation.
    var main = document.querySelector(
      ".shell,.launch,.det-wrap,.lr-wrap,.sk-wrap,.fx-wrap,.lb-wrap"
    );
    if (main) {
      var cs = window.getComputedStyle(main);
      if (cs.maxWidth && cs.maxWidth !== "none") f.style.maxWidth = cs.maxWidth;
      f.style.paddingLeft = cs.paddingLeft;
      f.style.paddingRight = cs.paddingRight;
    }
    f.innerHTML =
      '<div style="border-top:1px solid var(--line);padding-top:18px">' +
      '<p style="margin:0 0 14px"><b style="color:var(--ink)">SOC Range</b> · A browser-based Security Operations Center training platform. Designed and authored by Professor Rizwan Virani.</p>' +
      '<p style="margin:0 0 14px">This is my personal website and an independent educational resource. All views, content, and materials here are entirely my own. They do not represent the views, positions, endorsements, or policies of my employer or of any other person, organization, or institution.</p>' +
      '<p style="margin:0 0 14px">SOC Range is a training simulation. It is not affiliated with, endorsed by, or sponsored by any of the companies whose products or technologies it references. Product and technology names used here, including Splunk, Cisco, Microsoft, Windows, Microsoft Defender, Sysmon, PowerShell, Amazon Web Services, MITRE ATT&amp;CK, and CompTIA CySA+, are trademarks of their respective owners and are used only to identify the tools and skills this resource teaches. NIST publications are U.S. government works in the public domain, and Sigma is an open detection-rule format. All scenarios, logs, and indicators are fictional and original. Released for academic use.</p>' +
      '<p style="margin:0 0 14px">This site was designed and engineered with development assistance from Anthropic\'s large language model.</p>' +
      '<div style="border-top:1px solid var(--line);padding-top:14px">This work is licensed under a <a href="https://creativecommons.org/licenses/by-nc-sa/4.0/" target="_blank" rel="noopener noreferrer" style="color:var(--cyan)">Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International License</a>.<br>&copy; 2026 Rizwan Virani. Some rights reserved.</div>' +
      '</div>';
    document.body.appendChild(f);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", build);
  else build();
})();
