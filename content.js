(function () {
  if (
    window.location.protocol === "chrome-extension:" ||
    window.location.hostname === "127.0.0.1" ||
    window.location.hostname === "localhost"
  ) {
    return;
  }

  let warningShown = false;

  function collectDomSecurityMetadata() {
    const anchors = Array.from(document.querySelectorAll("a[href]"));
    const totalLinks = anchors.length;
    let internalCount = 0;
    let externalCount = 0;
    let safeAnchorCount = 0;

    const currentHost = window.location.hostname.toLowerCase();

    anchors.forEach((a) => {
      const rawHref = (a.getAttribute("href") || "").trim();
      if (
        !rawHref ||
        rawHref === "#" ||
        rawHref.toLowerCase().startsWith("javascript:")
      ) {
        safeAnchorCount++;
        internalCount++;
        return;
      }
      try {
        const resolved = new URL(rawHref, window.location.href);
        if (
          resolved.hostname.toLowerCase() === currentHost ||
          resolved.hostname.toLowerCase().endsWith("." + currentHost)
        ) {
          internalCount++;
        } else {
          externalCount++;
        }
      } catch (e) {
        internalCount++;
      }
    });

    const ratioInt =
      totalLinks > 0 ? Number((internalCount / totalLinks).toFixed(4)) : 0.82;
    const ratioExt =
      totalLinks > 0 ? Number((externalCount / totalLinks).toFixed(4)) : 0.18;

    const scripts = Array.from(document.querySelectorAll("script"));
    let suspiciousScripts = 0;
    scripts.forEach((s) => {
      const code = s.textContent || "";
      if (
        code.includes("eval(") ||
        code.includes("unescape(") ||
        (code.includes("atob(") && code.includes("document.write"))
      ) {
        suspiciousScripts++;
      }
    });

    return {
      nb_hyperlinks: totalLinks || 20,
      ratio_intHyperlinks: ratioInt,
      ratio_extHyperlinks: ratioExt,
      safe_anchor: safeAnchorCount,
      suspicious_scripts: suspiciousScripts,
      ssl_valid: window.location.protocol === "https:" ? 1 : 0
    };
  }

  function showSuspiciousWarningBanner(result) {
    if (warningShown || document.getElementById("tracex-suspicious-modal")) {
      return;
    }
    warningShown = true;

    const isDup = Boolean(
      result.is_duplicate_site ||
        (result.security_signals && result.security_signals.is_duplicate_site)
    );
    const dupBrand =
      result.impersonated_brand ||
      (result.security_signals && result.security_signals.impersonated_brand) ||
      "Legitimate Website";
    const origUrl =
      result.original_website ||
      (result.security_signals && result.security_signals.original_website) ||
      "https://www.google.com";

    const warnIcon = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#DC2626" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-right:6px;"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;

    const reasonsHtml = (result.risk_reasons || [result.primary_reason])
      .map(
        (r) =>
          `<li style="color:#DC2626;font-weight:700;margin-bottom:6px;font-size:13.5px;display:flex;align-items:center;">${warnIcon}<span>${r}</span></li>`
      )
      .join("");

    const duplicateBoxHtml = isDup
      ? `
        <div style="background:#EFF6FF;border:2px solid #2563EB;border-radius:10px;padding:14px 16px;margin-bottom:16px;">
          <div style="font-size:12px;font-weight:800;color:#1D4ED8;margin-bottom:6px;">
            DUPLICATE / FAKE WEBSITE DETECTED (IMPERSONATING ${dupBrand.toUpperCase()})
          </div>
          <p style="font-size:14px;font-weight:700;color:#0F172A;margin:0 0 8px 0;line-height:1.45;">
            “This appears to be a duplicate or fake website. The original website is available. Do you want to open the original website instead?”
          </p>
          <div style="font-size:12.5px;color:#15803D;font-weight:700;">
            Verified Original Website: ${origUrl}
          </div>
        </div>
      `
      : "";

    const overlay = document.createElement("div");
    overlay.id = "tracex-suspicious-modal";
    overlay.style.cssText = `
      position: fixed;
      top: 0;
      left: 0;
      width: 100vw;
      height: 100vh;
      background: rgba(15, 23, 42, 0.68);
      backdrop-filter: blur(4px);
      z-index: 2147483647;
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    `;

    overlay.innerHTML = `
      <div style="background:#ffffff;border:2px solid #F59E0B;border-radius:16px;max-width:580px;width:92%;padding:28px;box-shadow:0 20px 45px rgba(0,0,0,0.25);color:#0f172a;">
        <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #f1f5f9;padding-bottom:14px;margin-bottom:18px;">
          <strong style="font-size:15px;color:#1e293b;display:flex;align-items:center;gap:8px;">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#2563EB" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span>TraceX AI Cybersecurity Alert</span>
          </strong>
          <span style="background:#FEF3C7;color:#B45309;font-weight:800;font-size:12px;padding:5px 12px;border-radius:999px;border:1px solid #F59E0B;">
            STATUS: ${isDup ? "DUPLICATE / FAKE SITE" : "SUSPICIOUS"} (${result.risk_score}% RISK)
          </span>
        </div>
        <h2 style="font-size:21px;font-weight:800;color:#B45309;margin:0 0 8px 0;">
          ${isDup ? "Duplicate or Fake Website Detected" : "Suspicious Website Detected"}
        </h2>
        <p style="font-size:14px;color:#475569;margin:0 0 14px 0;line-height:1.5;">
          ${
            isDup
              ? "This appears to be a duplicate or fake website. The original website is available. Do you want to open the original website instead?"
              : `TraceX AI detected unusual security indicators on <strong>${window.location.hostname}</strong>. Proceed with caution and avoid entering passwords or payment details.`
          }
        </p>
        ${duplicateBoxHtml}
        <div style="background:#FEF2F2;border:1.5px solid #DC2626;border-radius:10px;padding:14px 16px;margin-bottom:20px;">
          <div style="font-size:12px;font-weight:800;color:#DC2626;margin-bottom:8px;letter-spacing:0.4px;">
            WHY THIS SITE WAS FLAGGED:
          </div>
          <ul style="list-style:none;padding:0;margin:0;">
            ${reasonsHtml}
          </ul>
        </div>
        <div style="display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap;">
          ${
            isDup
              ? `<button id="tracex-open-orig-btn" style="background:#2563EB;color:#ffffff;border:none;padding:10px 18px;border-radius:8px;font-weight:800;font-size:14px;cursor:pointer;">
                  Open Original Website (${dupBrand})
                </button>`
              : ""
          }
          <button id="tracex-leave-btn" style="background:#16A34A;color:#ffffff;border:none;padding:10px 18px;border-radius:8px;font-weight:700;font-size:14px;cursor:pointer;">
            Go Back (Safe)
          </button>
          <button id="tracex-continue-btn" style="background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;padding:10px 18px;border-radius:8px;font-weight:700;font-size:14px;cursor:pointer;">
            Stay on This Website
          </button>
        </div>
      </div>
    `;

    document.documentElement.appendChild(overlay);

    const openOrigBtn = document.getElementById("tracex-open-orig-btn");
    if (openOrigBtn) {
      openOrigBtn.addEventListener("click", () => {
        window.location.href = origUrl;
      });
    }

    document
      .getElementById("tracex-leave-btn")
      .addEventListener("click", () => {
        const leaveBtn = document.getElementById("tracex-leave-btn");
        if (leaveBtn) {
          leaveBtn.disabled = true;
          leaveBtn.textContent = "Going Back...";
        }
        try {
          chrome.runtime.sendMessage(
            {
              type: "GO_BACK_SAFE",
              currentUrl: window.location.href
            },
            (res) => {
              if (chrome.runtime.lastError || !res || !res.ok) {
                if (window.history.length > 1) {
                  window.history.back();
                } else {
                  window.location.replace(isDup ? origUrl : "https://www.google.com");
                }
              }
            }
          );
        } catch (e) {
          if (window.history.length > 1) {
            window.history.back();
          } else {
            window.location.replace(isDup ? origUrl : "https://www.google.com");
          }
        }
      });

    document
      .getElementById("tracex-continue-btn")
      .addEventListener("click", () => {
        overlay.remove();
      });
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === "SHOW_SUSPICIOUS_WARNING" && msg.data) {
      if (!msg.data.user_bypassed && msg.data.action !== "UNBLOCKED") {
        showSuspiciousWarningBanner(msg.data);
      }
    }
  });

  try {
    const domMeta = collectDomSecurityMetadata();
    chrome.runtime.sendMessage(
      {
        type: "ANALYZE_URL",
        url: window.location.href,
        pageMetadata: domMeta
      },
      (res) => {
        if (chrome.runtime.lastError || !res) return;
        if (res.user_bypassed || res.action === "UNBLOCKED") return;
        if (res.status === "SUSPICIOUS" || res.is_duplicate_site) {
          showSuspiciousWarningBanner(res);
        }
      }
    );
  } catch (e) {}
})();
