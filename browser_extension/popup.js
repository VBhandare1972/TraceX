document.addEventListener("DOMContentLoaded", () => {
  const statusBadge = document.getElementById("statusBadge");
  const blockStateBadge = document.getElementById("blockStateBadge");
  const domainText = document.getElementById("domainText");
  const riskMeter = document.getElementById("riskMeter");
  const toggleBlockBtn = document.getElementById("toggleBlockBtn");
  const reasonsContainer = document.getElementById("reasonsContainer");
  const reasonsTitle = document.getElementById("reasonsTitle");
  const reasonsList = document.getElementById("reasonsList");
  const manualUrlInput = document.getElementById("manualUrlInput");
  const manualScanBtn = document.getElementById("manualScanBtn");

  let currentTargetUrl = "";
  let currentTabId = null;
  let isCurrentlyBlocked = false;

  function renderScanResult(res) {
    if (!res) {
      statusBadge.textContent = "SYSTEM PAGE";
      statusBadge.className = "status-badge badge-safe";
      blockStateBadge.textContent = "PROTECTED";
      blockStateBadge.className = "status-badge action-pill-allowed";
      domainText.textContent = "Browser Internal / Dashboard Tab";
      riskMeter.textContent = "0%";
      riskMeter.style.color = "#16a34a";
      toggleBlockBtn.style.display = "none";
      reasonsContainer.className = "reasons-box";
      reasonsTitle.textContent = "Security Assessment";
      reasonsList.innerHTML = "<li>Internal browser or dashboard page is safe.</li>";
      return;
    }

    currentTargetUrl = res.url;
    const status = (res.status || "SAFE").toUpperCase();
    const isBlocked = status === "DANGEROUS" && !res.user_bypassed && res.action !== "UNBLOCKED";
    isCurrentlyBlocked = isBlocked;

    domainText.textContent = res.url;
    riskMeter.textContent = `${res.risk_score}%`;
    statusBadge.textContent = status;

    if (isBlocked) {
      blockStateBadge.textContent = "SITE IS BLOCKED";
      blockStateBadge.className = "status-badge action-pill-blocked";
      toggleBlockBtn.style.display = "block";
      toggleBlockBtn.className = "toggle-block-btn btn-do-unblock";
      toggleBlockBtn.textContent = "Unblock & Open This Website";
    } else if (status === "DANGEROUS" && (res.user_bypassed || res.action === "UNBLOCKED")) {
      blockStateBadge.textContent = "UNBLOCKED BY USER";
      blockStateBadge.className = "status-badge badge-suspicious";
      toggleBlockBtn.style.display = "block";
      toggleBlockBtn.className = "toggle-block-btn btn-do-block";
      toggleBlockBtn.textContent = "Block This Website Again";
    } else {
      blockStateBadge.textContent = "NOT BLOCKED (ALLOWED)";
      blockStateBadge.className = "status-badge action-pill-allowed";
      toggleBlockBtn.style.display = "block";
      toggleBlockBtn.className = "toggle-block-btn btn-do-block";
      toggleBlockBtn.textContent = "Block This Website Manually";
    }

    if (status === "DANGEROUS") {
      statusBadge.className = "status-badge badge-dangerous";
      riskMeter.style.color = "#dc2626";
      reasonsContainer.className = "reasons-box danger-box";
      reasonsTitle.textContent = "WHY BLOCKED / FLAGGED (RED ALERT):";
    } else if (status === "SUSPICIOUS") {
      statusBadge.className = "status-badge badge-suspicious";
      riskMeter.style.color = "#d97706";
      reasonsContainer.className = "reasons-box danger-box";
      reasonsTitle.textContent = "WHY FLAGGED AS SUSPICIOUS:";
    } else {
      statusBadge.className = "status-badge badge-safe";
      riskMeter.style.color = "#16a34a";
      reasonsContainer.className = "reasons-box";
      reasonsTitle.textContent = "Security Assessment";
    }

    const reasons = res.risk_reasons || [res.primary_reason || "Standard security check completed"];
    reasonsList.innerHTML = reasons.map((r) => `<li>• ${r}</li>`).join("");

    // Show Duplicate / Fake Website Warning in Popup if detected
    const popupDupBox = document.getElementById("popupDuplicateBox");
    const isDup = Boolean(
      res.is_duplicate_site ||
        (res.security_signals && res.security_signals.is_duplicate_site)
    );
    const dupBrand =
      res.impersonated_brand ||
      (res.security_signals && res.security_signals.impersonated_brand) ||
      "Official Site";
    const origUrl =
      res.original_website ||
      (res.security_signals && res.security_signals.original_website) ||
      "";

    if (popupDupBox && isDup && origUrl) {
      popupDupBox.style.display = "block";
      document.getElementById("popupDupTitle").textContent = `DUPLICATE / FAKE WEBSITE (IMPERSONATES ${dupBrand.toUpperCase()})`;
      document.getElementById("popupOrigUrl").textContent = `Original Website: ${origUrl}`;
      const openBtn = document.getElementById("popupOpenOrigBtn");
      openBtn.textContent = `Open Original (${dupBrand})`;
      openBtn.onclick = () => {
        if (currentTabId) {
          chrome.tabs.update(currentTabId, { url: origUrl });
          window.close();
        } else {
          window.open(origUrl, "_blank");
        }
      };
      const stayBtn = document.getElementById("popupStayBtn");
      stayBtn.onclick = () => {
        if (currentTabId) {
          chrome.runtime.sendMessage(
            { type: "GO_BACK_SAFE", tabId: currentTabId, currentUrl: currentTargetUrl },
            () => window.close()
          );
        } else {
          popupDupBox.style.display = "none";
        }
      };
    } else if (popupDupBox) {
      popupDupBox.style.display = "none";
    }
  }

  // Handle Block / Unblock Button Click in Popup
  toggleBlockBtn.addEventListener("click", () => {
    if (!currentTargetUrl) return;
    if (isCurrentlyBlocked) {
      chrome.runtime.sendMessage(
        { type: "UNBLOCK_SITE", url: currentTargetUrl, tabId: currentTabId },
        () => {
          window.close();
        }
      );
    } else {
      chrome.runtime.sendMessage(
        { type: "BLOCK_SITE", url: currentTargetUrl, tabId: currentTabId },
        () => {
          window.close();
        }
      );
    }
  });

  // Check current active tab
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const activeTab = tabs[0];
    if (!activeTab || !activeTab.url) return;
    currentTabId = activeTab.id;

    // If current tab is our blocked.html page, parse its query params
    if (activeTab.url.includes("blocked.html?")) {
      const q = new URL(activeTab.url).searchParams;
      let parsedReasons = [];
      try {
        parsedReasons = JSON.parse(q.get("reasons") || "[]");
      } catch (e) {}
      renderScanResult({
        url: q.get("url") || "Blocked Site",
        status: "DANGEROUS",
        action: "BLOCKED",
        user_bypassed: false,
        risk_score: q.get("risk") || "94",
        risk_reasons: parsedReasons,
        is_duplicate_site: q.get("is_duplicate") === "1",
        impersonated_brand: q.get("brand") || "",
        original_website: q.get("original_url") || ""
      });
      return;
    }

    // If current tab is our unblocked preview page, parse its url param
    if (activeTab.url.includes("/unblocked-site-view?url=")) {
      const q = new URL(activeTab.url).searchParams;
      const origUrl = q.get("url") || activeTab.url;
      renderScanResult({
        url: origUrl,
        status: "DANGEROUS",
        action: "UNBLOCKED",
        user_bypassed: true,
        risk_score: "95",
        risk_reasons: ["Manually unblocked by user. Click 'Block This Website Again' to re-enable protection."]
      });
      return;
    }

    chrome.runtime.sendMessage(
      {
        type: "GET_TAB_STATUS",
        tabId: activeTab.id,
        url: activeTab.url
      },
      (res) => {
        renderScanResult(res);
      }
    );
  });

  // Manual URL test inside popup
  manualScanBtn.addEventListener("click", () => {
    const target = manualUrlInput.value.trim();
    if (!target) return;
    domainText.textContent = "Scanning " + target + "...";
    chrome.runtime.sendMessage(
      { type: "ANALYZE_URL", url: target },
      (res) => {
        renderScanResult(res);
      }
    );
  });

  manualUrlInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      manualScanBtn.click();
    }
  });
});
