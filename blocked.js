const API_BASE = "http://127.0.0.1:8000";

const BRAND_DIRECTORY = {
  paypal: { name: "PayPal", url: "https://www.paypal.com", domain: "paypal.com" },
  paypa1: { name: "PayPal", url: "https://www.paypal.com", domain: "paypal.com" },
  paypai: { name: "PayPal", url: "https://www.paypal.com", domain: "paypal.com" },
  apple: { name: "Apple", url: "https://www.apple.com", domain: "apple.com" },
  appleid: { name: "Apple", url: "https://www.apple.com", domain: "apple.com" },
  app1e: { name: "Apple", url: "https://www.apple.com", domain: "apple.com" },
  icloud: { name: "Apple iCloud", url: "https://www.icloud.com", domain: "icloud.com" },
  microsoft: { name: "Microsoft", url: "https://www.microsoft.com", domain: "microsoft.com" },
  micros0ft: { name: "Microsoft", url: "https://www.microsoft.com", domain: "microsoft.com" },
  rnicrosoft: { name: "Microsoft", url: "https://www.microsoft.com", domain: "microsoft.com" },
  netflix: { name: "Netflix", url: "https://www.netflix.com", domain: "netflix.com" },
  netf1ix: { name: "Netflix", url: "https://www.netflix.com", domain: "netflix.com" },
  amazon: { name: "Amazon", url: "https://www.amazon.com", domain: "amazon.com" },
  amaz0n: { name: "Amazon", url: "https://www.amazon.com", domain: "amazon.com" },
  arnazon: { name: "Amazon", url: "https://www.amazon.com", domain: "amazon.com" },
  flipkart: { name: "Flipkart", url: "https://www.flipkart.com", domain: "flipkart.com" },
  google: { name: "Google", url: "https://www.google.com", domain: "google.com" },
  g00gle: { name: "Google", url: "https://www.google.com", domain: "google.com" },
  googel: { name: "Google", url: "https://www.google.com", domain: "google.com" },
  facebook: { name: "Facebook", url: "https://www.facebook.com", domain: "facebook.com" },
  faceb00k: { name: "Facebook", url: "https://www.facebook.com", domain: "facebook.com" },
  instagram: { name: "Instagram", url: "https://www.instagram.com", domain: "instagram.com" },
  instagran: { name: "Instagram", url: "https://www.instagram.com", domain: "instagram.com" },
  whatsapp: { name: "WhatsApp", url: "https://www.whatsapp.com", domain: "whatsapp.com" },
  github: { name: "GitHub", url: "https://github.com", domain: "github.com" },
  linkedin: { name: "LinkedIn", url: "https://www.linkedin.com", domain: "linkedin.com" },
  bankofamerica: { name: "Bank of America", url: "https://www.bankofamerica.com", domain: "bankofamerica.com" },
  sbi: { name: "State Bank of India (SBI)", url: "https://www.onlinesbi.sbi", domain: "onlinesbi.sbi" },
  hdfc: { name: "HDFC Bank", url: "https://www.hdfcbank.com", domain: "hdfcbank.com" },
  icici: { name: "ICICI Bank", url: "https://www.icicibank.com", domain: "icicibank.com" },
  paytm: { name: "Paytm", url: "https://paytm.com", domain: "paytm.com" },
  phonepe: { name: "PhonePe", url: "https://www.phonepe.com", domain: "phonepe.com" },
  binance: { name: "Binance", url: "https://www.binance.com", domain: "binance.com" },
  coinbase: { name: "Coinbase", url: "https://www.coinbase.com", domain: "coinbase.com" }
};

function getHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (e) {
    return url;
  }
}

function detectLocalDuplicate(targetUrl) {
  const lower = (targetUrl || "").toLowerCase();
  const host = getHostname(targetUrl);
  for (const [token, info] of Object.entries(BRAND_DIRECTORY)) {
    if (host === info.domain || host.endsWith("." + info.domain)) continue;
    if (lower.includes(token)) {
      return {
        isDuplicate: true,
        brand: info.name,
        originalUrl: info.url
      };
    }
  }
  return { isDuplicate: false, brand: "", originalUrl: "" };
}

document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get("url") || "http://unknown-dangerous-site.example";
  const riskScore = params.get("risk") || "92";
  const status = params.get("status") || "DANGEROUS";
  const category = params.get("category") || "Phishing / Malicious Threat";

  let reasons = [];
  try {
    reasons = JSON.parse(params.get("reasons") || "[]");
  } catch (e) {
    reasons = ["Phishing and malicious security indicators detected"];
  }
  if (!reasons || reasons.length === 0) {
    reasons = ["Phishing and malicious security indicators detected"];
  }

  let signals = {};
  try {
    signals = JSON.parse(params.get("signals") || "{}");
  } catch (e) {
    signals = {};
  }

  // Check Duplicate / Fake Website status
  const localDup = detectLocalDuplicate(targetUrl);
  const isDuplicate =
    params.get("is_duplicate") === "1" ||
    Boolean(signals.is_duplicate_site) ||
    localDup.isDuplicate;
  const dupBrand =
    params.get("brand") ||
    signals.impersonated_brand ||
    localDup.brand ||
    "Legitimate Brand";
  const originalWebsiteUrl =
    params.get("original_url") ||
    signals.original_website ||
    localDup.originalUrl ||
    "https://www.google.com";

  // Populate UI elements
  document.getElementById("blockedUrlText").textContent = targetUrl;
  document.getElementById("riskScoreText").textContent = `${riskScore}%`;
  document.getElementById("statusBadge").textContent = `STATUS: ${status}`;
  document.getElementById("categoryText").textContent = `BLOCKED (${category})`;

  // Show Duplicate / Fake Website Warning Banner if detected
  const duplicatePanel = document.getElementById("duplicateSitePanel");
  if (isDuplicate && duplicatePanel) {
    duplicatePanel.classList.remove("hidden");
    const titleEl = document.getElementById("duplicateBrandTitle");
    if (titleEl) {
      titleEl.textContent = `DUPLICATE / FAKE WEBSITE DETECTED (IMPERSONATING ${dupBrand.toUpperCase()})`;
    }
    const warnEl = document.getElementById("duplicateWarningText");
    if (warnEl) {
      warnEl.textContent =
        "“This appears to be a duplicate or fake website. The original website is available. Do you want to open the original website instead?”";
    }
    const origTextEl = document.getElementById("originalWebsiteUrlText");
    if (origTextEl) {
      origTextEl.textContent = `${originalWebsiteUrl} (Official ${dupBrand} Website)`;
    }
    const openOrigLabel = document.getElementById("openOriginalBtnLabel");
    if (openOrigLabel) {
      openOrigLabel.textContent = `Open Original Website (${dupBrand})`;
    }
  }

  // Populate Why Blocked in Red Color with SVG alert icon
  const reasonsList = document.getElementById("reasonsList");
  reasonsList.innerHTML = "";
  const alertSvg = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#DC2626" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-right:8px;vertical-align:text-bottom;"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;

  reasons.forEach((reasonText) => {
    const li = document.createElement("li");
    li.style.display = "flex";
    li.style.alignItems = "center";
    li.innerHTML = `${alertSvg}<span></span>`;
    li.querySelector("span").textContent = reasonText;
    reasonsList.appendChild(li);
  });

  // Populate Technical Details Grid
  const signalsGrid = document.getElementById("signalsGrid");
  const detailItems = [
    { label: "URL Length", value: `${signals.url_length ?? targetUrl.length} chars` },
    { label: "Duplicate / Fake Site", value: isDuplicate ? `Yes (Impersonates ${dupBrand})` : "No" },
    { label: "Original Website", value: isDuplicate ? originalWebsiteUrl : "N/A" },
    { label: "Uses IP Address", value: signals.uses_ip_address ? "Yes (High Risk)" : "No" },
    { label: "HTTPS Encrypted", value: signals.https_available ? "Yes" : "No (Unsecured HTTP)" },
    { label: "Valid SSL Certificate", value: signals.ssl_valid ? "Valid" : "Invalid / Missing" },
    {
      label: "Security Pattern Check",
      value:
        signals.suspicious_words && signals.suspicious_words.length > 0
          ? "Suspicious Patterns Flagged"
          : "Clean"
    },
    {
      label: "Est. Domain Age",
      value: signals.domain_age_years ? `${signals.domain_age_years} yrs` : "< 1 yr"
    }
  ];

  signalsGrid.innerHTML = detailItems
    .map(
      (item) => `
      <div class="signal-item">
        <span class="sig-name">${item.label}</span>
        <span class="sig-val">${item.value}</span>
      </div>
    `
    )
    .join("");

  function handleGoBack() {
    chrome.runtime.sendMessage(
      {
        type: "GO_BACK_SAFE",
        currentUrl: targetUrl
      },
      (res) => {
        if (chrome.runtime.lastError || !res || !res.ok) {
          if (window.history.length > 2) {
            window.history.go(-2);
          } else {
            window.location.replace("https://www.google.com");
          }
        }
      }
    );
  }

  function isSyntheticTestUrl(url) {
    const lower = (url || "").toLowerCase();
    return (
      lower.includes(".tk") ||
      lower.includes(".ml") ||
      lower.includes(".ga") ||
      lower.includes(".cf") ||
      lower.includes(".gq") ||
      lower.includes(".top") ||
      lower.includes(".xyz") ||
      lower.includes(".invalid") ||
      lower.includes("192.168.") ||
      lower.includes("10.0.") ||
      lower.includes("45.33.32.156") ||
      lower.includes("account-verification-login.com") ||
      lower.includes("auth-recovery-9281.net") ||
      lower.includes("sample-phish") ||
      lower.includes("paypa1") ||
      lower.includes("g00gle") ||
      lower.includes("amaz0n") ||
      lower.includes("micros0ft")
    );
  }

  async function handleUnblockAndStay() {
    const proceedBtn = document.getElementById("proceedBtn");
    const stayBtn = document.getElementById("stayOnDuplicateBtn");
    if (proceedBtn) {
      proceedBtn.disabled = true;
      proceedBtn.textContent = "Unblocking & Opening Site...";
    }
    if (stayBtn) {
      stayBtn.disabled = true;
      stayBtn.textContent = "Opening This Website...";
    }

    let host = getHostname(targetUrl);
    if (host.startsWith("www.")) {
      host = host.slice(4);
    }

    // 1. Save to persistent chrome.storage.local immediately
    await new Promise((resolve) => {
      chrome.storage.local.get(["unblockedSites"], (data) => {
        const list = Array.isArray(data.unblockedSites) ? data.unblockedSites : [];
        if (host && !list.includes(host)) list.push(host);
        if (host && !list.includes("www." + host)) list.push("www." + host);
        if (!list.includes(targetUrl)) list.push(targetUrl);
        chrome.storage.local.set({ unblockedSites: list }, resolve);
      });
    });

    // 2. Call /api/unblock on backend and get verified open_url
    let backendOpenUrl = null;
    try {
      const resp = await fetch(`${API_BASE}/api/unblock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: targetUrl })
      });
      if (resp.ok) {
        const data = await resp.json();
        if (data && data.open_url) {
          backendOpenUrl = data.open_url;
        }
      }
    } catch (e) {}

    const fallbackOpenUrl = isSyntheticTestUrl(targetUrl)
      ? `${API_BASE}/unblocked-site-view?url=${encodeURIComponent(targetUrl)}`
      : targetUrl;

    // 3. Tell background service worker to unblock and navigate current tab
    chrome.runtime.sendMessage(
      { type: "UNBLOCK_SITE", url: targetUrl },
      (res) => {
        const destination =
          backendOpenUrl || (res && res.openUrl) || fallbackOpenUrl;
        window.location.replace(destination);
      }
    );
  }

  // [Open Original Website] Button inside Duplicate Site Banner
  const openOriginalSiteBtn = document.getElementById("openOriginalSiteBtn");
  if (openOriginalSiteBtn) {
    openOriginalSiteBtn.addEventListener("click", () => {
      window.location.href = originalWebsiteUrl;
    });
  }

  // [Stay on This Website] Button inside Duplicate Site Banner
  const stayOnDuplicateBtn = document.getElementById("stayOnDuplicateBtn");
  if (stayOnDuplicateBtn) {
    stayOnDuplicateBtn.addEventListener("click", handleUnblockAndStay);
  }

  // [Go Back] Button inside Duplicate Site Banner
  const goBackDuplicateBtn = document.getElementById("goBackDuplicateBtn");
  if (goBackDuplicateBtn) {
    goBackDuplicateBtn.addEventListener("click", handleGoBack);
  }

  // [Keep Blocked & Go Back] Button
  document.getElementById("goBackBtn").addEventListener("click", handleGoBack);

  // [View Security Details] Button
  const detailsPanel = document.getElementById("technicalDetailsPanel");
  const viewDetailsBtn = document.getElementById("viewDetailsBtn");
  viewDetailsBtn.addEventListener("click", () => {
    const isHidden = detailsPanel.classList.toggle("hidden");
    viewDetailsBtn.textContent = isHidden ? "View Security Details" : "Hide Security Details";
  });

  // [Unblock & Open Website] Button
  const proceedBtn = document.getElementById("proceedBtn");
  if (proceedBtn) {
    proceedBtn.disabled = false;
    proceedBtn.textContent = "Unblock & Open Website";
    proceedBtn.addEventListener("click", handleUnblockAndStay);
  }
});
