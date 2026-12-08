const API_BASE = "http://127.0.0.1:8000";

const scanCache = new Map();
const bypassedHosts = new Set();
const manuallyBlockedHosts = new Set();
const lastSafeUrlByTab = new Map();

function saveLastSafeUrl(tabId, prevUrl, blockedOrCurrentUrl = "") {
  if (typeof tabId !== "number" || tabId < 0 || !prevUrl) return;
  if (
    prevUrl === "about:blank" ||
    prevUrl.includes("blocked.html") ||
    prevUrl === blockedOrCurrentUrl
  ) {
    return;
  }
  if (
    prevUrl.startsWith("chrome-extension://") &&
    !prevUrl.includes("dashboard")
  ) {
    return;
  }
  lastSafeUrlByTab.set(tabId, prevUrl);
  chrome.storage.local.set({ [`safeBack_${tabId}`]: prevUrl }).catch(() => {});
}

async function getLastSafeUrl(tabId, avoidUrl = "") {
  let candidate = lastSafeUrlByTab.get(tabId) || "";
  if (!candidate) {
    candidate = await new Promise((resolve) => {
      chrome.storage.local.get([`safeBack_${tabId}`], (items) => {
        resolve(items[`safeBack_${tabId}`] || "");
      });
    });
  }
  if (
    !candidate ||
    candidate.includes("blocked.html") ||
    (avoidUrl && candidate === avoidUrl)
  ) {
    return "";
  }
  return candidate;
}

// Sync unblockedSites from persistent storage on startup
chrome.storage.local.get(["unblockedSites"], (data) => {
  if (Array.isArray(data.unblockedSites)) {
    data.unblockedSites.forEach((item) => bypassedHosts.add(item));
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.unblockedSites) {
    const newList = changes.unblockedSites.newValue || [];
    newList.forEach((item) => bypassedHosts.add(item));
  }
});

const SUSPICIOUS_WORDS = [
  "login", "verify", "verification", "account", "password", "payment",
  "banking", "free", "reward", "signin", "update", "secure", "ebayisapi",
  "webscr", "confirm", "security", "credential", "wallet", "appleid",
  "paypal", "recover", "auth", "kyc", "bonus", "claim", "unlock", "fake-bank"
];

const POPULAR_DOMAINS = [
  "google.com", "google.co.in", "youtube.com", "facebook.com", "amazon.com",
  "amazon.in", "wikipedia.org", "yahoo.com", "twitter.com", "x.com",
  "instagram.com", "linkedin.com", "github.com", "microsoft.com", "apple.com",
  "netflix.com", "reddit.com", "stackoverflow.com", "chatgpt.com", "openai.com"
];

const SUSPICIOUS_TLDS = [
  ".xyz", ".top", ".club", ".work", ".site", ".live", ".online",
  ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".click", ".loan", ".invalid"
];

const TARGETED_BRANDS = {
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

function detectDuplicateSite(url, hostname) {
  const urlLower = (url || "").toLowerCase();
  const hostLower = (hostname || "").toLowerCase();
  const isTrusted = POPULAR_DOMAINS.some((d) => hostLower === d || hostLower.endsWith("." + d));
  if (isTrusted) {
    return { is_duplicate_site: false, impersonated_brand: null, original_website: null, duplicate_message: null };
  }
  for (const [token, info] of Object.entries(TARGETED_BRANDS)) {
    if (hostLower === info.domain || hostLower.endsWith("." + info.domain)) {
      continue;
    }
    if (urlLower.includes(token)) {
      return {
        is_duplicate_site: true,
        impersonated_brand: info.name,
        original_website: info.url,
        duplicate_message: `This appears to be a duplicate or fake website impersonating ${info.name}. The original website (${info.url}) is available. Do you want to open the original website instead?`
      };
    }
  }
  return { is_duplicate_site: false, impersonated_brand: null, original_website: null, duplicate_message: null };
}

function isInternalOrIgnoredUrl(url) {
  if (!url) return true;
  if (
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("edge://") ||
    url.startsWith("about:") ||
    url.startsWith("view-source:") ||
    url.startsWith("devtools://")
  ) {
    return true;
  }
  if (
    (url.startsWith("http://127.0.0.1:8000") || url.startsWith("http://localhost:8000")) &&
    !url.includes("fake-bank")
  ) {
    return true;
  }
  return false;
}

function getDomainKey(url) {
  try {
    const parsed = new URL(url);
    let host = parsed.hostname.toLowerCase();
    if ((host === "127.0.0.1" || host === "localhost") && parsed.pathname.includes("fake-bank")) {
      return `${host}:${parsed.port}${parsed.pathname}`;
    }
    if (host.startsWith("www.")) {
      host = host.slice(4);
    }
    return host;
  } catch (e) {
    return url;
  }
}

function isSyntheticDemoUrl(url) {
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

function getOpenableUrlWhenUnblocked(url) {
  if (isSyntheticDemoUrl(url)) {
    return `${API_BASE}/unblocked-site-view?url=${encodeURIComponent(url)}`;
  }
  return url;
}

async function checkIsSiteUnblocked(url) {
  const domainKey = getDomainKey(url);
  if (
    bypassedHosts.has(domainKey) ||
    bypassedHosts.has("www." + domainKey) ||
    bypassedHosts.has(url)
  ) {
    return true;
  }
  return new Promise((resolve) => {
    chrome.storage.local.get(["unblockedSites"], (data) => {
      const list = Array.isArray(data.unblockedSites) ? data.unblockedSites : [];
      if (
        list.includes(domainKey) ||
        list.includes("www." + domainKey) ||
        list.includes(url)
      ) {
        bypassedHosts.add(domainKey);
        bypassedHosts.add(url);
        resolve(true);
      } else {
        resolve(false);
      }
    });
  });
}

async function saveUnblockedSite(url) {
  const domainKey = getDomainKey(url);
  if (domainKey) {
    bypassedHosts.add(domainKey);
    manuallyBlockedHosts.delete(domainKey);
  }
  bypassedHosts.add(url);

  return new Promise((resolve) => {
    chrome.storage.local.get(["unblockedSites"], (data) => {
      const list = Array.isArray(data.unblockedSites) ? data.unblockedSites : [];
      if (domainKey && !list.includes(domainKey)) list.push(domainKey);
      if (!list.includes(url)) list.push(url);
      chrome.storage.local.set({ unblockedSites: list }, resolve);
    });
  });
}

async function removeUnblockedSite(url) {
  const domainKey = getDomainKey(url);
  if (domainKey) {
    bypassedHosts.delete(domainKey);
    manuallyBlockedHosts.add(domainKey);
  }
  bypassedHosts.delete(url);

  return new Promise((resolve) => {
    chrome.storage.local.get(["unblockedSites"], (data) => {
      const list = Array.isArray(data.unblockedSites) ? data.unblockedSites : [];
      const updated = list.filter((item) => item !== domainKey && item !== url);
      chrome.storage.local.set({ unblockedSites: updated }, resolve);
    });
  });
}

function localFallbackAnalyze(url, isUnblockedAlready = false) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch (e) {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase();
  const domainKey = getDomainKey(url);
  const urlLower = url.toLowerCase();
  const https = parsed.protocol === "https:";
  const usesIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) && hostname !== "127.0.0.1";
  const unblocked = isUnblockedAlready || bypassedHosts.has(domainKey) || bypassedHosts.has(url);

  if (manuallyBlockedHosts.has(domainKey) && !unblocked) {
    return {
      url,
      status: "DANGEROUS",
      threat_class: "Dangerous",
      action: "BLOCKED",
      user_bypassed: false,
      risk_score: 96.0,
      threat_category: "User Blocked Site",
      primary_reason: "Manually blocked by user security policy",
      risk_reasons: ["Manually blocked by user security policy"],
      security_signals: {
        url_length: url.length,
        special_char_count: (url.match(/[@\-_?=%&$!~]/g) || []).length,
        subdomain_count: Math.max(0, hostname.split(".").length - 2),
        uses_ip_address: usesIp,
        https_available: https,
        ssl_valid: https,
        suspicious_words: [],
        domain_age_years: 1.0
      }
    };
  }

  const isTrusted = POPULAR_DOMAINS.some(
    (d) => hostname === d || hostname.endsWith("." + d)
  );

  if (isTrusted) {
    return {
      url,
      status: "SAFE",
      threat_class: "Safe",
      action: "ALLOWED",
      user_bypassed: false,
      risk_score: 2.0,
      threat_category: "Clean / Safe",
      primary_reason: "Verified legitimate domain with valid HTTPS security protocols",
      risk_reasons: ["Verified legitimate domain with valid HTTPS security protocols"],
      security_signals: {
        url_length: url.length,
        special_char_count: (url.match(/[@\-_?=%&$!~]/g) || []).length,
        subdomain_count: Math.max(0, hostname.split(".").length - 2),
        uses_ip_address: false,
        https_available: https,
        ssl_valid: https,
        suspicious_words: [],
        domain_age_years: 15.0
      }
    };
  }

  const matchedWords = SUSPICIOUS_WORDS.filter((w) => urlLower.includes(w));
  const isSuspiciousTld = SUSPICIOUS_TLDS.some((tld) => hostname.endsWith(tld));
  const reasons = [];
  let score = 10;

  const dupInfo = detectDuplicateSite(url, hostname);
  if (dupInfo.is_duplicate_site) {
    reasons.push(
      `Duplicate / Fake Website detected: impersonates '${dupInfo.impersonated_brand}' (Official Website: ${dupInfo.original_website})`
    );
    score += 65;
  }

  if (usesIp) {
    reasons.push("Website uses a raw IP address instead of a registered domain name");
    score += 45;
  }
  if (!https) {
    reasons.push("Unencrypted HTTP connection (missing SSL/TLS security)");
    score += 22;
  }
  if (matchedWords.length > 0) {
    reasons.push("Suspicious security/bait patterns detected in URL");
    score += matchedWords.length * 18;
  }
  if (isSuspiciousTld) {
    reasons.push("High-risk top-level domain associated with phishing campaigns");
    score += 30;
  }
  if ((hostname.match(/-/g) || []).length >= 2) {
    reasons.push("Multiple hyphens in domain name (typosquatting indicator)");
    score += 20;
  }
  if (url.length > 75) {
    reasons.push(`Abnormally long URL (${url.length} characters)`);
    score += 15;
  }

  score = Math.min(99.0, score);
  let status = "SAFE";
  let action = "ALLOWED";
  let category = "Clean / Safe";

  if (score >= 70) {
    status = "DANGEROUS";
    action = unblocked ? "UNBLOCKED" : "BLOCKED";
    category = dupInfo.is_duplicate_site
      ? "Duplicate / Fake Website (Brand Spoofing)"
      : "Phishing / Malicious Indicators";
  } else if (score >= 35) {
    status = "SUSPICIOUS";
    action = "WARNED";
    category = dupInfo.is_duplicate_site
      ? "Duplicate / Fake Website (Brand Spoofing)"
      : "Suspicious URL Pattern";
  }

  if (reasons.length === 0) {
    reasons.push("Legitimate domain structure with standard security indicators");
  }

  return {
    url,
    status,
    threat_class: status === "SAFE" ? "Safe" : status === "SUSPICIOUS" ? "Suspicious" : "Dangerous",
    action,
    user_bypassed: unblocked,
    risk_score: score,
    threat_category: category,
    primary_reason: reasons[0],
    risk_reasons: reasons,
    is_duplicate_site: dupInfo.is_duplicate_site,
    impersonated_brand: dupInfo.impersonated_brand,
    original_website: dupInfo.original_website,
    duplicate_message: dupInfo.duplicate_message,
    security_signals: {
      url_length: url.length,
      special_char_count: (url.match(/[@\-_?=%&$!~]/g) || []).length,
      subdomain_count: Math.max(0, hostname.split(".").length - 2),
      uses_ip_address: usesIp,
      https_available: https,
      ssl_valid: https,
      suspicious_words: matchedWords,
      domain_age_years: status === "DANGEROUS" ? 0.8 : 6.5,
      is_duplicate_site: dupInfo.is_duplicate_site,
      impersonated_brand: dupInfo.impersonated_brand,
      original_website: dupInfo.original_website,
      duplicate_message: dupInfo.duplicate_message
    }
  };
}

async function analyzeUrlWithBackend(url, pageMetadata = null) {
  const unblockedInStorage = await checkIsSiteUnblocked(url);
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2200);

    const response = await fetch(`${API_BASE}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url,
        page_metadata: pageMetadata,
        record_history: true
      }),
      signal: controller.signal
    });
    clearTimeout(timeout);

    if (response.ok) {
      const data = await response.json();
      if (data.user_bypassed || unblockedInStorage) {
        data.user_bypassed = true;
        data.action = "UNBLOCKED";
        await saveUnblockedSite(url);
      }
      return data;
    }
  } catch (err) {}
  return localFallbackAnalyze(url, unblockedInStorage);
}

function safeSetBadge(tabId, text, color) {
  if (typeof tabId !== "number" || tabId < 0) return;
  try {
    const p1 = chrome.action.setBadgeText({ tabId, text });
    if (p1 && typeof p1.catch === "function") p1.catch(() => {});
    if (color) {
      const p2 = chrome.action.setBadgeBackgroundColor({ tabId, color });
      if (p2 && typeof p2.catch === "function") p2.catch(() => {});
    }
  } catch (e) {}
}

async function safeUpdateTab(tabId, url) {
  if (typeof tabId !== "number" || tabId < 0 || !url) return;
  try {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (!tab) return;
    await chrome.tabs.update(tabId, { url }).catch(() => {});
  } catch (e) {}
}

function updateExtensionBadge(tabId, status, isUnblocked = false) {
  if (typeof tabId !== "number" || tabId < 0) return;
  if (status === "DANGEROUS" && isUnblocked) {
    safeSetBadge(tabId, "OPEN", "#D97706");
  } else if (status === "DANGEROUS") {
    safeSetBadge(tabId, "BLK", "#DC2626");
  } else if (status === "SUSPICIOUS") {
    safeSetBadge(tabId, "WARN", "#D97706");
  } else if (status === "SAFE") {
    safeSetBadge(tabId, "SAFE", "#16A34A");
  } else {
    safeSetBadge(tabId, "", null);
  }
}

function buildBlockedPageUrl(result) {
  const blockedBase = chrome.runtime.getURL("blocked.html");
  const isDup = Boolean(
    result.is_duplicate_site ||
      (result.security_signals && result.security_signals.is_duplicate_site)
  );
  const brand =
    result.impersonated_brand ||
    (result.security_signals && result.security_signals.impersonated_brand) ||
    "";
  const origUrl =
    result.original_website ||
    (result.security_signals && result.security_signals.original_website) ||
    "";

  const params = new URLSearchParams({
    url: result.url,
    risk: String(result.risk_score),
    status: result.status || "DANGEROUS",
    category: result.threat_category || "Phishing Indicators",
    reasons: JSON.stringify(result.risk_reasons || [result.primary_reason]),
    signals: JSON.stringify(result.security_signals || {}),
    is_duplicate: isDup ? "1" : "0",
    brand: brand,
    original_url: origUrl
  });
  return `${blockedBase}?${params.toString()}`;
}

/**
 * 1. PRE-NAVIGATION INTERCEPTION
 */
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  try {
    if (details.frameId !== 0) return;
    const url = details.url;
    const tabId = details.tabId;

    if (typeof tabId !== "number" || tabId < 0 || isInternalOrIgnoredUrl(url)) return;

    // Verify tab still exists (ignores ephemeral preload/prerender tabs)
    const tabExists = await chrome.tabs.get(tabId).catch(() => null);
    if (!tabExists) return;

    // Remember previous safe page before this navigation commits
    if (tabExists.url && tabExists.url !== url) {
      saveLastSafeUrl(tabId, tabExists.url, url);
    }

    // Check persistent storage first: if user unblocked this site, allow it to open!
    const alreadyUnblocked = await checkIsSiteUnblocked(url);
    if (alreadyUnblocked) {
      updateExtensionBadge(tabId, "DANGEROUS", true);
      return;
    }

    const aiResult = await analyzeUrlWithBackend(url);
    if (!aiResult) return;

    scanCache.set(url, aiResult);
    chrome.storage.local.set({ [`tab_${tabId}`]: aiResult }).catch(() => {});

    const isUnblocked = Boolean(aiResult.user_bypassed || (await checkIsSiteUnblocked(url)));
    updateExtensionBadge(tabId, aiResult.status, isUnblocked);

    if (aiResult.status === "DANGEROUS" && !isUnblocked) {
      const redirectUrl = buildBlockedPageUrl(aiResult);
      await safeUpdateTab(tabId, redirectUrl);
    }
  } catch (e) {}
});

/**
 * 2. TAB UPDATE HANDLER
 */
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  try {
    const url = changeInfo.url || (tab && tab.url);
    if (typeof tabId !== "number" || tabId < 0 || !url || isInternalOrIgnoredUrl(url)) return;

    const alreadyUnblocked = await checkIsSiteUnblocked(url);
    if (alreadyUnblocked) {
      updateExtensionBadge(tabId, "DANGEROUS", true);
      return;
    }

    if (changeInfo.status === "complete") {
      const result = await analyzeUrlWithBackend(url);
      if (!result) return;

      scanCache.set(url, result);
      chrome.storage.local.set({ [`tab_${tabId}`]: result }).catch(() => {});

      const isUnblocked = Boolean(result.user_bypassed || (await checkIsSiteUnblocked(url)));
      updateExtensionBadge(tabId, result.status, isUnblocked);

      if (result.status === "SAFE") {
        saveLastSafeUrl(tabId, url);
      }

      if (result.status === "DANGEROUS" && !isUnblocked) {
        const redirectUrl = buildBlockedPageUrl(result);
        await safeUpdateTab(tabId, redirectUrl);
      } else if (result.status === "SUSPICIOUS") {
        chrome.tabs.sendMessage(tabId, {
          type: "SHOW_SUSPICIOUS_WARNING",
          data: result
        }).catch(() => {});
      }
    }
  } catch (e) {}
});

/**
 * 3. MESSAGE HANDLER FOR UNBLOCK & OPEN / BLOCK
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "ANALYZE_URL") {
    analyzeUrlWithBackend(message.url, message.pageMetadata)
      .then(async (res) => {
        if (sender.tab && typeof sender.tab.id === "number" && sender.tab.id >= 0 && res) {
          const tabId = sender.tab.id;
          const isUnblocked = Boolean(res.user_bypassed || (await checkIsSiteUnblocked(message.url)));
          chrome.storage.local.set({ [`tab_${tabId}`]: res }).catch(() => {});
          updateExtensionBadge(tabId, res.status, isUnblocked);

          if (res.status === "DANGEROUS" && !isUnblocked) {
            const redirectUrl = buildBlockedPageUrl(res);
            await safeUpdateTab(tabId, redirectUrl);
          }
        }
        sendResponse(res);
      })
      .catch(() => sendResponse(null));
    return true;
  }

  // WHEN USER CLICKS UNBLOCK SITE -> SAVE TO PERSISTENT STORAGE & OPEN SITE
  if (message.type === "ALLOW_PROCEED_ANYWAY" || message.type === "UNBLOCK_SITE") {
    const targetUrl = message.url;
    const domainKey = getDomainKey(targetUrl);
    const openUrl = getOpenableUrlWhenUnblocked(targetUrl);
    const targetTabId = message.tabId || (sender.tab && sender.tab.id);

    saveUnblockedSite(targetUrl).then(() => {
      Promise.allSettled([
        fetch(`${API_BASE}/api/whitelist`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: targetUrl })
        }),
        fetch(`${API_BASE}/api/unblock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: targetUrl })
        })
      ]).finally(async () => {
        if (typeof targetTabId === "number" && targetTabId >= 0) {
          updateExtensionBadge(targetTabId, "DANGEROUS", true);
          await safeUpdateTab(targetTabId, openUrl);
        }
        sendResponse({ status: "unblocked", domain: domainKey, openUrl });
      });
    });

    return true;
  }

  // WHEN USER CLICKS BLOCK SITE
  if (message.type === "BLOCK_SITE") {
    const targetUrl = message.url;
    const domainKey = getDomainKey(targetUrl);
    const targetTabId = message.tabId || (sender.tab && sender.tab.id);

    removeUnblockedSite(targetUrl).then(() => {
      fetch(`${API_BASE}/api/block`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: targetUrl })
      })
        .then(() => analyzeUrlWithBackend(targetUrl))
        .then(async (res) => {
          if (typeof targetTabId === "number" && targetTabId >= 0 && res) {
            res.status = "DANGEROUS";
            res.action = "BLOCKED";
            res.user_bypassed = false;
            updateExtensionBadge(targetTabId, "DANGEROUS", false);
            const redirectUrl = buildBlockedPageUrl(res);
            await safeUpdateTab(targetTabId, redirectUrl);
          }
          sendResponse({ status: "blocked", domain: domainKey });
        })
        .catch(async () => {
          const fallback = localFallbackAnalyze(targetUrl, false);
          if (typeof targetTabId === "number" && targetTabId >= 0 && fallback) {
            const redirectUrl = buildBlockedPageUrl(fallback);
            await safeUpdateTab(targetTabId, redirectUrl);
          }
          sendResponse({ status: "blocked", domain: domainKey });
        });
    });
    return true;
  }

  // WHEN USER CLICKS GO BACK (SAFE) FROM BLOCKED PAGE, WARNING MODAL, OR POPUP
  if (message.type === "GO_BACK_SAFE") {
    const targetTabId = message.tabId || (sender.tab && sender.tab.id);
    const avoidUrl = message.currentUrl || "";

    (async () => {
      if (typeof targetTabId !== "number" || targetTabId < 0) {
        sendResponse({ ok: false });
        return;
      }
      const prevSafe = await getLastSafeUrl(targetTabId, avoidUrl);
      const destination = prevSafe || "chrome://newtab/";
      await safeUpdateTab(targetTabId, destination);
      sendResponse({ ok: true, destination });
    })();
    return true;
  }

  if (message.type === "GET_TAB_STATUS") {
    const tabId = message.tabId;
    chrome.storage.local.get([`tab_${tabId}`], async (items) => {
      try {
        if (items[`tab_${tabId}`]) {
          const res = items[`tab_${tabId}`];
          const unblocked = await checkIsSiteUnblocked(res.url);
          if (unblocked) {
            res.user_bypassed = true;
            res.action = "UNBLOCKED";
          }
          sendResponse(res);
        } else if (message.url && !isInternalOrIgnoredUrl(message.url)) {
          const res = await analyzeUrlWithBackend(message.url);
          if (typeof tabId === "number" && tabId >= 0) {
            chrome.storage.local.set({ [`tab_${tabId}`]: res }).catch(() => {});
            updateExtensionBadge(tabId, res?.status, res?.user_bypassed);
          }
          sendResponse(res);
        } else {
          sendResponse(null);
        }
      } catch (e) {
        sendResponse(null);
      }
    });
    return true;
  }
});
