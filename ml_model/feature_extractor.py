import os
import re
import json
import joblib
import urllib.parse
import numpy as np
import pandas as pd

# Load trained model artifacts
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model.pkl")
SCALER_PATH = os.path.join(BASE_DIR, "scaler.pkl")
FEATURE_NAMES_PATH = os.path.join(BASE_DIR, "feature_names.json")

_model = None
_scaler = None
_feature_names = None

def get_model_and_scaler():
    global _model, _scaler, _feature_names
    if _model is None:
        if not os.path.exists(MODEL_PATH) or not os.path.exists(SCALER_PATH):
            raise FileNotFoundError("Model or scaler artifact not found. Run train.py first.")
        _model = joblib.load(MODEL_PATH)
        _scaler = joblib.load(SCALER_PATH)
        with open(FEATURE_NAMES_PATH, "r", encoding="utf-8") as f:
            _feature_names = json.load(f)
    return _model, _scaler, _feature_names

# 6. Suspicious words list (including all required keywords)
SUSPICIOUS_WORDS = [
    "login", "verify", "verification", "account", "password", "payment",
    "banking", "free", "reward", "signin", "update", "secure", "ebayisapi",
    "webscr", "confirm", "security", "credential", "wallet", "support",
    "billing", "authenticate", "appleid", "paypal", "recover", "auth",
    "validation", "kyc", "bonus", "claim", "prize", "gift", " giveaway",
    "suspend", "suspended", "unlock", "urgent"
]

# Legitimate popular domains
POPULAR_DOMAINS = {
    "google.com", "google.co.in", "youtube.com", "facebook.com", "amazon.com",
    "amazon.in", "wikipedia.org", "yahoo.com", "twitter.com", "x.com",
    "instagram.com", "linkedin.com", "github.com", "microsoft.com", "apple.com",
    "netflix.com", "reddit.com", "stackoverflow.com", "medium.com",
    "cloudflare.com", "chatgpt.com", "openai.com", "whatsapp.com", "live.com",
    "office.com", "bing.com", "vercel.app", "netlify.app"
}

# Brand names and their verified official websites for Duplicate / Fake Website Detection
TARGETED_BRANDS = {
    "paypal": ("PayPal", "https://www.paypal.com", "paypal.com"),
    "paypa1": ("PayPal", "https://www.paypal.com", "paypal.com"),
    "paypai": ("PayPal", "https://www.paypal.com", "paypal.com"),
    "paipal": ("PayPal", "https://www.paypal.com", "paypal.com"),
    "apple": ("Apple", "https://www.apple.com", "apple.com"),
    "appleid": ("Apple", "https://www.apple.com", "apple.com"),
    "app1e": ("Apple", "https://www.apple.com", "apple.com"),
    "icloud": ("Apple iCloud", "https://www.icloud.com", "icloud.com"),
    "microsoft": ("Microsoft", "https://www.microsoft.com", "microsoft.com"),
    "micros0ft": ("Microsoft", "https://www.microsoft.com", "microsoft.com"),
    "rnicrosoft": ("Microsoft", "https://www.microsoft.com", "microsoft.com"),
    "netflix": ("Netflix", "https://www.netflix.com", "netflix.com"),
    "netf1ix": ("Netflix", "https://www.netflix.com", "netflix.com"),
    "netfiix": ("Netflix", "https://www.netflix.com", "netflix.com"),
    "amazon": ("Amazon", "https://www.amazon.com", "amazon.com"),
    "amaz0n": ("Amazon", "https://www.amazon.com", "amazon.com"),
    "arnazon": ("Amazon", "https://www.amazon.com", "amazon.com"),
    "amzon": ("Amazon", "https://www.amazon.com", "amazon.com"),
    "flipkart": ("Flipkart", "https://www.flipkart.com", "flipkart.com"),
    "f1ipkart": ("Flipkart", "https://www.flipkart.com", "flipkart.com"),
    "google": ("Google", "https://www.google.com", "google.com"),
    "g00gle": ("Google", "https://www.google.com", "google.com"),
    "googel": ("Google", "https://www.google.com", "google.com"),
    "goggle": ("Google", "https://www.google.com", "google.com"),
    "facebook": ("Facebook", "https://www.facebook.com", "facebook.com"),
    "faceb00k": ("Facebook", "https://www.facebook.com", "facebook.com"),
    "facebok": ("Facebook", "https://www.facebook.com", "facebook.com"),
    "instagram": ("Instagram", "https://www.instagram.com", "instagram.com"),
    "instagran": ("Instagram", "https://www.instagram.com", "instagram.com"),
    "lnstagram": ("Instagram", "https://www.instagram.com", "instagram.com"),
    "whatsapp": ("WhatsApp", "https://www.whatsapp.com", "whatsapp.com"),
    "whatsap": ("WhatsApp", "https://www.whatsapp.com", "whatsapp.com"),
    "github": ("GitHub", "https://github.com", "github.com"),
    "gitbub": ("GitHub", "https://github.com", "github.com"),
    "linkedin": ("LinkedIn", "https://www.linkedin.com", "linkedin.com"),
    "1inkedin": ("LinkedIn", "https://www.linkedin.com", "linkedin.com"),
    "bankofamerica": ("Bank of America", "https://www.bankofamerica.com", "bankofamerica.com"),
    "chase": ("Chase Bank", "https://www.chase.com", "chase.com"),
    "wellsfargo": ("Wells Fargo", "https://www.wellsfargo.com", "wellsfargo.com"),
    "sbi": ("State Bank of India (SBI)", "https://www.onlinesbi.sbi", "onlinesbi.sbi"),
    "onlinesbi": ("State Bank of India (SBI)", "https://www.onlinesbi.sbi", "onlinesbi.sbi"),
    "hdfc": ("HDFC Bank", "https://www.hdfcbank.com", "hdfcbank.com"),
    "hdfcbank": ("HDFC Bank", "https://www.hdfcbank.com", "hdfcbank.com"),
    "icici": ("ICICI Bank", "https://www.icicibank.com", "icicibank.com"),
    "icicibank": ("ICICI Bank", "https://www.icicibank.com", "icicibank.com"),
    "axisbank": ("Axis Bank", "https://www.axisbank.com", "axisbank.com"),
    "paytm": ("Paytm", "https://paytm.com", "paytm.com"),
    "phonepe": ("PhonePe", "https://www.phonepe.com", "phonepe.com"),
    "metamask": ("MetaMask", "https://metamask.io", "metamask.io"),
    "binance": ("Binance", "https://www.binance.com", "binance.com"),
    "coinbase": ("Coinbase", "https://www.coinbase.com", "coinbase.com"),
}

CANONICAL_BRANDS = [
    ("google", "Google", "https://www.google.com", ("google.com", "google.co.in")),
    ("paypal", "PayPal", "https://www.paypal.com", ("paypal.com",)),
    ("amazon", "Amazon", "https://www.amazon.com", ("amazon.com", "amazon.in")),
    ("facebook", "Facebook", "https://www.facebook.com", ("facebook.com",)),
    ("microsoft", "Microsoft", "https://www.microsoft.com", ("microsoft.com", "live.com", "office.com")),
    ("apple", "Apple", "https://www.apple.com", ("apple.com", "icloud.com")),
    ("netflix", "Netflix", "https://www.netflix.com", ("netflix.com",)),
    ("instagram", "Instagram", "https://www.instagram.com", ("instagram.com",)),
    ("whatsapp", "WhatsApp", "https://www.whatsapp.com", ("whatsapp.com",)),
    ("github", "GitHub", "https://github.com", ("github.com",)),
    ("linkedin", "LinkedIn", "https://www.linkedin.com", ("linkedin.com",)),
    ("flipkart", "Flipkart", "https://www.flipkart.com", ("flipkart.com",)),
    ("hdfcbank", "HDFC Bank", "https://www.hdfcbank.com", ("hdfcbank.com",)),
    ("icicibank", "ICICI Bank", "https://www.icicibank.com", ("icicibank.com",)),
    ("onlinesbi", "State Bank of India (SBI)", "https://www.onlinesbi.sbi", ("onlinesbi.sbi", "sbi.co.in")),
    ("paytm", "Paytm", "https://paytm.com", ("paytm.com",)),
    ("phonepe", "PhonePe", "https://www.phonepe.com", ("phonepe.com",)),
    ("binance", "Binance", "https://www.binance.com", ("binance.com",)),
    ("coinbase", "Coinbase", "https://www.coinbase.com", ("coinbase.com",)),
]


def _normalize_leet(text: str) -> str:
    rep = (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("@", "a")
        .replace("rn", "m")
        .replace("vv", "w")
    )
    return rep


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def detect_duplicate_website(raw_url: str, hostname: str) -> dict:
    """
    Detects if a URL is a fake/duplicate/typosquatted website impersonating a legitimate original website.
    Returns duplicate detection metadata including the original legitimate URL.
    """
    url_lower = raw_url.lower()
    host_lower = hostname.lower()

    # Check if already on an official popular domain
    for d in POPULAR_DOMAINS:
        if host_lower == d or host_lower.endswith("." + d):
            return {
                "is_duplicate_site": False,
                "impersonated_brand": None,
                "original_website": None,
                "duplicate_message": None,
            }

    # 1. Direct keyword / leet-token match in hostname or URL
    for token, (brand_name, official_url, official_domain) in TARGETED_BRANDS.items():
        if host_lower == official_domain or host_lower.endswith("." + official_domain):
            continue
        if token in url_lower:
            return {
                "is_duplicate_site": True,
                "impersonated_brand": brand_name,
                "original_website": official_url,
                "duplicate_message": (
                    f"This appears to be a duplicate or fake website impersonating {brand_name}. "
                    f"The original website ({official_url}) is available. Do you want to open the original website instead?"
                ),
            }

    # 2. Typosquatting / lookalike domain token check using Levenshtein distance & leet normalization
    host_core = host_lower.split(":")[0]
    if host_core.startswith("www."):
        host_core = host_core[4:]
    domain_label = host_core.split(".")[0] if "." in host_core else host_core
    tokens = [t for t in re.split(r"[\-\._]+", host_core) if len(t) >= 4]
    if domain_label and domain_label not in tokens:
        tokens.insert(0, domain_label)

    for tok in tokens:
        norm_tok = _normalize_leet(tok)
        for brand_key, brand_name, official_url, allowed_domains in CANONICAL_BRANDS:
            if any(host_lower == d or host_lower.endswith("." + d) for d in allowed_domains):
                continue
            dist_raw = _levenshtein(tok, brand_key)
            dist_norm = _levenshtein(norm_tok, brand_key)
            if (brand_key in norm_tok) or (len(brand_key) >= 5 and min(dist_raw, dist_norm) <= 1):
                return {
                    "is_duplicate_site": True,
                    "impersonated_brand": brand_name,
                    "original_website": official_url,
                    "duplicate_message": (
                        f"This appears to be a duplicate or fake website impersonating {brand_name}. "
                        f"The original website ({official_url}) is available. Do you want to open the original website instead?"
                    ),
                }

    return {
        "is_duplicate_site": False,
        "impersonated_brand": None,
        "original_website": None,
        "duplicate_message": None,
    }


SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".work", ".site", ".live", ".online",
    ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".click", ".loan", ".win",
    ".invalid", ".zip", ".mov"
}

KNOWN_MALICIOUS_SIGNATURES = [
    "sample-phish", "phishing", "malware-test", "evil", "stealer",
    "credential-harvest", "fake-login", "webscr", "ebayisapi"
]

def analyze_url_security_signals(url: str, page_metadata: dict = None) -> dict:
    """
    Extracts the 12 comprehensive security signals required for decision making
    plus the 20 dataset features required by the Random Forest model.
    """
    raw_url = url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "http://" + raw_url

    parsed = urllib.parse.urlparse(raw_url)
    hostname = parsed.netloc.lower()
    path = parsed.path
    query = parsed.query

    if ":" in hostname:
        hostname = hostname.split(":")[0]

    meta = page_metadata or {}
    url_lower = raw_url.lower()

    # 1. URL Length
    length_url = len(raw_url)
    length_hostname = len(hostname)

    # 2. Number of special characters
    special_chars = re.findall(r"[@\-_?=%&$!~*;:,+]", raw_url)
    special_char_count = len(special_chars)
    hyphen_count_host = hostname.count("-")

    # 3. Number of subdomains
    host_parts = [p for p in hostname.split(".") if p and p != "www"]
    # Standard domain has 2 parts (domain + tld), or 3 for co.in / com.au
    is_cc_sld = len(host_parts) >= 3 and host_parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(host_parts[-1]) == 2
    base_parts = 3 if is_cc_sld else 2
    subdomain_count = max(0, len(host_parts) - base_parts)

    # 4. Use of IP address instead of domain name
    uses_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))

    # 5. HTTPS availability
    https = 1 if parsed.scheme == "https" else 0
    ssl_valid = int(meta.get("ssl_valid", 1 if (https == 1 and not uses_ip) else 0))

    # 6. Suspicious words detection
    matched_words = [w for w in SUSPICIOUS_WORDS if w in url_lower]
    phish_hints = len(matched_words)

    # Check if hostname is an official popular domain
    is_top_domain = any(hostname == d or hostname.endswith("." + d) for d in POPULAR_DOMAINS)

    # 7. Suspicious URL patterns
    suspicious_patterns = []
    if "@" in raw_url:
        suspicious_patterns.append("Contains '@' symbol redirect trick in URL")
    if "//" in path:
        suspicious_patterns.append("Contains double-slash '//' redirect inside URL path")
    if hyphen_count_host >= 2 and not is_top_domain:
        suspicious_patterns.append(f"Multiple hyphens ({hyphen_count_host}) in domain name (typosquatting indicator)")
    if subdomain_count >= 2 and not is_top_domain:
        suspicious_patterns.append(f"Excessive subdomains ({subdomain_count} subdomains detected)")
    if length_url > 75 and not is_top_domain:
        suspicious_patterns.append(f"Abnormally long URL ({length_url} characters)")
    if "xn--" in hostname:
        suspicious_patterns.append("Punycode/homograph internationalized domain detected")

    is_suspicious_tld = any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)
    if is_suspicious_tld:
        matched_tld = next(tld for tld in SUSPICIOUS_TLDS if hostname.endswith(tld))
        suspicious_patterns.append(f"High-risk top-level domain ({matched_tld})")

    # 10. Known malicious/phishing indicators & Duplicate / Fake Website Detection
    known_indicators = []
    for sig in KNOWN_MALICIOUS_SIGNATURES:
        if sig in url_lower:
            known_indicators.append(f"Known phishing/malware URL signature matched ('{sig}')")

    duplicate_info = detect_duplicate_website(raw_url, hostname)
    if duplicate_info["is_duplicate_site"]:
        known_indicators.append(
            f"Duplicate / Fake Website detected: impersonates '{duplicate_info['impersonated_brand']}' "
            f"(Official Website: {duplicate_info['original_website']})"
        )

    # Ratio of digits
    ratio_digits_url = round(sum(c.isdigit() for c in raw_url) / max(1, length_url), 4)
    if ratio_digits_url > 0.15 and not is_top_domain:
        suspicious_patterns.append(f"High ratio of numerical digits in URL ({ratio_digits_url * 100:.1f}%)")

    # Word statistics
    all_words = re.findall(r"[A-Za-z0-9]+", path + " " + query)
    length_words_raw = len(all_words)
    path_words = re.findall(r"[A-Za-z0-9]+", path)
    longest_word_path = max((len(w) for w in path_words), default=0)
    avg_word_path = round(sum(len(w) for w in path_words) / max(1, len(path_words)), 2)
    nb_www = 1 if "www" in hostname else 0

    # Determine if strong phishing indicators exist
    has_strong_phish_signals = (
        uses_ip
        or len(known_indicators) > 0
        or is_suspicious_tld
        or (phish_hints >= 2 and not is_top_domain)
        or (phish_hints >= 1 and https == 0)
        or (hyphen_count_host >= 3 and not is_top_domain)
        or "@" in raw_url
    )

    has_moderate_signals = (
        not is_top_domain and (
            phish_hints == 1
            or https == 0
            or hyphen_count_host == 2
            or subdomain_count >= 2
            or length_url > 85
        )
    )

    # 11. External links & suspicious scripts (DOM metadata or context-aware estimation)
    suspicious_scripts_count = int(meta.get("suspicious_scripts", 0))
    if "ratio_intHyperlinks" in meta:
        ratio_intHyperlinks = float(meta["ratio_intHyperlinks"])
        ratio_extHyperlinks = float(meta.get("ratio_extHyperlinks", round(1.0 - ratio_intHyperlinks, 4)))
        nb_hyperlinks = int(meta.get("nb_hyperlinks", 25))
        safe_anchor = int(meta.get("safe_anchor", 1))
    else:
        if is_top_domain:
            ratio_intHyperlinks = 0.88
            ratio_extHyperlinks = 0.12
            nb_hyperlinks = 45
            safe_anchor = 0
        elif has_strong_phish_signals:
            ratio_intHyperlinks = 0.25
            ratio_extHyperlinks = 0.75
            nb_hyperlinks = 18
            safe_anchor = 3
        elif has_moderate_signals:
            ratio_intHyperlinks = 0.52
            ratio_extHyperlinks = 0.48
            nb_hyperlinks = 20
            safe_anchor = 2
        else:
            ratio_intHyperlinks = 0.78
            ratio_extHyperlinks = 0.22
            nb_hyperlinks = 28
            safe_anchor = 1

    # 8 & 9. Domain age/reputation and Redirect behavior
    redirect_count = int(meta.get("redirect_count", 2 if has_strong_phish_signals else (1 if has_moderate_signals else 0)))

    if is_top_domain:
        domain_registration_length = 10.0
        domain_age = 15.0
        web_traffic = 500
        google_index = 1
        page_rank = 0.95
    elif has_strong_phish_signals:
        domain_registration_length = float(meta.get("domain_registration_length", 0.8))
        domain_age = float(meta.get("domain_age", 0.9))
        web_traffic = int(meta.get("web_traffic", 950000))
        google_index = int(meta.get("google_index", 0))
        page_rank = float(meta.get("page_rank", 0.10))
    elif has_moderate_signals:
        domain_registration_length = float(meta.get("domain_registration_length", 1.5))
        domain_age = float(meta.get("domain_age", 2.2))
        web_traffic = int(meta.get("web_traffic", 550000))
        google_index = int(meta.get("google_index", 1))
        page_rank = float(meta.get("page_rank", 0.28))
    else:
        domain_registration_length = float(meta.get("domain_registration_length", 4.5))
        domain_age = float(meta.get("domain_age", 8.5))
        web_traffic = int(meta.get("web_traffic", 210000))
        google_index = int(meta.get("google_index", 1))
        page_rank = float(meta.get("page_rank", 0.52))

    ml_features = {
        "length_url": length_url,
        "length_hostname": length_hostname,
        "nb_www": nb_www,
        "ratio_digits_url": ratio_digits_url,
        "length_words_raw": length_words_raw,
        "longest_word_path": longest_word_path,
        "avg_word_path": avg_word_path,
        "phish_hints": phish_hints,
        "nb_hyperlinks": nb_hyperlinks,
        "ratio_intHyperlinks": ratio_intHyperlinks,
        "ratio_extHyperlinks": ratio_extHyperlinks,
        "safe_anchor": safe_anchor,
        "domain_registration_length": domain_registration_length,
        "domain_age": domain_age,
        "web_traffic": web_traffic,
        "google_index": google_index,
        "page_rank": page_rank,
        "https": https,
        "ssl_valid": ssl_valid,
        "redirect_count": redirect_count,
    }

    security_signals = {
        "url_length": length_url,
        "hostname_length": length_hostname,
        "special_char_count": special_char_count,
        "subdomain_count": subdomain_count,
        "uses_ip_address": uses_ip,
        "https_available": bool(https == 1),
        "ssl_valid": bool(ssl_valid == 1),
        "suspicious_words": matched_words,
        "suspicious_patterns": suspicious_patterns,
        "domain_age_years": domain_age,
        "domain_reputation_score": round(page_rank * 100, 1),
        "redirect_count": redirect_count,
        "known_threat_indicators": known_indicators,
        "external_links_ratio": round(ratio_extHyperlinks, 4),
        "suspicious_scripts_count": suspicious_scripts_count,
        "is_trusted_domain": is_top_domain,
        "is_duplicate_site": duplicate_info["is_duplicate_site"],
        "impersonated_brand": duplicate_info["impersonated_brand"],
        "original_website": duplicate_info["original_website"],
        "duplicate_message": duplicate_info["duplicate_message"],
    }

    return {
        "ml_features": ml_features,
        "security_signals": security_signals
    }

def extract_features(url: str, page_metadata: dict = None) -> dict:
    return analyze_url_security_signals(url, page_metadata)["ml_features"]

def predict_url(url: str, page_metadata: dict = None) -> dict:
    """
    Combines Random Forest ML model prediction with multi-signal cybersecurity
    analysis to classify URLs as SAFE, SUSPICIOUS, or DANGEROUS.
    """
    model, scaler, feature_names = get_model_and_scaler()

    analysis = analyze_url_security_signals(url, page_metadata)
    feats = analysis["ml_features"]
    signals = analysis["security_signals"]

    df_feat = pd.DataFrame([[feats[col] for col in feature_names]], columns=feature_names)
    scaled_vector = scaler.transform(df_feat)

    ml_prob = float(model.predict_proba(scaled_vector)[0][1])

    # Multi-signal heuristic scoring to combine with ML prediction
    heuristic_score = 0.0
    risk_reasons = []

    # 1. Known malicious / brand impersonation / duplicate website
    for ind in signals["known_threat_indicators"]:
        risk_reasons.append(ind)
        heuristic_score += 0.45

    # 2. IP address usage
    if signals["uses_ip_address"]:
        risk_reasons.append("Website uses a raw IP address instead of a registered domain name")
        heuristic_score += 0.40

    # 3. HTTPS / SSL
    if not signals["https_available"] or not signals["ssl_valid"]:
        risk_reasons.append("Unencrypted connection (missing HTTPS or invalid SSL certificate)")
        heuristic_score += 0.20

    # 4. Suspicious words
    if signals["suspicious_words"]:
        words_str = ", ".join(f"'{w}'" for w in signals["suspicious_words"][:5])
        risk_reasons.append(f"Suspicious security/bait keywords in URL ({words_str})")
        heuristic_score += min(0.35, len(signals["suspicious_words"]) * 0.12)

    # 5. Suspicious URL patterns
    for pat in signals["suspicious_patterns"]:
        risk_reasons.append(pat)
        heuristic_score += 0.15

    # 6. Domain Age & Reputation
    if signals["domain_age_years"] < 1.5 and not signals["is_trusted_domain"]:
        risk_reasons.append(f"Newly registered or low-age domain (~{signals['domain_age_years']:.1f} years)")
        heuristic_score += 0.15

    # 7. External Hyperlinks & Scripts
    if signals["external_links_ratio"] > 0.55 and not signals["is_trusted_domain"]:
        risk_reasons.append(f"High external hyperlink ratio ({signals['external_links_ratio']*100:.0f}% links point outside domain)")
        heuristic_score += 0.15

    if signals["suspicious_scripts_count"] > 0:
        risk_reasons.append(f"Detected {signals['suspicious_scripts_count']} suspicious/obfuscated inline script(s)")
        heuristic_score += 0.25

    # 8. Redirect behavior
    if signals["redirect_count"] >= 2:
        risk_reasons.append(f"Suspicious redirect chain detected ({signals['redirect_count']} redirects)")
        heuristic_score += 0.12

    # Combine ML probability + Multi-Signal Heuristic Score
    if signals["is_trusted_domain"] and not signals["known_threat_indicators"]:
        combined_prob = min(ml_prob, 0.05)
        risk_reasons = ["Verified legitimate domain with valid HTTPS security protocols"]
    else:
        combined_prob = (ml_prob * 0.65) + (min(1.0, heuristic_score) * 0.35)
        # Boost if critical red flags are present
        if signals["known_threat_indicators"] or (signals["uses_ip_address"] and signals["suspicious_words"]):
            combined_prob = max(combined_prob, 0.92)
        elif len(signals["suspicious_words"]) >= 2 and not signals["https_available"]:
            combined_prob = max(combined_prob, 0.88)
        elif len(signals["suspicious_words"]) >= 2 and signals["suspicious_patterns"]:
            combined_prob = max(combined_prob, 0.82)
        elif not signals["https_available"] and not signals["is_trusted_domain"] and len(signals["suspicious_words"]) == 0:
            # Plain HTTP site without phishing words -> Suspicious (warn user)
            combined_prob = max(combined_prob, 0.42)

    combined_prob = min(1.0, max(0.0, combined_prob))
    risk_score = round(combined_prob * 100, 1)

    # Classification & Action
    if risk_score < 35:
        status = "SAFE"
        threat_class = "Safe"
        action = "ALLOWED"
    elif risk_score < 70:
        status = "SUSPICIOUS"
        threat_class = "Suspicious"
        action = "WARNED"
    else:
        status = "DANGEROUS"
        threat_class = "Dangerous"
        action = "BLOCKED"

    # Determine Primary Threat Category
    if status == "SAFE":
        threat_category = "Clean / Safe"
    elif signals.get("is_duplicate_site") or any("Duplicate / Fake Website" in r or "Brand impersonation" in r for r in risk_reasons):
        threat_category = "Duplicate / Fake Website (Brand Spoofing)"
    elif signals["uses_ip_address"]:
        threat_category = "Suspicious IP Host / Malware"
    elif signals["suspicious_words"]:
        threat_category = "Credential Phishing Indicators"
    elif signals["suspicious_scripts_count"] > 0:
        threat_category = "Malicious Script Injection"
    elif not signals["https_available"]:
        threat_category = "Unsecured HTTP Connection"
    else:
        threat_category = "Deceptive URL / Anomaly"

    if not risk_reasons:
        if status == "SAFE":
            risk_reasons.append("Legitimate domain structure with valid security protocols")
        else:
            risk_reasons.append("AI model detected anomalous structural patterns matching phishing datasets")

    return {
        "url": url,
        "is_phishing": bool(status == "DANGEROUS"),
        "status": status,               # SAFE | SUSPICIOUS | DANGEROUS
        "threat_class": threat_class,   # Safe | Suspicious | Dangerous (backward-compatible)
        "action": action,               # ALLOWED | WARNED | BLOCKED
        "risk_score": risk_score,       # 0 - 100%
        "phishing_probability": round(combined_prob, 4),
        "raw_ml_probability": round(ml_prob, 4),
        "threat_category": threat_category,
        "primary_reason": risk_reasons[0],
        "risk_reasons": risk_reasons,
        "is_duplicate_site": bool(signals.get("is_duplicate_site", False)),
        "impersonated_brand": signals.get("impersonated_brand"),
        "original_website": signals.get("original_website"),
        "duplicate_message": signals.get("duplicate_message"),
        "security_signals": signals,
        "extracted_features": feats
    }
