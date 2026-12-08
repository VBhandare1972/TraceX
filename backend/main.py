import os
import sys
import json
import socket
import sqlite3
import subprocess
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional, Dict, Any

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

# Add project root and ml_model to path
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BACKEND_DIR)
ML_DIR = os.path.join(PROJECT_ROOT, "ml_model")
DASHBOARD_DIR = os.path.join(PROJECT_ROOT, "dashboard")
DB_PATH = os.path.join(BACKEND_DIR, "tracex.db")

if ML_DIR not in sys.path:
    sys.path.insert(0, ML_DIR)

from feature_extractor import predict_url, get_model_and_scaler

# ---------------- DATABASE SETUP ----------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            status TEXT NOT NULL,
            risk_score REAL NOT NULL,
            threat_category TEXT NOT NULL,
            primary_reason TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            action TEXT NOT NULL,
            signals_json TEXT,
            timestamp TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS whitelist (
            domain TEXT PRIMARY KEY,
            added_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS manual_blocklist (
            domain TEXT PRIMARY KEY,
            added_at TEXT NOT NULL
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM scan_history")
    count = cursor.fetchone()[0]
    if count == 0:
        seed_urls = [
            "https://www.google.com",
            "https://github.com/VBhandare1972/TraceX",
            "http://paypal-security-update.account-verification-login.com/webscr",
            "https://en.wikipedia.org/wiki/Cybersecurity",
            "http://192.168.1.10/login/bank-of-america/verify.php",
            "http://sbi-kyc-reward-free-bonus.top/account/password",
            "http://unsecured-portal.example-company-info.org/page",
            "https://www.amazon.com",
            "http://appleid-auth-recovery-support.xyz/signin"
        ]
        for u in seed_urls:
            res = predict_url(u)
            parsed = urllib.parse.urlparse(u if "://" in u else "http://" + u)
            host = parsed.netloc.lower() or u
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cursor.execute("""
                INSERT INTO scan_history (
                    url, hostname, status, risk_score, threat_category,
                    primary_reason, reasons_json, action, signals_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                u, host, res["status"], res["risk_score"], res["threat_category"],
                res["primary_reason"], json.dumps(res["risk_reasons"]),
                res["action"], json.dumps(res["security_signals"]), now_str
            ))
    conn.commit()
    conn.close()

@asynccontextmanager
async def lifespan(app: FastAPI):
    get_model_and_scaler()
    init_db()
    print("[+] TraceX AI Engine & SQLite Telemetry Ready!")
    print("[+] Open Dashboard: http://127.0.0.1:8000/dashboard")
    yield

app = FastAPI(
    title="TraceX AI Cybersecurity Engine",
    description="Real-Time Phishing & Malicious Website Detection and Prevention API",
    version="2.2.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------- REQUEST MODELS ----------------
class ScanRequest(BaseModel):
    url: str
    page_metadata: Optional[Dict[str, Any]] = None
    record_history: Optional[bool] = True

class SiteControlRequest(BaseModel):
    url: str

# ---------------- HELPER FUNCTIONS ----------------
def extract_domain_key(url: str) -> str:
    raw = url.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    parsed = urllib.parse.urlparse(raw)
    host = parsed.netloc.lower()
    if host in ("127.0.0.1:8000", "localhost:8000") and "fake-bank" in parsed.path:
        return host + parsed.path
    if ":" in host:
        host = host.split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    return host or raw

def is_reachable_live_website(url: str, domain_key: str) -> bool:
    lower = url.lower()
    synthetic_markers = (
        ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".invalid",
        "192.168.", "10.0.", "45.33.32.156", "account-verification-login.com",
        "auth-recovery-9281.net", "sample-phish", "fake-bank"
    )
    if any(m in lower for m in synthetic_markers):
        return False
    try:
        socket.setdefaulttimeout(1.2)
        socket.gethostbyname(domain_key)
        return True
    except Exception:
        return False

def is_whitelisted(domain_key: str, raw_url: str = "") -> bool:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT 1 FROM whitelist WHERE domain = ? OR domain = ? OR domain = ?",
        (domain_key, "www." + domain_key, raw_url.strip())
    )
    row = cursor.fetchone()
    conn.close()
    return row is not None

def is_manually_blocked(domain_key: str) -> bool:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM manual_blocklist WHERE domain = ?", (domain_key,))
    row = cursor.fetchone()
    conn.close()
    return row is not None

def save_scan_event(res: dict):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    host = extract_domain_key(res["url"])
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        SELECT id, timestamp, action FROM scan_history
        WHERE url = ? ORDER BY id DESC LIMIT 1
    """, (res["url"],))
    last = cursor.fetchone()
    if last:
        try:
            last_dt = datetime.strptime(last[1], "%Y-%m-%d %H:%M:%S")
            if (datetime.now() - last_dt).total_seconds() < 2 and last[2] == res["action"]:
                conn.close()
                return
        except Exception:
            pass

    cursor.execute("""
        INSERT INTO scan_history (
            url, hostname, status, risk_score, threat_category,
            primary_reason, reasons_json, action, signals_json, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        res["url"],
        host,
        res["status"],
        res["risk_score"],
        res["threat_category"],
        res["primary_reason"],
        json.dumps(res["risk_reasons"]),
        res["action"],
        json.dumps(res["security_signals"]),
        now_str
    ))
    conn.commit()
    conn.close()

# ---------------- API ENDPOINTS ----------------
@app.post("/api/scan")
def scan_website(req: ScanRequest):
    domain_key = extract_domain_key(req.url)
    result = predict_url(req.url, req.page_metadata)

    if is_manually_blocked(domain_key):
        result["status"] = "DANGEROUS"
        result["threat_class"] = "Dangerous"
        result["action"] = "BLOCKED"
        result["risk_score"] = max(result["risk_score"], 95.0)
        if "Manually blocked by user security policy" not in result["risk_reasons"]:
            result["risk_reasons"].insert(0, "Manually blocked by user security policy")
        result["primary_reason"] = result["risk_reasons"][0]

    if is_whitelisted(domain_key, req.url):
        result["user_bypassed"] = True
        result["action"] = "UNBLOCKED"
    else:
        result["user_bypassed"] = False

    if req.record_history:
        save_scan_event(result)

    return result

@app.post("/api/whitelist")
@app.post("/api/unblock")
def unblock_website(req: SiteControlRequest):
    raw_target = req.url.strip()
    domain_key = extract_domain_key(raw_target)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT OR REPLACE INTO whitelist (domain, added_at) VALUES (?, ?)", (domain_key, now_str))
    cursor.execute("INSERT OR REPLACE INTO whitelist (domain, added_at) VALUES (?, ?)", ("www." + domain_key, now_str))
    cursor.execute("INSERT OR REPLACE INTO whitelist (domain, added_at) VALUES (?, ?)", (raw_target, now_str))
    cursor.execute("DELETE FROM manual_blocklist WHERE domain = ? OR domain = ?", (domain_key, "www." + domain_key))
    cursor.execute("""
        UPDATE scan_history
        SET action = 'UNBLOCKED'
        WHERE hostname = ? OR hostname = ? OR url = ?
    """, (domain_key, "www." + domain_key, raw_target))
    conn.commit()
    conn.close()

    if is_reachable_live_website(raw_target, domain_key):
        open_url = raw_target
    else:
        open_url = f"http://127.0.0.1:8000/unblocked-site-view?url={urllib.parse.quote(raw_target, safe='')}"

    return {
        "status": "unblocked",
        "domain": domain_key,
        "url": raw_target,
        "open_url": open_url,
        "action": "UNBLOCKED"
    }

@app.post("/api/block")
def block_website_again(req: SiteControlRequest):
    raw_target = req.url.strip()
    domain_key = extract_domain_key(raw_target)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "DELETE FROM whitelist WHERE domain = ? OR domain = ? OR domain = ?",
        (domain_key, "www." + domain_key, raw_target)
    )
    cursor.execute("INSERT OR REPLACE INTO manual_blocklist (domain, added_at) VALUES (?, ?)", (domain_key, now_str))
    cursor.execute("""
        UPDATE scan_history
        SET status = 'DANGEROUS', action = 'BLOCKED', risk_score = MAX(risk_score, 95.0)
        WHERE hostname = ? OR hostname = ? OR url = ?
    """, (domain_key, "www." + domain_key, raw_target))
    conn.commit()
    conn.close()
    return {"status": "blocked", "domain": domain_key, "url": raw_target, "action": "BLOCKED"}

@app.get("/api/stats")
def get_dashboard_stats():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) as total FROM scan_history")
    total = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as cnt FROM scan_history WHERE status = 'SAFE'")
    safe_cnt = cursor.fetchone()["cnt"]

    cursor.execute("SELECT COUNT(*) as cnt FROM scan_history WHERE status = 'SUSPICIOUS'")
    suspicious_cnt = cursor.fetchone()["cnt"]

    cursor.execute("SELECT COUNT(*) as cnt FROM scan_history WHERE status = 'DANGEROUS'")
    dangerous_cnt = cursor.fetchone()["cnt"]

    cursor.execute("SELECT AVG(risk_score) as avg_risk FROM scan_history")
    avg_risk = cursor.fetchone()["avg_risk"] or 0.0

    cursor.execute("""
        SELECT threat_category, COUNT(*) as count
        FROM scan_history
        WHERE status != 'SAFE'
        GROUP BY threat_category
        ORDER BY count DESC
    """)
    categories = [{"category": r["threat_category"], "count": r["count"]} for r in cursor.fetchall()]

    conn.close()
    return {
        "total_scanned": total,
        "safe_websites": safe_cnt,
        "suspicious_websites": suspicious_cnt,
        "dangerous_blocked": dangerous_cnt,
        "average_risk_percentage": round(float(avg_risk), 1),
        "threat_categories": categories
    }

@app.get("/api/history")
def get_scan_history(
    status: Optional[str] = Query(None, description="Filter by SAFE, SUSPICIOUS, or DANGEROUS"),
    limit: int = Query(50, ge=1, le=200)
):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    if status:
        cursor.execute("""
            SELECT * FROM scan_history
            WHERE status = ?
            ORDER BY id DESC LIMIT ?
        """, (status.upper(), limit))
    else:
        cursor.execute("""
            SELECT * FROM scan_history
            ORDER BY id DESC LIMIT ?
        """, (limit,))

    rows = cursor.fetchall()
    conn.close()

    items = []
    for r in rows:
        items.append({
            "id": r["id"],
            "url": r["url"],
            "hostname": r["hostname"],
            "status": r["status"],
            "risk_score": r["risk_score"],
            "threat_category": r["threat_category"],
            "primary_reason": r["primary_reason"],
            "reasons": json.loads(r["reasons_json"] or "[]"),
            "action": r["action"],
            "security_signals": json.loads(r["signals_json"] or "{}"),
            "timestamp": r["timestamp"]
        })
    return {"history": items}

@app.post("/api/history/clear")
def clear_scan_history():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scan_history")
    conn.commit()
    conn.close()
    return {"status": "cleared"}

@app.delete("/api/history/{item_id}")
def delete_history_item(item_id: int):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scan_history WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return {"status": "deleted", "id": item_id}

@app.get("/fake-bank-login-verify-password", response_class=HTMLResponse)
@app.get("/unblocked-site-view", response_class=HTMLResponse)
def demo_unblocked_site_page(url: Optional[str] = Query(None)):
    """
    Opens when a user clicks 'Unblock Website' on the simulated test phishing page
    or on synthetic test phishing URLs that don't have a live internet DNS server.
    """
    display_url = url or "http://127.0.0.1:8000/fake-bank-login-verify-password"
    return HTMLResponse(f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="UTF-8" />
      <title>Website Unblocked & Opened - {display_url}</title>
      <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; margin: 0; padding: 0; color: #0f172a; }}
        .top-bar {{
          background: #fffbeb; border-bottom: 2px solid #f59e0b; padding: 14px 28px;
          display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
        }}
        .top-bar-left {{ display: flex; align-items: center; gap: 10px; font-size: 14px; font-weight: 700; color: #b45309; }}
        .reblock-btn {{
          background: #dc2626; color: #ffffff; border: none; padding: 9px 18px;
          border-radius: 8px; font-weight: 700; font-size: 13px; cursor: pointer;
        }}
        .reblock-btn:hover {{ background: #b91c1c; }}
        .site-container {{
          max-width: 680px; margin: 48px auto; background: #ffffff; padding: 32px;
          border-radius: 16px; border: 1px solid #e2e8f0; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.05);
        }}
        .status-pill {{
          display: inline-block; background: #dcfce7; color: #15803d; font-weight: 800;
          font-size: 12px; padding: 5px 12px; border-radius: 999px; margin-bottom: 14px;
        }}
        .url-box {{
          background: #f1f5f9; padding: 12px 16px; border-radius: 8px; font-family: Consolas, monospace;
          font-weight: 700; font-size: 14px; word-break: break-all; margin: 14px 0 22px;
        }}
      </style>
    </head>
    <body>
      <div class="top-bar">
        <div class="top-bar-left">
          <span>TraceX Security Notice: You manually UNBLOCKED this website.</span>
        </div>
        <button class="reblock-btn" onclick="blockAgain()">Block This Website Again</button>
      </div>
      <div class="site-container">
        <span class="status-pill">STATUS: UNBLOCKED &amp; OPENED</span>
        <h1 style="font-size: 24px; margin: 0 0 8px 0;">Website Unblocked Successfully</h1>
        <p style="color: #475569; font-size: 15px; line-height: 1.5;">
          You chose to unblock and open this website. TraceX has lifted the block for:
        </p>
        <div class="url-box" id="targetUrlBox">{display_url}</div>
        <p style="color: #64748b; font-size: 14px; line-height: 1.5; margin-bottom: 24px;">
          If you want to re-enable protection and block this website again, click the red
          <strong>"Block This Website Again"</strong> button in the top bar (or use the TraceX Extension Popup or Dashboard).
        </p>
        <a href="/dashboard" style="color: #2563eb; font-weight: 700; text-decoration: none; font-size: 14px;">
          ← Return to TraceX Security Dashboard
        </a>
      </div>
      <script>
        const targetUrl = {json.dumps(display_url)};
        async function blockAgain() {{
          await fetch('/api/block', {{
            method: 'POST',
            headers: {{'Content-Type': 'application/json'}},
            body: JSON.stringify({{ url: targetUrl }})
          }});
          window.location.href = targetUrl;
        }}
      </script>
    </body>
    </html>
    """)

@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
def serve_dashboard():
    dashboard_file = os.path.join(DASHBOARD_DIR, "index.html")
    if os.path.exists(dashboard_file):
        return FileResponse(dashboard_file)
    return HTMLResponse("<h2>TraceX Backend Running. Dashboard file not found.</h2>")

def ensure_port_free(port: int = 8000):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            try:
                out = subprocess.check_output(
                    f"netstat -ano | findstr :{port}", shell=True, text=True
                )
                current_pid = os.getpid()
                for line in out.strip().splitlines():
                    parts = line.split()
                    if len(parts) >= 5 and "LISTENING" in line:
                        pid = int(parts[-1])
                        if pid != current_pid and pid > 0:
                            subprocess.run(f"taskkill /PID {pid} /F", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass

if __name__ == "__main__":
    import uvicorn
    ensure_port_free(8000)
    uvicorn.run(app, host="127.0.0.1", port=8000)
