import base64
import ipaddress
import os
import re
from urllib.parse import urlsplit

import requests
from flask import Flask, jsonify, request

VT = "https://www.virustotal.com/api/v3"
WORDS = ("login", "signin", "secure", "verify", "account", "update", "password", "bank")
app = Flask(__name__, static_folder="../frontend", static_url_path="")
@app.before_request
def require_password():
    password = os.environ.get("APP_PASSWORD")
    auth = request.authorization
    if password and (not auth or (auth.password or "").encode() != password.encode()):
        return "Password required", 401, {"WWW-Authenticate": 'Basic realm="Private"'}


def vt(method, path, **kwargs):
    key = os.environ.get("VT_API_KEY")
    if not key:
        raise RuntimeError("VT_API_KEY is not set on the server.")
    res = requests.request(method, VT + path, headers={"x-apikey": key}, timeout=10, **kwargs)
    if res.status_code == 429:
        raise RuntimeError("VirusTotal limit reached. Wait a minute and try again.")
    if res.status_code != 404:
        res.raise_for_status()
    return res


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def inspect_url(url):
    """Local checks. Returns (warning signs, X-ray pieces)."""
    has_scheme = "://" in url
    parts = urlsplit(url if has_scheme else "http://" + url)
    host = parts.hostname or ""
    if "." not in host and ":" not in host:
        raise ValueError("Enter a full link, such as https://example.com")

    labels = host.split(".")
    # Simple rule for endings like .co.in; use the tldextract package for full accuracy.
    n = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "net", "gov", "ac") else 2
    domain = host if is_ip(host) else ".".join(labels[-n:])
    sub = "" if is_ip(host) else ".".join(labels[:-n])
    readable = url.lower().replace("0", "o").replace("1", "l")

    signs = []
    if has_scheme and parts.scheme != "https":
        signs.append("Does not start with HTTPS")
    if is_ip(host):
        signs.append("Uses a number address instead of a name")
    if re.search(r"[a-z][01][a-z]", host):
        signs.append("Digits may be posing as letters")
    if any(w in readable for w in WORDS):
        signs.append("Uses words common in phishing")
    if "@" in parts.netloc:
        signs.append("Has an @ that hides the real destination")
    if "xn--" in host or not host.isascii():
        signs.append("Uses look-alike international characters")

    pieces = []
    if has_scheme:
        ok = parts.scheme == "https"
        pieces.append({"text": parts.scheme + "://", "kind": "" if ok else "bad",
                       "note": "Encrypted connection." if ok else "Not encrypted."})
    if sub:
        pieces.append({"text": sub, "kind": "warn", "note": "Subdomain: the domain owner can put any words here."})
    pieces.append({"text": domain, "kind": "real", "note": "This is the real domain you would visit."})
    rest = parts.path + ("?" + parts.query if parts.query else "")
    if rest and rest != "/":
        pieces.append({"text": rest, "kind": "", "note": "The page on that site."})
    return signs, pieces


def verdict(signs, pieces, stats):
    bad = stats.get("malicious", 0) if stats else 0
    odd = stats.get("suspicious", 0) if stats else 0
    reasons = list(signs)
    if bad or odd:
        reasons.insert(0, f"VirusTotal: {bad} engines say malicious, {odd} say suspicious")
    if bad >= 3 or len(signs) >= 3:
        level = "high"
    elif bad or odd or len(signs) >= 2:
        level = "medium"
    elif stats and stats.get("harmless", 0):
        level = "low"
    else:
        level = "unknown"
    return {"level": level, "reasons": reasons, "pieces": pieces, "pending": False}


@app.get("/")
def home():
    return app.send_static_file("index.html")


@app.post("/api/check")
def check():
    body = request.get_json(silent=True) or {}
    url = str(body.get("url", "")).strip()
    if not url or len(url) > 2000 or " " in url:
        return jsonify(error="Enter one link without spaces."), 400
    try:
        signs, pieces = inspect_url(url)
        # The browser sends stats back after a scan finishes. They only affect its own display.
        if isinstance(body.get("stats"), dict):
            return jsonify(verdict(signs, pieces, body["stats"]))
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        res = vt("GET", f"/urls/{url_id}")
        if res.status_code == 200:
            stats = res.json()["data"]["attributes"].get("last_analysis_stats", {})
            if any(stats.values()):
                return jsonify(verdict(signs, pieces, stats))
        scan = vt("POST", "/urls", data={"url": url}).json()["data"]["id"]
        return jsonify({**verdict(signs, pieces, None), "pending": True, "id": scan})
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except RuntimeError as e:
        return jsonify(error=str(e)), 503
    except requests.RequestException:
        return jsonify(error="Couldn't reach VirusTotal. Try again."), 502


@app.get("/api/analysis/<analysis_id>")
def analysis(analysis_id):
    if not re.fullmatch(r"[A-Za-z0-9_=-]+", analysis_id):
        return jsonify(error="Invalid scan ID."), 400
    try:
        res = vt("GET", f"/analyses/{analysis_id}")
        attrs = res.json()["data"]["attributes"]
        return jsonify(pending=attrs["status"] != "completed", stats=attrs.get("stats", {}))
    except RuntimeError as e:
        return jsonify(error=str(e)), 503
    except (requests.RequestException, KeyError):
        return jsonify(error="Couldn't get the scan result. Try again."), 502


if __name__ == "__main__":
    app.run(port=5000)
