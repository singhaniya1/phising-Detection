import json
import re
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import List
from urllib.parse import parse_qs, unquote, urlparse


BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"


SUSPICIOUS_KEYWORDS = {
    "verify",
    "urgent",
    "suspend",
    "login",
    "signin",
    "password",
    "bank",
    "secure",
    "confirm",
    "payment",
    "invoice",
    "gift",
    "wallet",
    "crypto",
    "mfa",
    "account",
    "update",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "rebrand.ly",
    "is.gd",
    "cutt.ly",
}

TRUSTED_BRANDS = {
    "google",
    "microsoft",
    "apple",
    "amazon",
    "paypal",
    "facebook",
    "instagram",
    "netflix",
    "bank",
    "whatsapp",
}

SUSPICIOUS_TLDS = {
    "click",
    "zip",
    "top",
    "shop",
    "country",
    "gq",
    "tk",
    "work",
    "xyz",
}

SAFE_HINTS = {
    "High": "Do not open the link or reply to the sender until you verify it through an official channel.",
    "Medium": "Pause before acting and confirm the request through a trusted website or contact method.",
    "Low": "Treat it cautiously and verify any request for action or credentials.",
    "Minimal": "No major heuristic warnings were detected, but independent verification is still safest.",
    "Unknown": "Add more content before relying on this result.",
}


@dataclass
class Finding:
    severity: str
    score: int
    message: str


def clamp(value: int, lower: int, upper: int) -> int:
    return max(lower, min(upper, value))


def normalize_target(raw_text: str) -> str:
    text = raw_text.strip()
    if not text:
        return ""
    if text.startswith("www."):
        return f"http://{text}"
    if text.startswith(("http://", "https://")):
        return text
    if "." in text and " " not in text:
        return f"http://{text}"
    return text


def extract_urls(text: str) -> List[str]:
    raw_matches = re.findall(
        r"https?://[^\s<>'\"]+|www\.[^\s<>'\"]+|\b[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s<>'\"]*)?",
        text,
        flags=re.IGNORECASE,
    )
    cleaned: List[str] = []
    seen = set()
    for item in raw_matches:
        candidate = item.rstrip(".,);]>")
        lowered = candidate.lower()
        if lowered in seen:
            continue
        seen.add(lowered)
        cleaned.append(candidate)
    return cleaned


def has_mixed_scripts(text: str) -> bool:
    return any(ord(char) > 127 for char in text)


def score_to_risk(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    if score > 0:
        return "Low"
    return "Minimal"


def build_summary(subject: str, risk: str, score: int) -> str:
    if risk == "High":
        return f"{subject} appears high risk with a score of {score}/100. Avoid clicking or sharing sensitive data."
    if risk == "Medium":
        return f"{subject} shows multiple warning signs with a score of {score}/100. Verify it before trusting it."
    if risk == "Low":
        return f"{subject} has a few suspicious traits with a score of {score}/100. Review it carefully."
    return f"{subject} shows little obvious phishing risk from these heuristics."


def build_response(mode: str, subject: str, score: int, findings: List[Finding], **extra: object) -> dict:
    risk = score_to_risk(score)
    payload = {
        "mode": mode,
        "score": score,
        "risk": risk,
        "summary": build_summary(subject, risk, score),
        "advice": SAFE_HINTS[risk],
        "findings": [item.__dict__ for item in findings],
    }
    payload.update(extra)
    return payload


def analyze_url(raw_text: str) -> dict:
    text = normalize_target(raw_text)
    findings: List[Finding] = []

    if not text:
        return {
            "mode": "url",
            "score": 0,
            "risk": "Unknown",
            "summary": "Nothing to analyze.",
            "advice": SAFE_HINTS["Unknown"],
            "findings": [],
        }

    parsed = urlparse(text)
    hostname = (parsed.hostname or "").lower()
    path = unquote(parsed.path or "")
    query = unquote(parsed.query or "")
    query_params = parse_qs(parsed.query or "", keep_blank_values=True)
    full_lower = text.lower()

    if not hostname:
        findings.append(Finding("high", 40, "This does not look like a valid URL or domain."))
    else:
        parts = [part for part in hostname.split(".") if part]
        tld = parts[-1] if parts else ""
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname):
            findings.append(Finding("high", 35, "The link uses a raw IP address instead of a normal domain."))

        if parsed.scheme != "https":
            findings.append(Finding("medium", 12, "The link is not using HTTPS."))

        if hostname.startswith("xn--"):
            findings.append(Finding("high", 28, "The domain uses punycode, which can hide lookalike characters."))

        if hostname.count(".") >= 3:
            findings.append(Finding("medium", 12, "The domain has many subdomains, which is common in disguised links."))

        if any(hostname == short or hostname.endswith(f".{short}") for short in SHORTENER_DOMAINS):
            findings.append(Finding("medium", 16, "The link uses a URL shortener, which hides the final destination."))

        if "-" in hostname:
            findings.append(Finding("low", 6, "The domain contains hyphens, a common trait in impersonation domains."))

        if tld in SUSPICIOUS_TLDS:
            findings.append(Finding("medium", 14, f"The domain uses '.{tld}', a TLD that is commonly abused in phishing campaigns."))

        if any(part.isdigit() for part in parts[:-1]):
            findings.append(Finding("low", 6, "The domain includes numeric subdomains, which can be used to imitate internal systems."))

        if has_mixed_scripts(hostname):
            findings.append(Finding("high", 24, "The domain contains non-ASCII characters, which can be used for lookalike attacks."))

        for brand in TRUSTED_BRANDS:
            if brand in hostname and not hostname.endswith(f"{brand}.com") and hostname != f"{brand}.com":
                findings.append(Finding("medium", 18, f"The domain references '{brand}' but does not match its usual official domain."))
                break

    if "@" in parsed.netloc or "@" in path:
        findings.append(Finding("high", 30, "The link contains an '@' symbol, which can obscure the real destination."))

    if "%" in text:
        findings.append(Finding("low", 5, "The link contains encoded characters that may hide suspicious content."))

    if len(text) > 120:
        findings.append(Finding("medium", 10, "The link is unusually long."))

    if len(path) > 45:
        findings.append(Finding("low", 5, "The path is unusually long."))

    if len(query) > 40:
        findings.append(Finding("medium", 10, "The URL carries a long query string."))

    if len(query_params) >= 4:
        findings.append(Finding("low", 5, "The link includes many URL parameters, which can hide tracking or redirection details."))

    redirect_keys = {"url", "redirect", "redirect_url", "next", "target", "dest", "destination"}
    if any(key.lower() in redirect_keys for key in query_params):
        findings.append(Finding("medium", 14, "The URL includes redirect-style parameters that can hide the final destination."))

    keyword_hits = sorted({word for word in SUSPICIOUS_KEYWORDS if word in full_lower})
    if keyword_hits:
        findings.append(Finding("medium", min(18, 4 * len(keyword_hits)), f"Suspicious keywords found in the URL: {', '.join(keyword_hits[:5])}."))

    total_score = clamp(sum(item.score for item in findings), 0, 100)
    return build_response(
        "url",
        "URL",
        total_score,
        findings,
        normalizedTarget=text,
        hostname=hostname,
    )


def analyze_message(raw_text: str) -> dict:
    text = raw_text.strip()
    findings: List[Finding] = []
    lower_text = text.lower()
    urls = extract_urls(text)

    if not text:
        return {
            "mode": "message",
            "score": 0,
            "risk": "Unknown",
            "summary": "Nothing to analyze.",
            "advice": SAFE_HINTS["Unknown"],
            "findings": [],
        }

    urgency_words = {"urgent", "immediately", "suspend", "expire", "warning", "final"}
    credential_words = {"password", "otp", "pin", "verify", "login", "signin", "credential"}
    money_words = {"payment", "invoice", "gift card", "wire", "crypto", "wallet", "bank"}

    urgency_hits = sorted({word for word in urgency_words if word in lower_text})
    if urgency_hits:
        findings.append(Finding("medium", 12, f"Urgency language detected: {', '.join(urgency_hits)}."))

    credential_hits = sorted({word for word in credential_words if word in lower_text})
    if credential_hits:
        findings.append(Finding("high", 24, f"The message asks for account or authentication details: {', '.join(credential_hits)}."))

    money_hits = sorted({word for word in money_words if word in lower_text})
    if money_hits:
        findings.append(Finding("medium", 14, f"Financial pressure keywords detected: {', '.join(money_hits)}."))

    if urls:
        findings.append(Finding("medium", min(16, 8 * len(urls)), f"The message contains {len(urls)} link(s) that should be verified carefully."))

        url_results = [analyze_url(url) for url in urls[:3]]
        nested_high = [result for result in url_results if result["score"] >= 50]
        if nested_high:
            findings.append(Finding("high", 22, "One or more embedded links look high risk based on domain heuristics."))

    sender_pressure_patterns = [
        "do not share this",
        "act now",
        "limited time",
        "avoid account closure",
        "keep this confidential",
    ]
    pressure_hits = [pattern for pattern in sender_pressure_patterns if pattern in lower_text]
    if pressure_hits:
        findings.append(Finding("medium", 10, "The message uses pressure tactics to push a fast decision."))

    if "dear customer" in lower_text or "dear user" in lower_text:
        findings.append(Finding("low", 6, "The message uses a generic greeting instead of your name."))

    if re.search(r"[A-Z]{5,}", text):
        findings.append(Finding("low", 4, "Heavy capitalization can indicate social-engineering pressure."))

    if len(text) < 25 and urls:
        findings.append(Finding("medium", 10, "Very short messages with links are often used in phishing attempts."))

    if text.count("!") >= 2:
        findings.append(Finding("low", 4, "Repeated exclamation marks can be a social-engineering tactic."))

    total_score = clamp(sum(item.score for item in findings), 0, 100)
    return build_response(
        "message",
        "Message",
        total_score,
        findings,
        urls=urls,
        urlCount=len(urls),
    )


class AppHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path in {"/", "/index.html"}:
            self.serve_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
            return

        if self.path == "/static/style.css":
            self.serve_file(STATIC_DIR / "style.css", "text/css; charset=utf-8")
            return

        if self.path == "/static/app.js":
            self.serve_file(STATIC_DIR / "app.js", "application/javascript; charset=utf-8")
            return

        if self.path == "/api/health":
            self.respond_json({"status": "ok"})
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(content_length).decode("utf-8")

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid JSON")
            return

        if not isinstance(payload, dict):
            self.send_error(HTTPStatus.BAD_REQUEST, "JSON body must be an object")
            return

        mode = payload.get("mode", "url")
        content = payload.get("content", "")

        if not isinstance(content, str):
            self.send_error(HTTPStatus.BAD_REQUEST, "Content must be a string")
            return

        if mode == "message":
            result = analyze_message(content)
        else:
            result = analyze_url(content)

        self.respond_json(result)

    def serve_file(self, path: Path, content_type: str) -> None:
        if not path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return

        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def respond_json(self, payload: dict) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:
        return


def run() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 8000), AppHandler)
    print("Phishing detection UI running at http://127.0.0.1:8000")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
