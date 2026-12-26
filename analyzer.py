"""PhishGuard step 1: rule-based checks on email text and links. Never opens a link."""
import ipaddress
import re
from urllib.parse import urlparse

TEXT_RULES = [
    (r"\b(urgent|immediately|within \d+ hours|suspended|segera|digantung)\b", 20, "Pressures you to act fast"),
    (r"\b(password|otp|tac|pin|credit card|kata laluan)\b", 20, "Mentions sensitive details"),
    (r"\b(verify|confirm|log ?in|click here|sahkan|klik)\b", 15, "Pushes you to click or verify"),
    (r"\b(prize|winner|refund|reward|hadiah|menang)\b", 15, "Offers money or a prize"),
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly"}
BRANDS = {"paypal": "paypal.com", "maybank": "maybank2u.com.my", "google": "google.com",
          "microsoft": "microsoft.com", "apple": "apple.com"}
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
SWAPS = str.maketrans("0135", "oles")  # paypa1 -> paypal


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_link(url):
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return [(20, f"Malformed link: {url}")]
    found = []
    if is_ip(host):
        found.append((35, f"Link uses a raw IP address: {host}"))
    if host in SHORTENERS:
        found.append((20, f"Shortened link hides the destination: {host}"))
    if parsed.username:
        found.append((30, f"'@' trick in link, real site is {host}"))
    if "xn--" in host:
        found.append((30, f"Possible lookalike characters: {host}"))
    if parsed.scheme.lower() == "http":
        found.append((10, f"Link is not HTTPS: {host}"))
    for brand, real in BRANDS.items():
        official = host == real or host.endswith("." + real)
        if not official and brand in host.translate(SWAPS):
            found.append((40, f"Imitates {brand}: {host}"))
    return found


def analyze(text):
    findings = [(pts, why) for pattern, pts, why in TEXT_RULES if re.search(pattern, text, re.I)]
    links = [u.rstrip(".,;:!?") for u in URL_RE.findall(text)]
    for url in dict.fromkeys(links):
        findings += check_link(url)
    score = min(100, sum(pts for pts, _ in findings))
    verdict = "High risk" if score >= 60 else "Suspicious" if score >= 30 else "Low risk"
    return score, verdict, findings
