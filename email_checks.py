"""Checks for .eml files and images. Nothing is opened or executed."""
import hashlib
import io
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from analyzer import BRANDS, analyze, check_link

RISKY = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "iso", "img", "lnk", "hta", "jar",
         "apk", "msi", "html", "htm", "docm", "xlsm", "zip", "rar", "7z"}


class Page(HTMLParser):
    """Collects visible text and (real target, shown text) for each link."""
    def __init__(self):
        super().__init__()
        self.text, self.links, self.href, self.label, self.skip = [], [], None, "", False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip = True
        if tag == "a":
            self.href, self.label = dict(attrs).get("href"), ""

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = False
        if tag == "a" and self.href:
            self.links.append((self.href, self.label.strip()))
            self.href = None

    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)
            self.label += data


def domain(header):
    return parseaddr(str(header or ""))[1].rpartition("@")[2].lower()


def read_image(data):
    """Return (text, QR links) from a screenshot or picture."""
    import cv2
    import numpy as np
    import pytesseract
    from PIL import Image

    picture = Image.open(io.BytesIO(data)).convert("RGB")
    text = pytesseract.image_to_string(picture)
    found, values, _, _ = cv2.QRCodeDetector().detectAndDecodeMulti(np.array(picture))
    return text, [v for v in values if v] if found else []


def check_headers(msg):
    found = []
    sender, reply = domain(msg["From"]), domain(msg["Reply-To"])
    if reply and reply != sender:
        found.append((25, f"Replies go to a different domain: {reply} (sender: {sender})"))
    name = parseaddr(str(msg["From"] or ""))[0].lower()
    for brand, real in BRANDS.items():
        if brand in name and not (sender == real or sender.endswith("." + real)):
            found.append((30, f"Sender name says {brand} but the domain is {sender}"))
    # Only the top result is used: lower ones can be forged by the sender.
    auth = str((msg.get_all("Authentication-Results") or [""])[0]).lower()
    results = {}
    for check in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{check}=(\w+)", auth)
        results[check.upper()] = match.group(1) if match else "not found"
        if match and match.group(1) in ("fail", "softfail"):
            found.append((25, f"{check.upper()} authentication failed"))
    return found, results


def analyze_eml(data):
    msg = BytesParser(policy=policy.default).parsebytes(data)
    findings, auth = check_headers(msg)
    body, links, files = [str(msg["Subject"] or "")], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name, kind = part.get_filename(), part.get_content_type()
        payload = part.get_payload(decode=True) or b""
        if name or part.get_content_disposition() == "attachment":
            name = name or "unnamed"
            files.append({"name": name, "sha256": hashlib.sha256(payload).hexdigest()})
            pieces = name.lower().split(".")
            if len(pieces) > 1 and pieces[-1] in RISKY:
                findings.append((35, f"Risky attachment type: {name}"))
            if len(pieces) > 2 and pieces[-1] in RISKY:
                findings.append((20, f"Double file extension: {name}"))
            if payload.startswith(b"MZ"):
                findings.append((50, f"Attachment is a Windows program: {name}"))
        if kind.startswith("image/"):
            try:
                links += read_image(payload)[1]
            except Exception:
                findings.append((0, "An image could not be scanned for QR codes"))
        elif kind in ("text/plain", "text/html") and not name:
            content = payload.decode(part.get_content_charset() or "utf-8", "replace") \
                if (part.get_content_charset() or "utf-8").lower() in ("utf-8", "us-ascii", "iso-8859-1", "windows-1252") \
                else payload.decode("utf-8", "replace")
            if kind == "text/html":
                page = Page()
                page.feed(content)
                body.append(" ".join(page.text))
                for href, label in page.links:
                    if href.lower().startswith("http"):
                        links.append(href)
                        shown = re.search(r"([\w-]+\.)+[a-z]{2,}", label.lower())
                        if shown and shown.group(0) not in href.lower():
                            findings.append((35, f"Link shows '{label}' but goes to {href}"))
            else:
                body.append(content)
    text = "\n".join(body)
    findings += analyze(text)[2]
    for link in links:
        if link not in text:
            findings += check_link(link)
    return findings, auth, files


def verdict(findings):
    findings = list(dict.fromkeys(findings))
    score = min(100, sum(points for points, _ in findings))
    label = "High risk" if score >= 60 else "Suspicious" if score >= 30 else "No strong warning signs"
    return score, label, findings
