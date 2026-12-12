from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from bs4 import BeautifulSoup
import filetype
import re  
import hashlib
from urllib.parse import urlsplit

def extract(path):
    with open(path, "rb") as email_file:
        msg = BytesParser(policy=policy.default).parse(email_file)

    data = {
        "date": msg["Date"],
        "from": msg["From"],
        "from-name": parseaddr(msg["From"])[0] if msg["From"] else None, 
        "from-email": parseaddr(msg["From"])[1] if msg["From"] else None,
        "to": msg["To"],
        "subject": msg["Subject"],
        "return-path":msg["Return-Path"],
        "return-path-email": parseaddr(msg["Return-Path"])[1] if msg["Return-Path"] else None,
        "reply-to": msg["Reply-To"],
        "reply-to-email": parseaddr(msg["reply-to"])[1] if msg["reply-to"] else None,
        "body": None, 
        "authentication-results": msg.get_all("Authentication-Results") or [],
        "received": msg.get_all("Received") or [],
        "jumps": [],
        "auth": {},
        "links": [],
        "attachments": [],
    }
    body = msg.get_body(preferencelist=("html", "plain"))
    if body is not None:
        data["body"] = body.get_content()
        data["links"] = extract_links(data["body"])
    data["auth"] = extract_auth(data["authentication-results"])
    data["jumps"] = extract_received(data["received"])
    data["attachments"] = extract_attachments(msg) 
    return data

def extract_links(body):
    links = []
    soup = BeautifulSoup(body, "html.parser")
    for link in soup.find_all("a"):
        found = {}
        found["href"] = link.get("href")
        found["text"] = link.get_text(strip=True)
        found["text_domain"] = domain_from_text(found["text"])
        found["domain"] = None   # stays None when there is no website domain
        found["scheme"] = None

        href = found["href"]
        if href and not href.startswith(("#", "/")):
            try:
                parts = urlsplit(href)
                found["scheme"] = parts.scheme.lower()
                found["domain"] = domain_from_url(href)
            except ValueError:
                pass # Malformed URL (e.g. broken IPv6): keep the link without a domain
        links.append(found)
    return links

def domain_from_url(url):
    try:
        parts = urlsplit(url)
        if parts.scheme == "":
            parts = urlsplit("http://" + url)
        return parts.hostname
    except ValueError: 
        return None

def domain_from_text(text):
    if not text or " " in text or "@" in text:
        return None
    domain = domain_from_url(text.strip(".,;:!?()[]<>\"'"))# Remove punctuation around the text
    if domain is None:
        return None
    # A real domain has a dot and an extension made of letters ("pt", "com"),
    # so texts like "Entrar" or "v1.2" are rejected
    parts = domain.rsplit(".", 1)
    if len(parts) < 2 or not parts[-1].isalpha() or len(parts[-1]) < 2:
        return None
    return domain
def extract_auth(auth_headers):
    auth = {"spf": None, "dkim": None, "dmarc": None}
    if auth_headers:       
        trusted = auth_headers[0] #Only trust the first AuthResult since spoofed results would be under     

        found_spf = re.findall(r"\bspf=(\w+)", trusted)
        auth["spf"] = found_spf[0] if found_spf else None

        found_dkim = re.findall(r"\bdkim=(\w+)", trusted)
        auth["dkim"] = found_dkim[0] if found_dkim else None

        found_dmarc = re.findall(r"\bdmarc=(\w+)", trusted)
        auth["dmarc"] = found_dmarc[0] if found_dmarc else None
    return auth

def extract_received(received_headers):
    jumps = []
    for received in received_headers:
        jump = {}   

        jump["raw"] = received

        jump["date"] = received.split(";")[-1].strip()

        jump["ip"] = re.findall(r"\[([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\]", received)

        found_from = re.findall(r"\bfrom\s+(\S+)", received)

        jump["from"] = found_from[0] if found_from else None

        found_by = re.findall(r"\bby\s+(\S+)", received)
        jump["by"] = found_by[0] if found_by else None

        jumps.append(jump)
    return jumps 

def extract_attachments(msg):
    attachments = []
    for part in msg.iter_attachments():
        content = part.get_payload(decode=True) or b""   # the file's bytes, in memory only
        kind = filetype.guess(content)
        attachment = {}
        attachment["filename"] = part.get_filename()           
        attachment["declared_type"] = part.get_content_type() 
        attachment["real_type"] = kind.mime if kind else None
        attachment["real_extension"] = kind.extension if kind else None
        attachment["size"] = len(content)
        attachment["sha256"] = hashlib.sha256(content).hexdigest()
        attachments.append(attachment)
    return attachments