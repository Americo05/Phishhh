import ipaddress
from pathlib import Path
from phishhh.indicators import CLOUD_DOMAINS
from phishhh.indicators import SCHEME_SEVERITY
from phishhh.indicators import SHORTENER_DOMAINS
from phishhh.indicators import DANGEROUS_EXTENSIONS
from phishhh.indicators import DECOY_EXTENSIONS
def finding(check, severity, message, evidence=None):
    return {
        "check": check,
        "severity": severity,
        "message": message,
        "evidence": evidence or {},
    }

def return_path_matches_from(data):

    if not data["return-path-email"] or not data["from-email"]:
        return [finding("return-path", "INFO", "Missing From or Return-Path, not checked")]
    else:
        domainf = data["from-email"].split("@")[-1].lower() #Split the email in 2 and takes the domain part after the @ symbol
        domainr = data["return-path-email"].split("@")[-1].lower()
        if not same_site(domainf, domainr):
            return [finding("return-path", "LOW", "From doesn't match Return-Path. Weak signal: common in newsletters and bulk mail services", {"from-domain": domainf, "return-path-domain": domainr})]
        else:
            return [finding("return-path", "OK", "From matches Return-Path", {"from-domain": domainf, "return-path-domain": domainr})]

def reply_to_matches_from(data):
    if not data["reply-to-emails"] or not data["from-email"]:
        return [finding("reply-to", "INFO", "Missing From or Reply-To, not checked")]

    domainf = data["from-email"].split("@")[-1].lower()

    others = []
    for email in data["reply-to-emails"]:
        domainr = email.split("@")[-1].lower()
        if not same_site(domainf, domainr):
            others.append(domainr)

    if others:
        return [finding("reply-to", "WARNING", "From doesn't match Reply-To", {"from-domain": domainf, "reply-to-domains": others})]
    return [finding("reply-to", "OK", "From matches Reply-To", {"from-domain": domainf})]
        
def auth_analyzer(data):
    errors={"fail": 3, 
            "softfail": 2,
            "neutral": 1,
            "none": 1,
            "temperror": 1,
            "permerror": 1,
            "policy": 1
            }
    #Dictionary from 1 to 3 1-Weak 2-Alarming 3-Critical 
    results=[]
    for key, value in data["auth"].items():
        if value == "pass":
            results.append(finding("auth", "OK", key.upper() + ": " + value, {"mechanism": key, "result": value}))
            continue

        if value is None:
            results.append(finding("auth", "INFO", key.upper() + ": no result found, not checked", {"mechanism": key, "result": value}))
        elif value in errors and errors[value] == 3:
            results.append(finding("auth", "CRITICAL", key.upper() + ": " + value + " The email failed authentication and may be spoofed", {"mechanism": key, "result": value}))
        elif value in errors and errors[value] == 2:
            results.append(finding("auth", "WARNING", key.upper() + ": " + value + " The domain does not fully authorize this sender", {"mechanism": key, "result": value}))
        elif value in errors and errors[value] == 1:
            results.append(finding("auth", "LOW", key.upper() + ": " + value + " Weak signal; the domain may lack protection or had an error", {"mechanism": key, "result": value}))
        else:
            results.append(finding("auth", "UNKNOWN", key.upper() + ": " + value + " is not a recognized result. Check the original header", {"mechanism": key, "result": value}))
    return results

def analyze_links(data):
    results=[]
    clean = 0
    if not data["links"]:
        results.append(finding("link", "INFO", "No links found on the file"))
    else:
        checked = 0
        for link in data["links"]:
            # Anchors and unreadable links: nothing to check
            if link["scheme"] is None:
                continue
            checked += 1
            flagged = False
            evidence = {"source": link["source"],"href": link["href"], "text": link["text"], "scheme": link["scheme"], "domain": link["domain"]}

            # Scheme check
            severity = SCHEME_SEVERITY.get(link["scheme"], "UNKNOWN")
            if severity != "OK":
                flagged = True
                if link["scheme"] == "":
                    results.append(finding("link", severity, "Link has no scheme", evidence))
                else:
                    results.append(finding("link", severity, "Link uses the '" + link["scheme"] + "' scheme", evidence))

            # Domain checks
            if link["domain"]:
                if is_ip(link["domain"]):
                    flagged = True
                    results.append(finding("link", "WARNING", "Link points to an IP address instead of a domain", evidence))
                if matches_service(link["domain"], CLOUD_DOMAINS):
                    flagged = True
                    results.append(finding("link", "WARNING", "Link points to a cloud storage service", evidence))
                if link["text_domain"] and not same_site(link["domain"], link["text_domain"]):
                    flagged = True
                    results.append(finding("link", "CRITICAL", "Link text shows " + link["text_domain"] + " but points to " + link["domain"], evidence))
                if matches_service(link["domain"], SHORTENER_DOMAINS):
                    flagged = True
                    results.append(finding("link", "LOW", "This link is shortened", evidence))
            if not flagged:
                clean += 1
        results.append(finding("link", "INFO", "There are " + str(clean) + " clean links out of " + str(checked), {"all-links": checked,"clean-links":clean})) 


    return results

def analyze_attachments(data):
    if not data["attachments"]:
        return [finding("attachment", "INFO", "No attachments found")]
    results=[]
    for attachment in data["attachments"]:
        filename = (attachment["filename"] or "").lower()
        evidence = {"filename": attachment["filename"], "declared-type": attachment["declared_type"], "size": attachment["size"], "sha256": attachment["sha256"], "real-extension": attachment["real_extension"], "real-type": attachment["real_type"]}
        extension = Path(filename).suffix
        severity = DANGEROUS_EXTENSIONS.get(extension)
        if severity:
            results.append(finding("attachment", severity,"Attachment has a risky extension: " + extension, evidence))

        if is_double_extension(filename):
            results.append(finding("attachment", "CRITICAL", "The attachment contains a double extension", evidence))

        claimed = extension.lstrip(".")
        if claimed == "jpeg":
            claimed = "jpg"  # filetype always calls JPEG files "jpg"
        real = attachment["real_extension"]
        if real is not None and claimed != real:
            severity = "CRITICAL" if "." + real in DANGEROUS_EXTENSIONS else "WARNING"
            results.append(finding("attachment", severity,"File name says '." + claimed + "' but the content is " + real, evidence))

    return results

def multiple_from(data):
    if len(data["from-emails"]) > 1:
        return [finding("from", "WARNING", "From has more than one address", {"addresses": data["from-emails"]})]
    return []

def analyze_jumps(data):
    jump = trusted_jump(data["jumps"])
    if jump is None:
        return [finding("hops", "INFO", "Could not determine which server delivered the email")]
    return [finding("hops", "INFO",
        "Delivered to the mail provider by " + jump["from"] + " (" + jump["ip"][0] + ")",
        {"server": jump["from"], "ip": jump["ip"][0], "received_by": jump["by"]})]

def trusted_jump(jumps):
    for jump in jumps:
        if not jump["from"] or not jump["ip"]:
            continue
        try:
            ip = ipaddress.ip_address(jump["ip"][0])
        except ValueError:
            continue  # looked like an IP but is not a valid one
        if not ip.is_global:
            continue  # private or reserved: still inside the receiving network
        return jump
    return None


def same_site(domain, text_domain):
    if domain.startswith("www."):
        domain = domain[4:]
    if text_domain.startswith("www."):
        text_domain = text_domain[4:]
    # Same domain, or one is a subdomain of the other ("login.cgd.pt" and "cgd.pt").
    # The dot stops "cgd.pt.fake.ru" and "fake-cgd.pt" from matching "cgd.pt".
    return (domain == text_domain or domain.endswith("." + text_domain) or text_domain.endswith("." + domain))
        
def is_ip(domain):
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False

def matches_service(domain, services):
    suffixes = tuple("." + service for service in services)
    return domain in services or domain.endswith(suffixes)

def is_double_extension(filename):
    suffixes = Path(filename).suffixes
    if len(suffixes) < 2:
        return False
    return suffixes[-2] in DECOY_EXTENSIONS and suffixes[-1] in DANGEROUS_EXTENSIONS

