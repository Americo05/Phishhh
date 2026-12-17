import requests
from phishhh.indicators import DANGEROUS_EXTENSIONS
from pathlib import Path
from phishhh.analyzer import finding

def enrich(data, key):
    findings = []
    for sha in file_selection(data):
        try:
            result = vt_file(sha, key)
        except requests.exceptions.RequestException as error:
                findings.append(finding("VTsha256", "INFO", "VirusTotal could not be reached",{"sha256":sha, "error":str(error) }))
                break
        if result.status_code == 200:
            try:
                resultjson = result.json()["data"]["attributes"]
            except (ValueError, KeyError):
                findings.append(finding("VTsha256", "INFO", "VirusTotal returned an unexpected answer", {"sha256": sha}))
                continue
            analysis_stats = resultjson["last_analysis_stats"]
            analysis_date = resultjson.get("last_analysis_date")
            threat_class = resultjson.get("popular_threat_classification", {})
            threat_label = threat_class.get("suggested_threat_label")
            if analysis_stats["malicious"] >= 5:
                findings.append(finding("VTsha256", "CRITICAL", "The File was checked and there were " + str(analysis_stats["malicious"]) + " malicious detections", {"sha256":sha, "stats":analysis_stats, "date": analysis_date, "label": threat_label}))
            elif analysis_stats["malicious"] > 0 or analysis_stats["suspicious"] > 0:
                findings.append(finding("VTsha256", "WARNING", "The File was checked there were " + str(analysis_stats["malicious"]) + " malicious detections " + str(analysis_stats["suspicious"]) + " suspicious detections", {"sha256":sha, "stats":analysis_stats, "date": analysis_date, "label": threat_label}))
            else:
                findings.append(finding("VTsha256", "OK", "The File was checked", {"sha256":sha, "stats":analysis_stats, "date": analysis_date, "label": threat_label}))
        elif result.status_code == 429:
            findings.append(finding("VTsha256", "INFO", "Limit 4 lookups/min or 500/day try again later",{"sha256":sha}))
            break
        elif result.status_code == 404:
            findings.append(finding("VTsha256", "UNKNOWN", "Unknown hash in VirusTotal",{"sha256":sha}))
        elif result.status_code == 401:
            findings.append(finding("VTsha256", "INFO", "VirusTotal key rejected, check PHISHHH_VT_KEY",{"sha256":sha}))
            break
        else:
            findings.append(finding("VTsha256", "INFO", "VirusTotal lookup failed ERROR " + str(result.status_code),{"sha256":sha}))
    return findings

def file_selection(data):
    sha256 = []
    for attachment in data["attachments"]:
        filename = (attachment["filename"] or "").lower()
        extension = Path(filename).suffix
        real_extension = attachment["real_extension"] or ""
        if extension not in DANGEROUS_EXTENSIONS and "." + real_extension not in DANGEROUS_EXTENSIONS :
            continue
        if attachment["sha256"] not in sha256:
            sha256.append(attachment["sha256"])
    return sha256

def vt_file(sha256, key):
    d = {"x-apikey": key}
    return requests.get('https://www.virustotal.com/api/v3/files/'+ sha256, headers=d, timeout=10)


