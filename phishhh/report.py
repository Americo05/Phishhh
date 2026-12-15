from phishhh.indicators import SEVERITY_ORDER
import json
from importlib.metadata import version
from datetime import datetime, timezone
def show_report(data, findings):
    show_summary(findings)
    show_basic(data)
    show_attachments(data) 
    show_sortedfindings(findings)

def show_summary(findings):
    counts = count_severities(findings)

    print("Summary -", end=" ")
    for key, value in counts.items():
        if value > 0:
            print(key + ":", value, end=" ")
    print()

def show_basic(data):
    print("Date:", data["date"])
    print("From:", data["from"])
    print("To:", data["to"])
    print("Subject:", data["subject"])
    print("Return-path:", data["return-path-email"])
    print("Reply-to:", data["reply-to-email"])
    print("--Received Data--",)
    for jump in data["jumps"]:  
        print(jump["from"], "->", jump["by"])
        print(jump["ip"])
        print(jump["date"])
    print("-----------------")

def show_sortedfindings(findings):
    def severity_rank(f):
        return SEVERITY_ORDER.index(f["severity"]) #Give ranks to each severity level
    
    sortedf = sorted(findings, key=severity_rank) #sort findings according to ranks 

    for f in sortedf:
        print("[" + f["severity"] + "] " + f["message"])
        for key, value in f["evidence"].items():
            print(" ", key + ":", value)

def show_json(data, findings, file):
    result = {
        "tool": "phishhh",
        "version": version("phishhh"),
        "file": str(file),
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "summary": count_severities(findings),
        "email": {
            "date": data["date"],
            "from": data["from"],
            "to": data["to"],
            "subject": data["subject"],
            "return_path": data["return-path-email"],
            "reply_to": data["reply-to-email"]
            },
        "hops": data["jumps"],
        "links": data["links"],
        "attachments": data["attachments"],
        "findings":  findings
    }
    findings_json = json.dumps(result, indent=2, ensure_ascii=False)
    print(findings_json)

def count_severities(findings):#Same as the show_summary without print so it doesnt break json
    counts = {}
    for severity in SEVERITY_ORDER: 
        counts[severity] = 0
    for i in findings:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    return counts

def show_attachments(data):
    if not data["attachments"]:
        return None
    print("--Found attachments--")
    for number,attachment in enumerate(data["attachments"], start=1):
        print("File",str(number) + ":",attachment["filename"] or "(no name)", "(" + str(attachment["size"]), "bytes)")
        print("sha256:", attachment["sha256"])
        print("declared:", attachment["declared_type"], "real:", attachment["real_type"])
    print("---------------------")
