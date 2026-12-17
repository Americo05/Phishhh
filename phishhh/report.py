from phishhh.indicators import SEVERITY_ORDER
import json
from importlib.metadata import version
from datetime import datetime, timezone
def show_report(data, findings, trusted):
    show_summary(findings)
    show_basic(data, trusted)
    show_attachments(data) 
    show_sortedfindings(findings)

def show_summary(findings):
    counts = count_severities(findings)

    print("Summary -", end=" ")
    for key, value in counts.items():
        if value > 0:
            print(key + ":", value, end=" ")
    print()

def show_basic(data, trusted):
    print("Date:", data["date"] or "(none)")
    print("From:", data["from"] or "(none)")
    print("To:", data["to"] or "(none)")
    print("Subject:", data["subject"] or "(none)")
    print("Return-path:", data["return-path-email"] or "(none)")
    print("Reply-to:", ", ".join(data["reply-to-emails"]) or "(none)")
    if data["jumps"]:
        print("--Received Data--")
        passed_trusted = False
        for number, jump in  enumerate(data["jumps"], start=1): 
            label = ""
            if trusted is not None:
                if jump is trusted:
                    label = " (trusted: delivered to your provider)"
                    passed_trusted = True
                elif passed_trusted:
                    label = " (unverified: written before reaching your provider)"
                else:
                    label = " (internal to your provider)"
            print(str(number) + ". Received at", (jump["date"] or "(none)") + label)
            print(jump["from"] or "(not recorded)", ", ".join(jump["ip"]) or "(no ip)", "->", jump["by"] or "(none)")
            if number < len(data["jumps"]):
                print()
        print("-----------------")
    else: 
        print("Received Data : (none)")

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
            "reply_to": data["reply-to-emails"]
            },
        "hops": data["jumps"],
        "links": data["links"],
        "attachments": data["attachments"],
        "findings":  findings
    }
    findings_json = json.dumps(result, indent=2, ensure_ascii=False)
    print(findings_json)

def count_severities(findings):
    counts = {}
    for severity in SEVERITY_ORDER: 
        counts[severity] = 0
    for i in findings:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    return counts

def show_attachments(data):
    if not data["attachments"]:
        print("Attachments: (none)")
        return None
    print("--Found attachments--")
    for number,attachment in enumerate(data["attachments"], start=1):
        print("File",str(number) + ":",attachment["filename"] or "(no name)", "(" + str(attachment["size"]), "bytes)")
        print("sha256:", attachment["sha256"])
        print("declared:", attachment["declared_type"], "real:", attachment["real_type"])
        if number < len(data["attachments"]):
            print()
    print("---------------------")
