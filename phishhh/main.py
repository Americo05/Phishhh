from phishhh import extractor
from phishhh import analyzer
from phishhh import report
from phishhh import enricher
import argparse
import os
from pathlib import Path
import sys

def main():
    parser = argparse.ArgumentParser(description="Processes .eml Files")
    parser.add_argument("file", type=Path, help="Path to the .eml file to analyze")
    parser.add_argument("--json", action="store_true", help="Print the results as JSON instead of the text report")

    args = parser.parse_args()

    if not args.file.is_file():
        parser.error(f"The file {args.file} wasn't found")

    if args.file.suffix.lower() != ".eml":
        print("Warning:", args.file, "does not have a .eml extension, results may not be accurate.", file=sys.stderr)

    try:
        data = extractor.extract(args.file)
    except OSError as error:
        parser.error(f"Could not read {args.file}: {error.strerror}")

    abuse_key = os.environ.get("PHISHHH_ABUSE_KEY")
    vt_key = os.environ.get("PHISHHH_VT_KEY")
    trusted = analyzer.trusted_jump(data["jumps"])

    findings = (
        analyzer.return_path_matches_from(data)
        + analyzer.reply_to_matches_from(data)
        + analyzer.multiple_from(data)
        + analyzer.auth_analyzer(data)
        + analyzer.analyze_links(data)
        + analyzer.analyze_attachments(data)
        + analyzer.analyze_jumps(data)
    )
    if vt_key:
        findings += enricher.enrich_vt(data, vt_key)
    else:
        findings.append(analyzer.finding("VTsha256", "INFO", "VirusTotal lookup skipped, set PHISHHH_VT_KEY to enable"))

    if abuse_key:
        if not trusted:
            findings.append(analyzer.finding("AbuseIP", "INFO", "AbuseIPDB lookup skipped, no ip found"))    
        else:
            ip = trusted["ip"][0]
            findings += enricher.enrich_abuse(ip, abuse_key)
    else:
        findings.append(analyzer.finding("AbuseIP", "INFO", "AbuseIPDB lookup skipped, set PHISHHH_ABUSE_KEY to enable"))

    if args.json:
        report.show_json(data, findings, args.file)
    else:
        report.show_report(data, findings,trusted)
        
if __name__ == "__main__":
    main()