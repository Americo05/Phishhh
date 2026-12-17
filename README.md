# Phishhh
Phishing triage tool for SOC analysts: parses .eml files, extracts indicators and flags phishing signals.

Phishhh automates the first checks an L1 analyst does by hand when a user reports a suspicious email. It reads the raw message, pulls out the headers, links and attachments that matter, and explains **what looks suspicious and why**, so the analyst can reach a verdict faster. The final call is always the analyst's: the tool gives the reasons, not the verdict.

> **Status:** v0.4. Header, link and attachment analysis, text or JSON output, and optional reputation lookups on VirusTotal and AbuseIPDB.

## Features

### Headers

| Check | What it looks at | Why it matters |
|---|---|---|
| **SPF / DKIM / DMARC** | Results recorded by the receiving mail server in `Authentication-Results` | `dmarc=fail` means the domain shown in `From` did not authenticate the email, the strongest single sign of spoofing |
| **Reply-To vs. From** | Domain of **every** `Reply-To` address compared with the domain of `From` | Replies going to a different domain is a classic phishing trick: the email looks like it comes from your bank, but answers go to the attacker. One foreign address is enough to flag it, even if a legitimate one is listed first |
| **More than one sender** | Number of addresses in `From` | Legitimate emails almost never have two senders. Attackers use it to confuse email clients and analysis tools, which may show or check only one of them |
| **Return-Path vs. From** | Domain of `Return-Path` compared with the domain of `From` | A mismatch can reveal the real sending domain. Treated as a weak signal, because newsletters and bulk mail services do this legitimately |
| **Mail route** | Every `Received` header, split into sending server, receiving server, IP and timestamp | Shows the path the email really took, as opposed to what the `From` claims |
| **Delivering server** | The first hop, from the top, where a server with a public IP handed the email to the receiving provider | This is the last hop written by a server you trust, so its IP is the most reliable clue about where the email really came from. Each hop in the route is labelled as internal, trusted or unverified |

### Links

Every link in the HTML body, and every URL written in the plain-text body, is checked. Phishhh never opens them: it only reads the email.

| Check | Example | Why it matters |
|---|---|---|
| **Misleading link text** | Text shows `www.mybank.com`, link goes to `login.mybank-secure.example` | The victim trusts the address they can see, not the one they will visit. `www.` and subdomains of the same site are not flagged |
| **IP address instead of a domain** | `http://198.51.100.7/login` | Legitimate emails almost never link to bare IPs. Ports and the `user@host` trick are handled, so `http://www.mybank.com@198.51.100.7/` is caught too |
| **Cloud storage** | `*.s3.amazonaws.com`, `*.blob.core.windows.net`, `*.r2.dev` | Free, quick to set up and hard to block, because the domain belongs to a trusted company |
| **URL shorteners** | `bit.ly`, `tinyurl.com`, `rb.gy` | Hide the real destination. A weak signal, since they are also used legitimately |
| **Link schemes** | `javascript:`, `data:`, `file:`, `ms-msdt:`, `tel:` | Some schemes run code, embed a whole page in the link or reach network files; contact schemes (`mailto:`, `tel:`) are reported for context. Links without a scheme and unknown schemes are reported too |

Each link records whether it came from the HTML or the plain-text body. A URL that appears in both is analysed once.

### Attachments

Attachments are read in memory only: they are never written to disk, opened or uploaded anywhere. Phishhh records each file's name, declared type, real type, size and **SHA-256 hash**.

| Check | Example | Why it matters |
|---|---|---|
| **Risky extension** | `.exe`, `.js`, `.lnk`, `.iso`, `.html`, `.docm` | Executables, scripts, shortcuts and disk images run code; HTML files are often fake login pages; macro-enabled Office files carry malicious code. Archives and older Office formats are reported as weak signals |
| **Double extension** | `invoice.pdf.exe` | Looks like a document, but Windows runs it as a program, and may even hide the last extension |
| **Content does not match the name** | `invoice.pdf` that is really an executable | The real type is read from the file's first bytes ("magic bytes"), not from the name or the email's declared type, which the attacker controls |

### Reputation enrichment (optional)

With an API key, Phishhh looks up what is already known about the email's indicators. Both services are optional and independent: each one runs only if its key is set.

| Service | What is looked up | What is sent |
|---|---|---|
| **VirusTotal** | Attachments with a risky name **or** a risky real type | Only the **SHA-256 hash** of each file, never the file itself. The same hash is never looked up twice |
| **AbuseIPDB** | The IP of the delivering server (see *Headers*) | Only the IP address |

Phishhh never uploads files or URLs: submissions to these services can be seen by other users, which would warn the attacker and could leak the victim's data.

**How results are rated:**

| VirusTotal result | Severity |
|---|---|
| 5 or more engines flag the file as malicious | `CRITICAL` |
| 1 to 4 malicious detections, or suspicious detections only | `WARNING` |
| No engine flagged the file | `OK` |
| Hash not known to VirusTotal | `UNKNOWN` |

| AbuseIPDB result | Severity |
|---|---|
| Abuse score 75 or higher | `WARNING` |
| Abuse score 26 to 74 | `LOW` |
| Abuse score 25 or lower | `OK` |
| The IP is a Tor exit node | `WARNING` |

The threshold of 5 detections avoids treating a single heuristic detection, a common false positive, as proof. AbuseIPDB results are never `CRITICAL`, because many emails are delivered by shared sending services (Mailgun, SendGrid…): a bad score says the IP has a poor reputation, not that this email is phishing. The evidence includes the ISP and usage type, so the analyst can see who owns the IP.

If a key is missing or rejected, the quota runs out, the service cannot be reached or it returns an unexpected answer, Phishhh reports it as `INFO` and carries on with the rest of the analysis.

### Severities

Every finding has a severity, a message explaining the problem, and the evidence behind it:

| Severity | Meaning |
|---|---|
| `CRITICAL` | Strong sign of phishing or spoofing |
| `WARNING` | Suspicious, worth a closer look |
| `LOW` | Weak signal, only meaningful together with others |
| `INFO` | Context, or a check that could not run (for example, a header is missing) |
| `UNKNOWN` | Result the tool does not recognise; check the original email |
| `OK` | Check passed |

The report starts with a summary count per severity and lists findings from most to least severe.

## Example

Running Phishhh, without API keys, on a fake phishing email that claims to come from `examplebank.com`:

```
$ phishhh samples/fake_phishing.eml
Summary - CRITICAL: 4 WARNING: 3 LOW: 4 INFO: 4 
Date: Mon, 30 Nov 2026 17:14:20 +0000
From: Example Bank Security <security@examplebank.com>
To: victim@example.org
Subject: Your account has been suspended
Return-path: bounce@cheap-hosting.example
Reply-to: support-desk@freemail.example
--Received Data--
1. Received at Mon, 30 Nov 2026 09:14:22 -0800 (PST)
(not recorded) (no ip) -> 2002:a05:6a20:9f4e:b0:1a2:3b4c:5d6e

2. Received at Mon, 30 Nov 2026 09:14:21 -0800 (PST)
vps-4821.cheap-hosting.example 198.51.100.77 -> mx.google.com

3. Received at Mon, 30 Nov 2026 09:10:00 -0800
mail.examplebank.com 192.0.2.10 -> relay.examplebank.com
-----------------
--Found attachments--
File 1: invoice.pdf.exe (64 bytes)
sha256: 40517a7274f989a4a9deb13160f0695772bfda13826b4e67a01140ef95432c5a
declared: application/pdf real: application/x-msdownload
---------------------
[CRITICAL] DMARC: fail The email failed authentication and may be spoofed
  mechanism: dmarc
  result: fail
[CRITICAL] Link text shows www.examplebank.com but points to login.examplebank-secure.example
  source: html
  href: https://login.examplebank-secure.example/verify
  text: www.examplebank.com
  scheme: https
  domain: login.examplebank-secure.example
[CRITICAL] Attachment has a risky extension: .exe
  filename: invoice.pdf.exe
  declared-type: application/pdf
  size: 64
  sha256: 40517a7274f989a4a9deb13160f0695772bfda13826b4e67a01140ef95432c5a
  real-extension: exe
  real-type: application/x-msdownload
[CRITICAL] The attachment contains a double extension
  filename: invoice.pdf.exe
  declared-type: application/pdf
  size: 64
  sha256: 40517a7274f989a4a9deb13160f0695772bfda13826b4e67a01140ef95432c5a
  real-extension: exe
  real-type: application/x-msdownload
[WARNING] From doesn't match Reply-To
  from-domain: examplebank.com
  reply-to-domains: ['freemail.example']
[WARNING] SPF: softfail The domain does not fully authorize this sender
  mechanism: spf
  result: softfail
[WARNING] Link points to a cloud storage service
  source: html
  href: fake-bucket-4821.s3.eu-west-1.amazonaws.com/verify.html
  text: Verify account
  scheme: 
  domain: fake-bucket-4821.s3.eu-west-1.amazonaws.com
[LOW] From doesn't match Return-Path. Weak signal: common in newsletters and bulk mail services
  from-domain: examplebank.com
  return-path-domain: cheap-hosting.example
[LOW] DKIM: none Weak signal; the domain may lack protection or had an error
  mechanism: dkim
  result: none
[LOW] Link has no scheme
  source: html
  href: fake-bucket-4821.s3.eu-west-1.amazonaws.com/verify.html
  text: Verify account
  scheme: 
  domain: fake-bucket-4821.s3.eu-west-1.amazonaws.com
[LOW] This link is shortened
  source: html
  href: https://bit.ly/3xAmPle
  text: Contact support
  scheme: https
  domain: bit.ly
[INFO] There are 0 clean links out of 3
  all-links: 3
  clean-links: 0
[INFO] Could not determine which server delivered the email
[INFO] VirusTotal lookup skipped, set PHISHHH_VT_KEY to enable
[INFO] AbuseIPDB lookup skipped, set PHISHHH_ABUSE_KEY to enable
```

Reading the route from the bottom up: the lowest `Received` header claims the email left the bank's own servers, but the header written by Gmail (`by mx.google.com`) shows it was actually delivered by a rented server at `cheap-hosting.example`. The bottom header was written by the sender and cannot be trusted; the one written by the receiving server can.

This sample uses IP addresses reserved for documentation (RFC 5737), which Phishhh does not treat as public, so here the delivering server is not identified. In a real email, hop 2 would be labelled `(trusted: delivered to your provider)`, the hops below it `(unverified)`, and its IP would be looked up on AbuseIPDB.

The links and the attachment tell the same story: the text the victim sees shows the bank's address, but the real destinations are a look-alike domain, a file in cloud storage and a shortened link; and the "PDF invoice" is an executable.

### With enrichment

With both API keys set, the reputation lookups are added to the findings. For example, an attachment containing the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) (a harmless file that antivirus engines detect on purpose), and an email delivered through a shared sending service (evidence shortened):

```
[CRITICAL] The File was checked and there were 65 malicious detections
  sha256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
  stats: {'malicious': 65, 'suspicious': 0, 'undetected': 2, 'harmless': 0, 'type-unsupported': 6, ...}
[OK] AbuseIPDB score is low: 12
  totalReports: 1
  ip: 204.220.184.1
  isp: Mailgun Technologies Inc.
  domain: mailgun.com
  usageType: Data Center/Web Hosting/Transit
  score: 12
  country: US
```

The second result shows why AbuseIPDB alone cannot clear an email: this IP delivered a real phishing email, but it belongs to a sending service shared by many customers, so its score stays low. The other checks have to do the work.

### JSON output

With `--json`, the same analysis is printed as one JSON document, ready to be stored or sent to a SIEM (excerpt):

```json
{
  "tool": "phishhh",
  "version": "0.4.0",
  "file": "samples/fake_phishing.eml",
  "analyzed_at": "2026-12-17T21:45:12.104312+00:00",
  "summary": {
    "CRITICAL": 4,
    "WARNING": 3,
    "LOW": 4,
    "INFO": 4,
    "UNKNOWN": 0,
    "OK": 0
  },
  "email": {
    "date": "Mon, 30 Nov 2026 17:14:20 +0000",
    "from": "Example Bank Security <security@examplebank.com>",
    "to": "victim@example.org",
    "subject": "Your account has been suspended",
    "return_path": "bounce@cheap-hosting.example",
    "reply_to": [
      "support-desk@freemail.example"
    ]
  },
  "hops": [ ... ],
  "links": [ ... ],
  "attachments": [
    {
      "filename": "invoice.pdf.exe",
      "declared_type": "application/pdf",
      "real_type": "application/x-msdownload",
      "real_extension": "exe",
      "size": 64,
      "sha256": "40517a7274f989a4a9deb13160f0695772bfda13826b4e67a01140ef95432c5a"
    }
  ],
  "findings": [
    {
      "check": "attachment",
      "severity": "CRITICAL",
      "message": "The attachment contains a double extension",
      "evidence": {
        "filename": "invoice.pdf.exe",
        "declared-type": "application/pdf",
        "size": 64,
        "sha256": "40517a7274f989a4a9deb13160f0695772bfda13826b4e67a01140ef95432c5a",
        "real-extension": "exe",
        "real-type": "application/x-msdownload"
      }
    },
    ...
  ]
}
```

> **Changed in 0.4:** `email.reply_to` is now a list, because the header can hold several addresses.

## Installation

Requires Python 3.8 or newer. Phishhh depends on BeautifulSoup, filetype and requests, which pip installs automatically.

Install it directly from GitHub, ideally inside a virtual environment:

```
pip install git+https://github.com/Americo05/Phishhh.git
```

Or clone the repository and install it in editable mode, for development:

```
git clone https://github.com/Americo05/Phishhh.git
cd Phishhh
python -m venv .venv
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # Linux / macOS
pip install -e .
```

### API keys (optional)

Both services have free accounts:

- **VirusTotal:** create an account at [virustotal.com](https://www.virustotal.com/) and copy the key from your profile, under *API key*.
- **AbuseIPDB:** create an account at [abuseipdb.com](https://www.abuseipdb.com/) and create a key in the *API* section of your account.

Phishhh reads the keys from two environment variables, `PHISHHH_VT_KEY` and `PHISHHH_ABUSE_KEY`. Never write a key in the code, in a file inside the repository or in a screenshot. If a key is exposed, revoke it and create a new one.

**Windows:** search the Start menu for *Edit environment variables for your account*, and under *User variables* add `PHISHHH_VT_KEY` and `PHISHHH_ABUSE_KEY` with your keys. Then close and reopen the terminal (and VS Code, if you use its terminal). Avoid typing the keys in PowerShell: everything typed there is saved in its history file.

**Linux / macOS**, for the current session only, without saving the key in the shell history:

```
read -rs PHISHHH_VT_KEY && export PHISHHH_VT_KEY
read -rs PHISHHH_ABUSE_KEY && export PHISHHH_ABUSE_KEY
```

To check that a key is set without showing it, print its length (it should not be 0):

```
echo ${#PHISHHH_VT_KEY}            # Linux / macOS
$env:PHISHHH_VT_KEY.Length         # Windows PowerShell
```

**Free plan limits:** the VirusTotal public API allows 4 lookups per minute and 500 per day, and its terms forbid commercial use; AbuseIPDB's free plan allows 1,000 checks per day. This is plenty for an analyst checking reported emails one by one, but not for running Phishhh on every email in a company.

## Usage

```
phishhh path/to/email.eml
```

Print the results as JSON instead of the text report:

```
phishhh path/to/email.eml --json
phishhh path/to/email.eml --json > result.json
```

Warnings and errors go to standard error, so a redirected JSON file always stays valid.

Show the help:

```
phishhh --help
```

**Getting a `.eml` file from Gmail:** open the email, click the three dots, choose **Show original**, then **Download original**.

Phishhh only reads the file as data. It never opens links and never executes attachments. Without API keys it sends nothing to the internet; with them, it sends only attachment hashes to VirusTotal and the delivering server's IP to AbuseIPDB. Even so, keep real phishing samples inside an isolated VM.

## How it works

The code is split into blocks with one job each:

| File | Role |
|---|---|
| `extractor.py` | **Organises** the email: parses headers, every sender and reply address, `Received` hops, authentication results, links from the HTML and plain-text bodies (destination, visible text, scheme and domain) and attachments (name, declared and real type, size, SHA-256) into a dictionary. Draws no conclusions. |
| `analyzer.py` | **Judges** the data: each check returns a list of findings in a common format (`check`, `severity`, `message`, `evidence`). Also finds the trusted delivery hop. |
| `enricher.py` | **Asks outside services** what they know: hash lookups on VirusTotal and IP lookups on AbuseIPDB, turning each answer, or each failure, into findings in the same format. |
| `indicators.py` | **Data** the checks rely on: cloud storage services, URL shorteners, scheme severities, risky and decoy file extensions. Kept apart from the code so the lists can grow without touching the checks. |
| `report.py` | **Presents** the results, as a text report (summary, headers, mail route, attachments and findings sorted by severity) or as JSON. |
| `main.py` | Reads the command line and the API keys, and connects the other blocks. |

**Which headers are trusted:** an attacker controls every header in the email they send, including fake `Received` and `Authentication-Results` headers. What they cannot control is what the receiving server writes, and receiving servers always add their headers **on top**. Phishhh therefore trusts only the first `Authentication-Results` header (the one added by your own mail provider), and in the mail route it walks down from the top until it finds the first hop that came from a public IP: the server that handed the email to your provider. Everything below that hop is unverified.

**Untrusted input never stops the analysis:** a malformed link, a missing header, a bogus character set, a link without a destination, an attachment without a name or an unexpected answer from an API is recorded and skipped, so one broken element cannot hide the rest of the email from the report.

## Known limitations

- **Same free provider, different people.** `alice@gmail.com` in `From` and `mallory@gmail.com` in `Reply-To` pass the domain comparison.
- **Trusted results depend on the file's origin.** Trusting the top `Authentication-Results` and `Received` headers only works if the `.eml` was exported directly from the mailbox that received it. A message forwarded to the SOC, or passed through another system, may have different headers on top.
- **IPv4 only** in the `Received` route. IPv6 hops show no IP, so an email delivered over IPv6 (common between large providers) has no identified delivering server and no AbuseIPDB lookup.
- **Duplicate `From` headers.** Several addresses in one `From` header are detected, but a second, separate `From:` header is not checked yet.
- **Some links are not analysed yet.** Buttons inside images or forms, and links inside attachments, are not checked.
- **Disguised IP addresses are not recognised.** Browsers accept forms such as `http://3325256711/` or hexadecimal notation, which do not look like IPs.
- **The service lists are never complete.** New storage services and shorteners appear all the time, and free hosting (`pages.dev`, `netlify.app`…) and tunnels (`ngrok-free.app`…) are not covered yet; the lists in `indicators.py` need regular updates.
- **Clean-looking domains are not judged.** A link to a newly registered domain with no visible trick passes the link checks; there is no domain or URL reputation lookup yet.
- **Link text detection is rule-based.** It recognises texts that look like addresses (a dot and a letters-only extension) and can miss unusual cases.
- **HTML parsing may differ from the email client's.** Malformed HTML can be read differently by Phishhh and by the client the victim uses.
- **Archives and attached emails are not opened.** A `.zip` or `.rar` is flagged as a weak signal, and an email attached to the email (`.eml` inside `.eml`) is listed as an attachment, but the files and links inside them are not checked.
- **Text-based files have no detectable real type.** HTML, JavaScript and other scripts have no "magic bytes", so they are only checked by their extension.
- **File name tricks.** Names padded with spaces before the real extension, or using invisible Unicode characters that reverse the text direction, are not fully detected yet.
- **Reputation is not a verdict.** No VirusTotal detections does not mean a file is safe: new or targeted malware often has none at first, and the result shown is from the file's last analysis, which can be old. A low AbuseIPDB score is common for shared sending services, even when they deliver phishing.
- **Free API limits.** With the free VirusTotal plan, an email with more than 4 risky attachments can hit the per-minute limit; the remaining lookups are skipped and reported. There is no local cache yet, so the same file is looked up again in every analysis.
- **No size limit.** The whole file is loaded into memory, so a very large file can exhaust it.
- **Untrusted text is printed to the terminal.** Values written by the attacker (such as the subject or link text) are printed as they are, including any terminal control characters.

## Roadmap

- [x] Install as a `phishhh` command
- [x] **Links:** misleading text, IPs, cloud storage, shorteners and schemes
- [x] Export findings as JSON (`--json`)
- [x] **Attachments:** hashes, risky and double extensions, real type vs. file name
- [x] URLs in the plain-text body
- [x] Trusted delivery hop from the `Received` chain
- [x] Several addresses in `From` and `Reply-To`
- [x] **Reputation enrichment:** VirusTotal (attachment hashes) and AbuseIPDB (delivering IP)
- [ ] Local cache of lookups, and an `--offline` mode
- [ ] Store API keys in a user config file (`--setup`)
- [ ] URL and domain reputation (urlscan.io, local phishing feeds)
- [ ] IPv6 in the `Received` route
- [ ] Short and full report modes
- [ ] Look inside archives and attached emails
- [ ] Defang URLs in the report (`hxxps://example[.]com`)
- [ ] `mailto:` links compared with the `From` domain
- [ ] Sender using a free email service with a company display name
- [ ] **Look-alike domains and names** (typosquatting, homoglyphs such as `KIarna` for `Klarna`)
- [ ] MITRE ATT&CK mapping (T1566 Phishing)
- [ ] Homelab integration: send findings to a SIEM (Wazuh or Elastic)

## Similar tools

- **[PhishTool](https://www.phishtool.com/)**: commercial phishing analysis platform, used in TryHackMe's SOC Level 1 path.
- **[EML Analyzer](https://github.com/ninoseki/eml_analyzer)**: open-source web app that analyses headers, bodies and attachments, with VirusTotal and urlscan.io integration.
- **[ThePhish](https://github.com/emalderson/ThePhish)**: open-source platform that automates the whole analysis using TheHive, Cortex and MISP.

Phishhh is a smaller, command-line tool focused on **explaining** each signal to the analyst, and on fitting into a homelab SOC pipeline.


## AI usage

This project was built as a learning exercise, with an AI assistant (Claude)
acting as a tutor: it explained concepts, suggested approaches and reviewed the
code. Some parts were written with the assistant's help and then adapted, and
the README was drafted with AI assistance. All design decisions and security
reasoning were discussed and validated before being included.

## License

[MIT](LICENSE). The URL shortener list is adapted from a third-party project; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).