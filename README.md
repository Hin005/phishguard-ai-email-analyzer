# PhishGuard AI Email Analyzer

PhishGuard AI is a defensive email-security project that analyzes suspicious `.eml` files, extracts phishing indicators, calculates an explainable risk score, and generates JSON plus HTML reports for analyst triage.

It is built as a GitHub/CV-ready blue-team project: practical, easy to run, covered by tests, and designed around real phishing investigation concepts such as SPF/DKIM/DMARC failures, brand impersonation, malicious links, shortened URLs, raw-IP URLs, risky attachments, and social-engineering language.

## Key Features

- Parse one `.eml` file or an entire directory of email samples.
- Extract URLs, domains, sender, Reply-To, authentication headers, body text, HTML text, and attachments.
- Detect SPF, DKIM, and DMARC failures from `Authentication-Results`.
- Match domains and URLs against a local threat-intelligence CSV.
- Detect lookalike brand domains such as `paypa1-security.com`.
- Detect URL shorteners, raw-IP links, non-HTTPS links, sender/Reply-To mismatch, and multiple external link domains.
- Detect risky attachment extensions such as `.iso`, `.exe`, `.js`, `.ps1`, `.lnk`, `.zip`, and more.
- Score each message with transparent, explainable signals.
- Generate machine-readable JSON and a standalone HTML dashboard.
- Include sample phishing and benign emails for demo use.
- Include unit tests and GitHub Actions CI.

## Screenshot / Report Preview

After running the demo command, open:

```text
examples/dashboard.html
```

The dashboard shows:

- Total emails analyzed.
- Malicious, suspicious, and review counts.
- Risk score per email.
- Triggered detection rules per sample.
- Top repeated phishing signals.

## Project Structure

```text
.
├── .github/workflows/ci.yml
├── data/
│   ├── emails/
│   │   ├── github_build_notice.eml
│   │   ├── microsoft_mfa_reset.eml
│   │   └── paypal_lookalike.eml
│   └── intel/
│       └── sample_indicators.csv
├── docs/
│   └── detection-methodology.md
├── examples/
│   ├── analysis.json
│   └── dashboard.html
├── src/phishguard/
│   ├── analyzer.py
│   ├── cli.py
│   ├── features.py
│   ├── intel.py
│   ├── models.py
│   ├── parser.py
│   └── report.py
├── tests/
│   ├── test_analyzer.py
│   └── test_features.py
├── LICENSE
├── pyproject.toml
└── README.md
```

## How It Works

PhishGuard AI follows a simple analyst pipeline:

1. Load email samples from `.eml` files.
2. Normalize headers, body content, HTML content, URLs, and attachment metadata.
3. Extract indicators such as sender domain, Reply-To domain, URL domains, raw IP links, shorteners, and risky files.
4. Apply explainable detection rules.
5. Add weighted risk signals to calculate a score from `0` to `100`.
6. Assign a verdict: `benign`, `needs_review`, `suspicious`, or `malicious`.
7. Export reports for humans and automation.

## Detection Rules

| Signal ID | Detection | Weight | What it catches |
| --- | --- | ---: | --- |
| `MAIL-001` | Email authentication failure | 25 | SPF, DKIM, or DMARC failure. |
| `MAIL-002` | Threat intelligence match | 35 | URL or domain listed in local intel CSV. |
| `MAIL-003` | Raw IP URL | 20 | Links such as `http://198.51.100.44/login`. |
| `MAIL-004` | URL shortener | 12 | Links from `bit.ly`, `tinyurl.com`, `t.co`, and similar services. |
| `MAIL-005` | Insecure HTTP link | 8 | Non-HTTPS links in message content. |
| `MAIL-006` | Reply-To mismatch | 18 | Reply-To domain differs from sender domain. |
| `MAIL-007` | Multiple external domains | 10 | Email links to several unrelated domains. |
| `MAIL-008` | Brand impersonation | 28 | Known brand mentioned with a lookalike sender/link domain. |
| `MAIL-009` | Social engineering language | 10 | Urgency, credential, account, payment, or verification language. |
| `MAIL-010` | Risky attachment type | 22 | Suspicious extensions such as `.iso`, `.exe`, `.js`, `.ps1`, `.lnk`. |

More details are in `docs/detection-methodology.md`.

## Verdict Thresholds

| Score | Verdict |
| ---: | --- |
| 0-24 | `benign` |
| 25-54 | `needs_review` |
| 55-79 | `suspicious` |
| 80-100 | `malicious` |

## Quick Start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Hin005/phishguard-ai-email-analyzer.git
cd phishguard-ai-email-analyzer
python -m pip install -e ".[dev]"
```

Run the included demo dataset:

```bash
python -m phishguard data/emails \
  --intel data/intel/sample_indicators.csv \
  --json examples/analysis.json \
  --html examples/dashboard.html
```

Windows PowerShell:

```powershell
python -m phishguard data\emails `
  --intel data\intel\sample_indicators.csv `
  --json examples\analysis.json `
  --html examples\dashboard.html
```

Expected output:

```text
Analyzed: data\emails
Emails: 3
[MALICIOUS   ] 100 - Microsoft MFA reset required
[MALICIOUS   ] 100 - Urgent: Verify your PayPal account password
[BENIGN      ]   0 - Build succeeded for sentinelguard-log-analyzer
```

## Analyze Your Own Email Samples

Analyze one email:

```bash
python -m phishguard samples/suspicious.eml --json report.json --html report.html
```

Analyze a folder:

```bash
python -m phishguard samples/ --intel data/intel/sample_indicators.csv --html report.html
```

Use the command in CI/security automation and fail when a malicious email is found:

```bash
python -m phishguard samples/ --fail-on-malicious
```

## Threat Intelligence CSV Format

The intel file is a CSV with these columns:

```csv
type,value,source,confidence,description
domain,paypa1-security.com,demo-feed,high,Lookalike PayPal credential harvesting domain
url,http://198.51.100.44/login,demo-feed,high,Raw IP credential collection page
```

Supported indicator types:

- `domain`
- `url`

## Example JSON Output

The JSON report includes the final verdict, score, extracted URLs, and explainable signals:

```json
{
  "email_count": 3,
  "verdict_counts": {
    "malicious": 2,
    "benign": 1
  },
  "analyses": [
    {
      "verdict": "malicious",
      "risk_score": 100,
      "subject": "Microsoft MFA reset required",
      "signals": [
        {
          "signal_id": "MAIL-003",
          "title": "URL uses raw IP address",
          "weight": 20
        }
      ]
    }
  ]
}
```

## Running Tests

```bash
python -m pytest -q
```

Current test coverage validates:

- Demo phishing samples are classified as malicious.
- Benign GitHub notification is classified as benign.
- Threat-intelligence matching works.
- Brand lookalike detection works.
- Raw IP URLs, shorteners, and risky attachments are detected.

## Why This Project Is Good for a CV

This project demonstrates:

- Email security and phishing triage knowledge.
- Python CLI development.
- Email parsing with standard-library MIME support.
- Threat-intelligence matching.
- URL/domain feature engineering.
- Explainable risk scoring.
- Analyst-friendly HTML reporting.
- Automated testing and GitHub Actions CI.

Suggested CV bullet:

```text
Built PhishGuard AI, a Python email-security analyzer that parses .eml files, extracts phishing indicators, detects brand impersonation, IOC matches, authentication failures, risky links, and suspicious attachments, then generates explainable JSON/HTML threat reports with CI-tested detection logic.
```

## Roadmap Ideas

- Add YARA-style rule files for email content.
- Add Sigma-like export for SIEM integration.
- Add mailbox ingestion from exported MBOX files.
- Add attachment hash extraction.
- Add URL redirect expansion in a sandboxed mode.
- Add charts for signal distribution and sender/domain risk.
- Add REST API mode for lab deployment.

## Ethical Use

PhishGuard AI is for defensive security education, phishing analysis, blue-team labs, and portfolio demonstration. It does not send phishing emails, collect credentials, exploit systems, or perform unauthorized access.
