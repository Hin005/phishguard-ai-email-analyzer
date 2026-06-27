# Detection Methodology

PhishGuard AI uses explainable heuristic scoring instead of a black-box model. Each signal contributes a clear weight to the final risk score, so an analyst can explain why a message was marked benign, needs review, suspicious, or malicious.

## Verdict Thresholds

| Score | Verdict |
| --- | --- |
| 0-24 | `benign` |
| 25-54 | `needs_review` |
| 55-79 | `suspicious` |
| 80-100 | `malicious` |

## Signals

| Signal ID | Title | Default Weight | Purpose |
| --- | --- | ---: | --- |
| `MAIL-001` | Email authentication failure | 25 | Detect SPF, DKIM, or DMARC failure in `Authentication-Results`. |
| `MAIL-002` | Threat intelligence indicator matched | 35 | Match known suspicious URL or domain indicators. |
| `MAIL-003` | URL uses raw IP address | 20 | Flag credential-harvesting links hosted directly on IP addresses. |
| `MAIL-004` | URL shortener detected | 12 | Flag shortened links that hide the final destination. |
| `MAIL-005` | Insecure HTTP link | 8 | Flag non-HTTPS links in email body content. |
| `MAIL-006` | Reply-To domain differs from sender | 18 | Flag reply redirection to a different domain. |
| `MAIL-007` | Multiple external link domains | 10 | Flag messages that link to several unrelated domains. |
| `MAIL-008` | Possible brand impersonation | 28 | Detect lookalike domains when a known brand appears in content. |
| `MAIL-009` | Social engineering language | 10 | Detect urgency, account-lock, payment, login, and password language. |
| `MAIL-010` | Risky attachment type | 22 | Flag attachment extensions commonly abused in phishing campaigns. |

## Design Notes

- The project is intentionally dependency-light so it is easy to run in labs, classrooms, and GitHub Actions.
- The scoring model is transparent and easy to tune.
- The parser supports one `.eml` file or a directory of `.eml` files.
- Reports are generated as JSON for automation and HTML for quick analyst review.

## Ethical Use

This project is for defensive email security training, phishing triage, and blue-team portfolio work. It does not send emails, harvest credentials, exploit systems, or perform unauthorized scanning.
