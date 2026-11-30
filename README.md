# Nuclei Scan & Alert
<img width="498" height="178" alt="image" src="https://github.com/user-attachments/assets/d4ab2315-f9b5-49bd-8930-cc81797ca3dc" />

A small command-line wrapper around [Nuclei](https://github.com/projectdiscovery/nuclei). It scans a list of targets, prints every finding, and sends one summary email when any finding is medium, high, or critical.

> **Legal notice:** only scan systems you own or have written permission to test.

## Features

- Interactive menu: type targets (1 to 7) or use an existing `.txt` file
- Runs Nuclei with severities `low, medium, high, critical` and JSONL output
- Prints template, name, severity, host, description, matched URL, extracted results, and curl command
- One summary email for all medium-or-higher findings (curl commands are not emailed)
- SMTP settings loaded from a `.env` file
- Logs to `logfile.txt` (overwritten each run)
- Handles a missing Nuclei binary, timeouts (1 hour), fatal Nuclei errors, bad input, and malformed JSON lines

## Requirements

- Python 3.8+ (standard library only, no `pip install` needed)
- [Nuclei](https://docs.projectdiscovery.io/tools/nuclei/install) installed and available in your `PATH`

Check Nuclei:

```bash
nuclei -version
```

Make sure your version supports `-jsonl`:

```bash
nuclei -h | grep -i jsonl
```

Update templates occasionally:

```bash
nuclei -update-templates
```

## Setup

1. Put these files in one folder: `scanner.py`, `.env.example`, `.gitignore`, `README.md`.
2. Create your `.env`:

   ```bash
   cp .env.example .env
   ```

3. Edit `.env`:

   ```
   SMTP_SERVER=smtp.yourprovider.com
   SMTP_PORT=587
   SMTP_USER=your_smtp_username
   SMTP_PASS=your_smtp_password
   ALERT_FROM=sender@example.com
   ALERT_TO=receiver@example.com
   ```

| Variable | Required | Default | Description |
|---|---|---|---|
| `SMTP_SERVER` | No | `sandbox.smtp.mailtrap.io` | SMTP host |
| `SMTP_PORT` | No | `2525` | SMTP port (STARTTLS is used) |
| `SMTP_USER` | Yes | none | SMTP username |
| `SMTP_PASS` | Yes | none | SMTP password |
| `ALERT_FROM` | Yes | none | Sender address |
| `ALERT_TO` | Yes | none | Recipient address |

`.env` rules:

- One `KEY=VALUE` per line
- Lines starting with `#` are ignored
- Quotes around values are optional
- Real environment variables take priority over `.env`
- The file is searched in the current directory first, then next to `scanner.py`

If any required variable is missing, the scan still runs and prints results, but the email is skipped with a message.

> **Mailtrap sandbox** captures emails in a test inbox and does not deliver to real addresses. For real delivery, use a real SMTP provider.

## Usage

```bash
python3 scanner.py
```

**Option 0: type targets**

```
0
Please give a number of targets you want to scan : 2
URL or hostname to scan: https://example.com
URL or hostname to scan: scanme.example.org
```

The targets are saved to `target.txt`.

**Option 1: use an existing file**

```
1
Name of file: my_targets.txt
```

The file must end in `.txt`, exist, and not be empty, with one URL or hostname per line:

```
https://example.com
scanme.example.org
192.0.2.10
```

## Output

- **Console:** every finding, plus a line for each medium-or-higher one
- **`res.json`:** raw Nuclei results (JSON Lines), deleted and recreated each run
- **`logfile.txt`:** run log
- **Email:** one message listing all medium-or-higher findings, only if any exist and SMTP is configured

Example email body:

```
2 vulnerabilities with severity medium or higher were found:

Alert: vulnerability: XSS, found on: http://a.com/x, with severity: high
Alert: vulnerability: RCE, found on: c.com, with severity: critical
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished (with or without findings) |
| 1 | Scan error (Nuclei missing, fatal error, timeout, non-zero exit) |
| 130 | Aborted with Ctrl+C or end of input |

## Troubleshooting

| Problem | Fix |
|---|---|
| `nuclei is not installed or not in PATH.` | Install Nuclei and reopen your terminal |
| `An error found: ...` | Read the message, then check `logfile.txt` |
| `Email not sent: set SMTP_USER, ...` | Fill in all required `.env` values |
| `Email failed: ...` | Check server, port, credentials, and network access |
| `No vulnerability found` | Nothing matched, or the scan produced no output file |
| Unknown flag error about `-jsonl` | Update Nuclei to a recent version |

## Security notes

- Never commit `.env`. The included `.gitignore` excludes it. Restrict it with `chmod 600 .env`.
- `res.json` can contain headers, tokens, and exploit details. Treat it as sensitive.
- Rotate any SMTP credentials that were ever pasted into code, chats, or tickets.

## Files

| File | Purpose |
|---|---|
| `scanner.py` | The program |
| `.env` | Your SMTP settings (create it, do not commit it) |
| `.env.example` | Template for `.env` |
| `.gitignore` | Keeps secrets and output files out of git |
| `target.txt` | Created by menu option 0 |
| `res.json` | Nuclei results |
| `logfile.txt` | Log file |# Nuclei-Automation
