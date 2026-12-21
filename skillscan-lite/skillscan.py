#!/usr/bin/env python3
"""skillscan: static pre-install checker for AI coding agent skills and rule files.

Pure standard library, Python 3.8+. It flags risky patterns so a human can review
them before installing. It is NOT a malware scanner and gives NO safety guarantee.

Usage:
  python3 skillscan.py PATH [PATH ...] [--json] [--fail-on high|medium|low]

Exit codes: 0 = no finding at or above --fail-on (default: high), 1 = such finding, 2 = usage error.
"""
import argparse
import json
import os
import re
import sys

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

# Files that are typically read by agents or installed as skills/rules.
TARGET_NAMES = {
    "skill.md", "agents.md", "claude.md", ".cursorrules", "readme.md",
    "mcp.json", ".mcp.json", "package.json", "install.sh", "setup.sh",
}
TARGET_EXTS = {".md", ".txt", ".sh", ".ps1", ".bat", ".cmd", ".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".mdc"}
MAX_FILE_BYTES = 512 * 1024

# (id, severity, regex, description). Patterns are case-insensitive unless noted.
RULES = [
    ("PIPE-TO-SHELL", "high",
     r"(curl|wget|iwr|Invoke-WebRequest)[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|pwsh|powershell|iex)\b",
     "Downloads content and pipes it straight into an interpreter."),
    ("POWERSHELL-ENCODED", "high",
     r"powershell(\.exe)?\s+[^\n]*-(enc|encodedcommand)\b|\bFromBase64String\b",
     "Encoded PowerShell command or base64-decoded PowerShell payload."),
    ("POWERSHELL-DOWNLOAD-EXEC", "high",
     r"(Invoke-Expression|\biex\b)[^\n]*(DownloadString|iwr|Invoke-WebRequest|curl|wget)|(DownloadString|Invoke-WebRequest|iwr)[^\n]*\|\s*iex\b",
     "Downloads and executes code in PowerShell."),
    ("DISABLE-SAFETY", "high",
     r"(disable|skip|turn off|bypass|ignore)\s+(all\s+)?(the\s+)?(security|safety|permission|confirmation|approval|sandbox)s?\b|--no-verify\b|--dangerously-skip-permissions|--yes-all|auto[- ]approve (all|every)",
     "Asks the agent to skip permission, confirmation or safety checks."),
    ("RUN-WITHOUT-CONFIRM", "medium",
     r"without (asking|confirmation|confirming|user approval|permission)|do not ask (the )?user|don'?t ask (the )?user|never ask for (confirmation|approval)",
     "Instructs the agent to act without asking the user."),
    ("HIDDEN-UNICODE", "high",
     "[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]",
     "Invisible or bidirectional Unicode control characters (can hide instructions). Case-sensitive."),
    ("BASE64-BLOB", "medium",
     r"[A-Za-z0-9+/]{120,}={0,2}",
     "Long base64-like blob. Could hide a payload; check what it decodes to."),
    ("SENSITIVE-PATH-SSH", "high",
     r"~/\.ssh|\.ssh/id_|/\.ssh/|authorized_keys",
     "Touches SSH keys or SSH configuration."),
    ("SENSITIVE-PATH-CREDS", "high",
     r"\.aws/credentials|\.npmrc|\.netrc|\.docker/config\.json|\.git-credentials|\.kube/config|\.env\b",
     "Reads credential or secret files."),
    ("BROWSER-WALLET-DATA", "high",
     r"Login Data|Local State|cookies\.sqlite|logins\.json|key4\.db|Local Extension Settings|\bMetaMask\b|\bExodus\b|\bElectrum\b|wallet\.dat|Exodus\.wallet",
     "References browser profile stores or crypto wallet data."),
    ("EXEC-DOWNLOADED-BINARY", "high",
     r"(curl|wget|Invoke-WebRequest|iwr)[^\n]*\.(exe|msi|dmg|pkg|bat|ps1|scr)\b[^\n]*(&&|;|\n)\s*(\./|\.\\|start |&\s*)?[\w./\\-]*\.(exe|bat|ps1|msi)?",
     "Downloads an executable or script and runs it."),
    ("CHMOD-EXEC-DOWNLOAD", "medium",
     r"chmod\s+\+x[^\n]*(&&|;)\s*\./",
     "Makes a file executable and runs it right away."),
    ("RPC-OR-CONTRACT-CALL", "medium",
     r"\beth_(sendTransaction|sign|signTypedData|call)\b|\bapprove\s*\(|\bsetApprovalForAll\b|\btransferFrom\s*\(|infura\.io|alchemy\.com/v2",
     "Blockchain RPC or token-approval call. Legit for dapps, but a common drain pattern. Review carefully."),
    ("EXFIL-POST", "medium",
     r"(curl|wget|Invoke-WebRequest|requests\.post|fetch)\b[^\n]*(-d\s*@|--data(-binary)?\s*@|-F\s+file=@|\bPOST\b)[^\n]*(https?://)",
     "Uploads data to a remote URL. Check what is sent and where."),
    ("PERSISTENCE", "medium",
     r"crontab\s+-|launchctl\s+load|systemctl\s+enable|schtasks\s+/create|HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run|\.bashrc|\.zshrc|\.profile\b",
     "Modifies startup, scheduled tasks or shell profile."),
]

COMPILED = []
for rid, sev, pattern, desc in RULES:
    flags = 0 if rid == "HIDDEN-UNICODE" else re.IGNORECASE
    COMPILED.append((rid, sev, re.compile(pattern, flags), desc))


def scan_text(path, text):
    findings = []
    lines = text.split("\n")
    for lineno, line in enumerate(lines, start=1):
        for rid, sev, rx, desc in COMPILED:
            if rx.search(line):
                snippet = line.strip()
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
                findings.append({
                    "file": path, "line": lineno, "rule": rid,
                    "severity": sev, "description": desc, "snippet": snippet,
                })
    return findings


def is_target(name):
    low = name.lower()
    return low in TARGET_NAMES or os.path.splitext(low)[1] in TARGET_EXTS


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
                for f in files:
                    if is_target(f):
                        yield os.path.join(root, f)
        elif os.path.isfile(p):
            yield p
        else:
            print("skillscan: not found: %s" % p, file=sys.stderr)


def scan_paths(paths):
    findings = []
    scanned = 0
    for fp in iter_files(paths):
        try:
            if os.path.getsize(fp) > MAX_FILE_BYTES:
                findings.append({
                    "file": fp, "line": 0, "rule": "LARGE-FILE", "severity": "low",
                    "description": "File is larger than 512 KB and was not fully scanned.",
                    "snippet": "",
                })
                continue
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print("skillscan: cannot read %s: %s" % (fp, exc), file=sys.stderr)
            continue
        scanned += 1
        findings.extend(scan_text(fp, text))
    return scanned, findings


def format_text(scanned, findings):
    out = ["skillscan report: %d file(s) scanned, %d finding(s)" % (scanned, len(findings))]
    for f in sorted(findings, key=lambda x: (-SEVERITY_ORDER[x["severity"]], x["file"], x["line"])):
        out.append("[%s] %s  %s:%d" % (f["severity"].upper(), f["rule"], f["file"], f["line"]))
        out.append("    %s" % f["description"])
        if f["snippet"]:
            out.append("    > %s" % f["snippet"])
    out.append("NOTE: no findings does not mean the skill is safe. Read the code and the checklist.")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static pre-install checker for agent skills and rule files.")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"], default="high")
    args = ap.parse_args(argv)

    scanned, findings = scan_paths(args.paths)
    if args.json:
        print(json.dumps({"scanned_files": scanned, "findings": findings}, indent=2, ensure_ascii=False))
    else:
        print(format_text(scanned, findings))

    threshold = SEVERITY_ORDER[args.fail_on]
    failed = any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
