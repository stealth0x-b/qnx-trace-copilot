"""Run this BEFORE anything leaves the PC (git push, zip, upload).

It scans every file of the project for personal data and secrets and stops with
exit code 1 if it finds any. Private words to look for (real name, e-mail, city,
PC user name...) go in a file called .private_words next to this project, one per
line. That file is in .gitignore and is never published.

    python scripts/check_before_publish.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", "workspace", ".venv"}
SKIP_FILES = {".private_words"}
PATTERNS = {
    "e-mail address": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "Windows home path": re.compile(r"(?i)[A-Z]:\\Users\\(?!<)[^\\\s]+"),
    "Unix home path": re.compile(r"/(?:home|Users)/(?!<)[A-Za-z0-9_.-]+"),
    "IP address (not VM/loopback)": re.compile(r"\b(?!10\.0\.2\.|127\.0\.0\.|0\.0\.0\.)(?:\d{1,3}\.){3}\d{1,3}\b"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "token": re.compile(r"\b(?:ghp|gho|github_pat|xox[bap]|AKIA)[A-Za-z0-9_-]{12,}"),
    "phone number": re.compile(r"\+\d{2}[\s-]?\d{3}[\s-]?\d{3,4}[\s-]?\d{3,4}"),
}
ALLOWED = {"noreply@github.com", "users.noreply.github.com", "someone.real@gmail.com"}


def main() -> int:
    words_file = ROOT / ".private_words"
    words = [w.strip() for w in words_file.read_text(encoding="utf-8").splitlines() if w.strip()] if words_file.exists() else []
    if not words:
        print("WARNING: .private_words is missing or empty - personal names are not being checked.")
    problems = 0
    for f in ROOT.rglob("*"):
        if not f.is_file() or f.name in SKIP_FILES or any(p in SKIP_DIRS for p in f.parts):
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        rel = f.relative_to(ROOT)
        for label, rx in PATTERNS.items():
            for m in rx.finditer(text):
                if any(a in m.group(0) or a in text[max(0, m.start()-30):m.end()+30] for a in ALLOWED):
                    continue
                if rel.parts[0] == "tests" or rel.name == "check_before_publish.py":
                    continue  # tests and this file contain fake samples on purpose
                print(f"STOP  {rel}: {label}: {m.group(0)[:40]}")
                problems += 1
        for w in words:
            if re.search(re.escape(w), text, re.I):
                print(f"STOP  {rel}: private word found: {w[:2]}***")
                problems += 1
    print("OK - nothing personal found." if not problems else f"{problems} problem(s): do NOT publish.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
