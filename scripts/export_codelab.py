#!/usr/bin/env python3
"""Export codelab/CODELAB.md into the qnx/codelabs format (claat markdown).

  python3 scripts/export_codelab.py
  -> codelab/qnx-codelabs/markdown/<id>/<id>.md

Copy that folder into a fork of https://github.com/qnx/codelabs and open a
pull request. CODELAB.md stays the single source.
"""
import os
import re
import subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CID = "qnx-safety-supervisor-untrusted-ai"
SRC = os.path.join(ROOT, "codelab", "CODELAB.md")
OUT = os.path.join(ROOT, "codelab", "qnx-codelabs", "markdown", CID, CID + ".md")

# minutes per section, in order (overview first)
DURATIONS = [3, 8, 8, 10, 10, 8, 10, 15, 15, 3]

author = subprocess.run(["git", "log", "-1", "--format=%an"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
text = open(SRC).read()
title = re.match(r"# (?:Codelab: )?(.+)", text).group(1).strip()
body = text.split("\n", 1)[1]
intro, rest = body.split("\n## ", 1)

parts = []
for part in ("## " + rest).split("\n## "):
    part = part if part.startswith("## ") else "## " + part
    head, _, content = part.partition("\n")
    parts.append((re.sub(r"^## Module \d+: ", "## ", head), content.strip()))
# the first section ("What you will build and prove") belongs to the overview
sections = ["## Overview\n" + intro.strip() + "\n\n### " + parts[0][0][3:] + "\n\n" + parts[0][1]]
sections += [h + "\n" + c for h, c in parts[1:]]

out = [
    f"id: {CID}",
    f"title: {title}",
    "summary: Run a 1 kHz safety loop next to an untrusted AI process on QNX 8.0, break the drivers and the controller on purpose, contain 17 attacks with uids, abilities, a priority ceiling and a secure security policy, and prove it all with a kernel trace.",
    "categories: Security, Real-Time",
    "tags: advanced",
    "platforms: QEMU",
    f"published: {__import__('datetime').date.today().isoformat()}",   # set once, when first submitted
    "featured: false",
    "status: published",
    f"authors: {author}",
    "feedback_link: https://github.com/alexowoade/pulseguard-rt/issues",
    "",
    f"# {title}",
    "",
]
for i, sec in enumerate(sections):
    head, _, content = sec.partition("\n")
    d = DURATIONS[i] if i < len(DURATIONS) else 5
    out += [head, f"Duration: {d}:00", "", content, ""]
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as f:
    f.write("\n".join(out))
print(f"wrote {os.path.relpath(OUT, ROOT)} ({len(sections)} sections, {sum(DURATIONS[:len(sections)])} min)")
