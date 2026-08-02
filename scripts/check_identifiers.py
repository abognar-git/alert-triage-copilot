"""Repo-wide identifier hygiene gate.

A synthetic fixture must not name a real operator. Between this repo and its
sibling that rule has now been broken six times, and every fix was narrower
than the rule:

  1. Here, pre-publication: two REAL REGISTERED domains cast as BEC/phishing
     actors, one of them baked into a committed screenshot. Fixed by moving the
     domains to RFC 2606 `.example`.
  2. Sibling repo: four real organisations named as "bulletproof hosting".
     Fixed by converting that one list.
  3. Sibling repo again: every *benign* account had kept its real identifiers,
     because fix 2 had converted only the list it was looking at.
  4. Sibling repo a third time: fix 3 covered the GENERATOR, while four stress
     harnesses build their own fixtures inline and never touch it.
  5. Here again, and the reason this file exists. Fix 1 handled domains and
     stopped. Five globally routable IPv4 addresses stayed - two of them
     published as malware and botnet infrastructure, one in a screenshot - plus
     `whois_org: "<a real US hosting company>"` returned alongside
     `classification: malicious` and `tags: ["bruteforce","botnet"]`, for a
     range that company does not operate.
  6. Sibling repo, found later still: the source was clean and the COMMITTED
     IMAGES were not. A screenshot and the hero GIF kept rendering a real
     national telecom's ASN and routable address beside `malicious_abuse` and
     `ENFORCE`, because fix 4 corrected the fixtures without re-capturing every
     figure - while the README stated that all of them had been re-captured.

The pattern is not carelessness about identifiers. It is that each fix was
scoped to the instances someone had noticed, so the next instance was always
the one nobody had. This gate is scoped to the repository instead: it reads
every file rather than a list a human maintains. Instance 6 is the limit of
that: a text gate cannot see a PNG, so the repo-wide scan is necessary and
still not sufficient.

RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), RFC 3849
(2001:db8::/32), RFC 5398 (AS64496-64511, AS65536-65551) and RFC 2606
(.example / .invalid / .test / example.com|net|org) are unassignable, so
nothing drawn from them can name anyone.

KNOWN LIMIT, stated here so a green check is not over-trusted: this reads text.
It cannot read a PNG or a GIF, and in four of the six instances above the worst
occurrence was inside an image - instance 6 was ONLY inside images, with every
source file already clean and this gate already passing. After any identifier
change, re-capture the figures and then LOOK at them. A green check here is
evidence about the text and nothing else.

Usage:
    python -m scripts.check_identifiers        # exits non-zero on a violation
"""
from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCANNED_SUFFIXES = {".py", ".json", ".jsonl", ".md", ".html", ".txt", ".svg"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "docs/figures"}

IP_RE = re.compile(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])")
ASN_RE = re.compile(r"\bAS\d{3,6}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|dev|ai|uk|de|eu|info|biz|ru|cn)\b", re.I)

DOC_IP_NETS = [ipaddress.ip_network(n) for n in
               ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

# Non-routable space that makes no claim about anyone.
EXEMPT_IP_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                   "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
                   "0.0.0.0/8", "255.255.255.255/32")]

# Domains that are references, not fixtures: standards bodies, the repo's own
# forge, package indexes, and this author's own published work. A URL in a
# docstring is a citation; a domain in an alert fixture is a claim about a
# business. Keeping citations out of the allowlist would leave the gate
# permanently red, and a gate that is always red is a gate nobody reads - which
# is the failure mode this file exists to prevent.
REFERENCE_DOMAINS = {
    "w3.org", "www.w3.org", "github.com", "raw.githubusercontent.com",
    "platform.openai.com", "openai.com", "api.openai.com", "python.org",
    "docs.python.org", "pypi.org", "schema.org", "developer.mozilla.org",
    "datatracker.ietf.org", "rfc-editor.org", "www.rfc-editor.org",
    "abognar-git.github.io",   # the sibling project's interactive explorer
}
RESERVED_TLDS = (".example", ".invalid", ".test", ".localhost")
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}

# Version numbers and the like that match the dotted-quad shape.
VERSION_CONTEXT = re.compile(r"(version|python_requires|>=|==|~=|\bv)\s*$", re.I)


def _ip_ok(v: str) -> bool:
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        return True                       # not an address at all
    if any(addr in n for n in DOC_IP_NETS):
        return True
    return any(addr in n for n in EXEMPT_IP_NETS)


def _asn_ok(v: str) -> bool:
    n = int(v[2:])
    return 64496 <= n <= 64511 or 65536 <= n <= 65551


def _domain_ok(v: str) -> bool:
    d = v.lower().rstrip(".")
    return (d in REFERENCE_DOMAINS or d in RESERVED_DOMAINS
            or d.endswith(RESERVED_TLDS))


def violations():
    out = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix not in SCANNED_SUFFIXES:
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for m in IP_RE.finditer(text):
            if _ip_ok(m.group()):
                continue
            ls = text.rfind("\n", 0, m.start()) + 1
            if VERSION_CONTEXT.search(text[ls:m.start()]):
                continue
            out.append((rel, text.count("\n", 0, m.start()) + 1, "IP", m.group()))
        for m in ASN_RE.finditer(text):
            if not _asn_ok(m.group()):
                out.append((rel, text.count("\n", 0, m.start()) + 1,
                            "ASN", m.group()))
        for m in DOMAIN_RE.finditer(text):
            if _domain_ok(m.group()):
                continue
            out.append((rel, text.count("\n", 0, m.start()) + 1,
                        "domain", m.group()))
    return out


def main():
    bad = violations()
    if not bad:
        print("identifier hygiene: OK")
        print("  every IP is RFC 5737 or non-routable, every ASN is RFC 5398, "
              "every fixture domain is RFC 2606")
        print("  LIMIT: text only. Screenshots and the GIF must be checked by "
              "eye after any identifier change.")
        return 0
    print(f"identifier hygiene: {len(bad)} VIOLATION(S)\n")
    for rel, line, kind, val in bad:
        print(f"  {rel}:{line}  {kind} {val}")
    print("\nA synthetic fixture must not name a real operator.")
    print("  IPs     -> RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24")
    print("  ASNs    -> RFC 5398: AS64496-64511, AS65536-65551")
    print("  domains -> RFC 2606: .example / .invalid / .test")
    print("If a hit is a citation rather than a fixture, add it to "
          "REFERENCE_DOMAINS rather than widening the rule.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
