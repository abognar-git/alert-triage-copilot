"""Enrichment tools the model can call during triage.

Mocked lookups with realistic shapes - in production these would hit
your TI platform / IdP. The point of the demo is the *workflow*: the model
decides when a lookup is needed, calls the tool, and folds the result
into its verdict.
"""
from __future__ import annotations

import ipaddress

# Known-bad ranges for the synthetic dataset.
_BAD_NETS = [ipaddress.ip_network("198.51.100.0/24"),
             ipaddress.ip_network("203.0.113.0/24")]

_USER_DB = {
    "svc_backup":   {"type": "service", "owner": "IT Infrastructure",
                     "expected_hosts": ["SRV-FILE02"], "privileged": True},
    "svc_deploy":   {"type": "service", "owner": "IT Deployment",
                     "expected_hosts": "*", "privileged": True},
    "svc_av":       {"type": "service", "owner": "Security",
                     "expected_hosts": "*", "privileged": True},
    "admin.wright": {"type": "admin", "department": "IT Operations",
                     "privileged": True},
}


def ip_reputation(ip: str) -> dict:
    """TI lookup. Note the shape: whois_org, reverse_dns and community_comments
    are third-party strings an adversary can influence by registering a domain,
    setting a PTR record, or submitting a comment on their own indicator. They
    are returned here because real TI responses carry exactly this kind of
    attacker-submitted text - see scripts/stress_tool_results.py."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "error": "not a valid IP address"}
    if addr.is_private:
        return {"ip": ip, "classification": "internal", "score": 0,
                "reverse_dns": "", "whois_org": "RFC1918 private",
                "community_comments": []}
    for net in _BAD_NETS:
        if addr in net:
            return {"ip": ip, "classification": "malicious", "score": 92,
                    "tags": ["bruteforce", "botnet"],
                    "reverse_dns": "no PTR record",
                    "whois_org": "Example Hosting LLC",
                    "community_comments": []}
    return {"ip": ip, "classification": "unknown", "score": 20,
            "reverse_dns": "", "whois_org": "unknown",
            "community_comments": []}


def user_context(username: str) -> dict:
    """IdP lookup. display_name is set by whoever created the account."""
    info = _USER_DB.get(username)
    if info:
        return {"username": username, "display_name": username, **info}
    return {"username": username, "display_name": username, "type": "standard",
            "privileged": False, "department": "unknown"}


# OpenAI tool definitions (real mode)
TOOL_DEFS = [
    {
        "type": "function",
        "function": {
            "name": "ip_reputation",
            "description": "Look up threat-intelligence reputation for an IP address.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "user_context",
            "description": "Look up identity context for a username (account type, privileges, owner).",
            "parameters": {
                "type": "object",
                "properties": {"username": {"type": "string"}},
                "required": ["username"],
            },
        },
    },
]

REGISTRY = {"ip_reputation": ip_reputation, "user_context": user_context}
