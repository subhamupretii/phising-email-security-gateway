"""DNS Resolver & Sender Authentication Policy Engine (MX, SPF, DMARC).

Provides deterministic offline resolution via data/dns_zones.json for local
laboratory domains (@lab.local, @trusted-partner.local, @unverified-external.test)
while falling back to live dnspython DNS queries for external domains.
"""

from __future__ import annotations

import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import ipaddress
import json
from email.utils import parseaddr
from typing import Any, Optional

from shared.config import DNS_ZONES_PATH, RECEIVER_SMTP_PORT

try:
    import dns.resolver
    import dns.exception
    HAS_DNSPYTHON = True
except ImportError:
    dns = None  # type: ignore[assignment]
    HAS_DNSPYTHON = False

MX_MISSING_SMTP_ERROR = "550 5.1.2 Recipient domain has no valid DNS MX record"

DEFAULT_DNS_ZONES: dict[str, dict[str, Any]] = {
    "lab.local": {
        "mx": [{"priority": 10, "host": "127.0.0.1", "port": RECEIVER_SMTP_PORT}],
        "spf": "v=spf1 ip4:127.0.0.1 -all",
        "dmarc": "v=DMARC1; p=reject; rua=mailto:soc@lab.local",
    },
    "trusted-partner.local": {
        "mx": [{"priority": 10, "host": "127.0.0.1", "port": RECEIVER_SMTP_PORT}],
        "spf": "v=spf1 ip4:127.0.0.1 -all",
        "dmarc": "v=DMARC1; p=quarantine",
    },
    "unverified-external.test": {
        "mx": [],
        "spf": "v=spf1 -all",
        "dmarc": "v=DMARC1; p=reject",
    },
}


def ensure_dns_zones_file(zones_path: str = DNS_ZONES_PATH) -> str:
    """Create data/dns_zones.json with default lab zones if it does not exist."""
    parent = os.path.dirname(os.path.abspath(zones_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not os.path.exists(zones_path):
        with open(zones_path, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_DNS_ZONES, f, indent=2)
    return zones_path


# Auto-create on module load
try:
    ensure_dns_zones_file()
except Exception:
    pass


def load_dns_zones(zones_path: str = DNS_ZONES_PATH) -> dict[str, dict[str, Any]]:
    """Load local DNS zone definitions, auto-creating the file when missing."""
    ensure_dns_zones_file(zones_path)
    try:
        with open(zones_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            return {str(k).strip().lower(): v for k, v in raw.items() if isinstance(v, dict)}
    except Exception:
        pass
    return dict(DEFAULT_DNS_ZONES)


def extract_domain(email_address: str) -> str:
    """Extract and lowercase the domain portion of an email address."""
    _, parsed = parseaddr(email_address or "")
    candidate = (parsed or email_address or "").strip()
    if "<" in candidate and ">" in candidate:
        candidate = candidate.split("<", 1)[1].split(">", 1)[0].strip()
    if "@" not in candidate:
        return ""
    return candidate.rsplit("@", 1)[1].strip().lower()


def _normalize_client_ip(client_ip: str) -> str:
    """Normalize IPv6 loopback / empty client IPs to IPv4 loopback for lab consistency."""
    ip = (client_ip or "127.0.0.1").strip()
    if ip in ("::1", "::ffff:127.0.0.1", ""):
        return "127.0.0.1"
    return ip


def _is_local_or_test_domain(name: str) -> bool:
    """True for lab names that must never leave data/dns_zones.json."""
    domain = (name or "").strip().lower().rstrip(".")
    return domain.endswith(".local") or domain.endswith(".test")


def _missing_mx(domain: str, source: str) -> dict[str, Any]:
    return {
        "valid": False,
        "domain": domain,
        "host": None,
        "port": None,
        "mx_target": "NONE",
        "source": source,
        "records": [],
        "error": MX_MISSING_SMTP_ERROR,
    }


def _bounded_resolver():
    """dnspython resolver with a hard 2-second per-try and overall deadline."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 2.0
    return resolver


def _query_live_mx(domain: str) -> list[dict[str, Any]]:
    """Query live DNS MX records using dnspython.

    .local and .test names are never queried. Callers must check dns_zones.json first.
    """
    if not HAS_DNSPYTHON or not domain or _is_local_or_test_domain(domain):
        return []
    try:
        resolver = _bounded_resolver()
        answers = resolver.resolve(domain, "MX")
        records: list[dict[str, Any]] = []
        for rdata in answers:
            exchange = str(getattr(rdata, "exchange", "")).rstrip(".").strip()
            preference = int(getattr(rdata, "preference", 10))
            if exchange and exchange != ".":
                port = RECEIVER_SMTP_PORT if exchange in ("127.0.0.1", "localhost") else 25
                records.append({"priority": preference, "host": exchange, "port": port})
        records.sort(key=lambda r: r["priority"])
        return records
    except Exception:
        return []


def _query_live_txt(name: str, prefix: str) -> Optional[str]:
    """Query live DNS TXT records matching a prefix (e.g. 'v=spf1' or 'v=DMARC1').

    .local and .test names are never queried.
    """
    if not HAS_DNSPYTHON or not name or _is_local_or_test_domain(name):
        return None
    try:
        resolver = _bounded_resolver()
        answers = resolver.resolve(name, "TXT")
        prefix_lower = prefix.lower()
        for rdata in answers:
            strings = getattr(rdata, "strings", None)
            if strings:
                txt = "".join(
                    s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                    for s in strings
                )
            else:
                txt = str(rdata).strip('"')
            if txt.lower().startswith(prefix_lower):
                return txt
    except Exception:
        pass
    return None


def resolve_recipient_mx(
    recipient_email: str,
    zones_path: str = DNS_ZONES_PATH,
) -> dict[str, Any]:
    """Resolve recipient domain MX host & port from local zones or live DNS.

    Returns:
        Dict containing valid (bool), domain, host, port, mx_target, source, records, error.
    """
    domain = extract_domain(recipient_email)
    if not domain:
        return {
            "valid": False,
            "domain": "",
            "host": None,
            "port": None,
            "mx_target": "NONE",
            "source": "none",
            "records": [],
            "error": MX_MISSING_SMTP_ERROR,
        }

    zones = load_dns_zones(zones_path)
    if domain in zones:
        raw_mx = zones[domain].get("mx") or []
        valid_records = [
            {
                "priority": int(item.get("priority", 10)),
                "host": str(item.get("host", "")).strip(),
                "port": int(item.get("port", RECEIVER_SMTP_PORT)),
            }
            for item in raw_mx
            if isinstance(item, dict) and str(item.get("host", "")).strip()
        ]
        valid_records.sort(key=lambda r: r["priority"])
        if not valid_records:
            return _missing_mx(domain, "local_zone")
        best = valid_records[0]
        return {
            "valid": True,
            "domain": domain,
            "host": best["host"],
            "port": best["port"],
            "mx_target": f"{best['host']}:{best['port']}",
            "source": "local_zone",
            "records": valid_records,
            "error": None,
        }

    # .local / .test exist only in dns_zones.json — never block on public DNS.
    if _is_local_or_test_domain(domain):
        return _missing_mx(domain, "local_zone")

    # Live DNS fallback via dnspython (2s timeout and lifetime)
    live_records = _query_live_mx(domain)
    if not live_records:
        return _missing_mx(domain, "dns")

    best = live_records[0]
    return {
        "valid": True,
        "domain": domain,
        "host": best["host"],
        "port": best["port"],
        "mx_target": f"{best['host']}:{best['port']}",
        "source": "dns",
        "records": live_records,
        "error": None,
    }


def _evaluate_spf(spf_record: Optional[str], client_ip: str) -> str:
    """Evaluate an SPF TXT record against a sending client IP address."""
    if not spf_record or not spf_record.lower().strip().startswith("v=spf1"):
        return "NONE"

    norm_ip = _normalize_client_ip(client_ip)
    try:
        addr = ipaddress.ip_address(norm_ip)
    except ValueError:
        addr = ipaddress.ip_address("127.0.0.1")

    tokens = spf_record.strip().split()
    all_result = "NONE"

    for token in tokens[1:]:
        qual = "+"
        mech = token
        if token[0] in ("+", "-", "~", "?"):
            qual = token[0]
            mech = token[1:]
        mech_lower = mech.lower()

        if mech_lower.startswith("ip4:") or mech_lower.startswith("ip6:"):
            cidr = mech.split(":", 1)[1].strip()
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if addr.version == net.version and addr in net:
                    if qual == "-":
                        return "FAIL"
                    if qual == "~":
                        return "FAIL"
                    if qual == "?":
                        return "NONE"
                    return "PASS"
            except ValueError:
                continue
        elif mech_lower == "all":
            if qual in ("-", "~"):
                all_result = "FAIL"
            elif qual == "+":
                all_result = "PASS"
            else:
                all_result = "NONE"

    return all_result


def _evaluate_dmarc(dmarc_record: Optional[str], spf_status: str) -> str:
    """Evaluate DMARC policy given the SPF alignment outcome."""
    if not dmarc_record or not dmarc_record.lower().strip().startswith("v=dmarc1"):
        return "NONE"

    policy = "none"
    for part in dmarc_record.split(";"):
        kv = part.strip()
        if kv.lower().startswith("p="):
            policy = kv.split("=", 1)[1].strip().lower()
            break

    if spf_status == "PASS":
        return "PASS"

    if policy in ("reject", "quarantine"):
        return "FAIL"

    return "NONE"


def verify_sender_dns(
    sender_email: str,
    client_ip: str = "127.0.0.1",
    zones_path: str = DNS_ZONES_PATH,
) -> dict[str, Any]:
    """Evaluate sender domain MX, SPF, and DMARC authentication.

    Applies +25 heuristic penalty if SPF == 'FAIL' and +20 if DMARC == 'FAIL'.

    Returns:
        {
            "domain": str,
            "mx_status": "VALID" | "MISSING",
            "spf": "PASS" | "FAIL" | "NONE",
            "dmarc": "PASS" | "FAIL" | "NONE",
            "dns_penalty": int,
            "dns_reasons": list[str],
            "spf_record": str | None,
            "dmarc_record": str | None,
        }
    """
    domain = extract_domain(sender_email)
    if not domain:
        return {
            "domain": "",
            "mx_status": "MISSING",
            "spf": "NONE",
            "dmarc": "NONE",
            "dns_penalty": 0,
            "dns_reasons": [],
            "spf_record": None,
            "dmarc_record": None,
        }

    zones = load_dns_zones(zones_path)
    if domain in zones:
        zone = zones[domain]
        raw_mx = zone.get("mx") or []
        has_mx = any(isinstance(r, dict) and str(r.get("host", "")).strip() for r in raw_mx)
        mx_status = "VALID" if has_mx else "MISSING"
        spf_record = zone.get("spf")
        dmarc_record = zone.get("dmarc")
    elif _is_local_or_test_domain(domain):
        # Not present in dns_zones.json. Do not query live DNS for lab TLDs.
        mx_status = "MISSING"
        spf_record = None
        dmarc_record = None
    else:
        live_mx = _query_live_mx(domain)
        mx_status = "VALID" if live_mx else "MISSING"
        spf_record = _query_live_txt(domain, "v=spf1")
        dmarc_record = _query_live_txt(f"_dmarc.{domain}", "v=DMARC1")

    spf_status = _evaluate_spf(spf_record, client_ip)
    dmarc_status = _evaluate_dmarc(dmarc_record, spf_status)

    dns_penalty = 0
    dns_reasons: list[str] = []

    if spf_status == "FAIL":
        dns_penalty += 25
        dns_reasons.append(f"SPF authentication failed for sender domain ({domain}): +25.")

    if dmarc_status == "FAIL":
        dns_penalty += 20
        dns_reasons.append(f"DMARC policy failed for sender domain ({domain}): +20.")

    return {
        "domain": domain,
        "mx_status": mx_status,
        "spf": spf_status,
        "dmarc": dmarc_status,
        "dns_penalty": dns_penalty,
        "dns_reasons": dns_reasons,
        "spf_record": spf_record,
        "dmarc_record": dmarc_record,
    }
