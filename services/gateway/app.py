from __future__ import annotations

import os
import sys

# Ensure project root is on sys.path whether invoked via `python services/gateway/app.py` or `-m`
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import datetime
import hashlib
import json
import logging
import smtplib
import threading
import time
from email import policy
from email.parser import BytesParser
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError
from aiosmtpd.controller import Controller

from shared.config import (
    GATEWAY_PORT,
    RECEIVER_SMTP_PORT,
    EVIDENCE_DIR,
    DB_PATH,
    DASHBOARD_PORT,
    DNS_ZONES_PATH,
)
from shared.db import get_db, init_gateway_db
from services.gateway.heuristics import analyse_email
from services.gateway.dns_resolver import (
    MX_MISSING_SMTP_ERROR,
    ensure_dns_zones_file,
    resolve_recipient_mx,
    verify_sender_dns,
)

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [Gateway] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("GatewayService")


def _gateway_timing(phase: str, step: str) -> None:
    """Print a wall-clock mark so a step slower than 1s is visible in the terminal."""
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3]
    print(f"[Gateway Timing] {phase} {step} @ {stamp}", flush=True)

# Dashboard real-time notification URL — always 127.0.0.1 to skip IPv6 resolution
DASHBOARD_NOTIFY_URL = f"http://127.0.0.1:{DASHBOARD_PORT}/api/internal/notify"


def _notify_dashboard(payload: dict) -> None:
    """Fire-and-forget POST to the dashboard WebSocket relay endpoint.

    Runs in a daemon thread so the SMTP handler is NEVER blocked waiting for
    the dashboard (which may be slow or offline). Timeout capped at 2 s.
    """
    def _send() -> None:
        try:
            data = json.dumps(payload).encode("utf-8")
            req = Request(
                DASHBOARD_NOTIFY_URL,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urlopen(req, timeout=2)
        except Exception:
            # Dashboard offline / unreachable — non-critical, keep processing
            pass

    t = threading.Thread(target=_send, daemon=True)
    t.start()


class ThreatGatewayHandler:
    """aiosmtpd asynchronous handler for inspecting inbound SMTP traffic."""

    def __init__(
        self,
        upstream_host: str = "127.0.0.1",
        upstream_port: int = RECEIVER_SMTP_PORT,
        evidence_dir: str = EVIDENCE_DIR,
        db_path: str = DB_PATH,
        zones_path: str = DNS_ZONES_PATH,
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.evidence_dir = evidence_dir
        self.db_path = db_path
        self.zones_path = zones_path
        os.makedirs(self.evidence_dir, exist_ok=True)
        ensure_dns_zones_file(self.zones_path)

    async def handle_DATA(self, server, session, envelope) -> str:
        """Inspect inbound email payload, verify DNS/SPF/DMARC/MX, persist evidence, and relay or reject."""
        try:
            sender = envelope.mail_from or ""
            rcpt_list = list(envelope.rcpt_tos or [])
            recipients = ", ".join(rcpt_list)
            client_ip = "127.0.0.1"
            if session is not None and getattr(session, "peer", None):
                try:
                    client_ip = str(session.peer[0])
                except Exception:
                    client_ip = "127.0.0.1"

            content_bytes = envelope.content
            if isinstance(content_bytes, str):
                content_bytes = content_bytes.encode("utf-8")
            else:
                content_bytes = bytes(content_bytes)

            # 1. Forensic Hash & Timezone-Aware UTC Timestamp (before DNS/ML/heuristic parsing)
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            timestamp = now_utc.isoformat()
            sha256_hash = hashlib.sha256(content_bytes).hexdigest()

            # 2. Store raw .eml payload in EVIDENCE_DIR for all verdicts/rejections
            _gateway_timing("before", "Forensic .eml save")
            eml_filename = f"{now_utc.strftime('%Y%m%d_%H%M%S')}_{sha256_hash[:12]}.eml"
            eml_path = os.path.join(self.evidence_dir, eml_filename)
            os.makedirs(os.path.dirname(eml_path), exist_ok=True)
            with open(eml_path, "wb") as f:
                f.write(content_bytes)

            # Also mirror to data/evidence if the data directory exists
            base_project_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            data_evidence_dir = os.path.join(base_project_dir, "data", "evidence")
            if os.path.exists(os.path.join(base_project_dir, "data")):
                try:
                    os.makedirs(data_evidence_dir, exist_ok=True)
                    data_eml_path = os.path.join(data_evidence_dir, eml_filename)
                    if not os.path.exists(data_eml_path):
                        with open(data_eml_path, "wb") as f_data:
                            f_data.write(content_bytes)
                except Exception:
                    pass
            _gateway_timing("after", "Forensic .eml save")

            # 3a. Resolve recipient MX records
            _gateway_timing("before", "DNS check")
            mx_results = [resolve_recipient_mx(rcpt, zones_path=self.zones_path) for rcpt in rcpt_list]
            mx_valid = bool(mx_results) and all(res["valid"] for res in mx_results)
            primary_mx = mx_results[0] if mx_results else {
                "valid": False, "host": None, "port": None, "mx_target": "NONE"
            }
            mx_target = primary_mx.get("mx_target") or "NONE"

            # 3b. Verify sender DNS (SPF, DMARC, MX)
            dns_info = verify_sender_dns(sender, client_ip=client_ip, zones_path=self.zones_path)
            spf_status = dns_info.get("spf", "NONE")
            dmarc_status = dns_info.get("dmarc", "NONE")
            dns_penalty = int(dns_info.get("dns_penalty", 0))
            _gateway_timing("after", "DNS check")

            # 3c. Threat Assessment: ML (40%) + Heuristic (60%, including DNS penalty)
            _gateway_timing("before", "ML + Heuristic scoring")
            verdict = analyse_email(content_bytes)
            heuristic_raw = int(verdict.get("score", 0))
            ai_score = int(verdict.get("ai_score", 0))
            heuristic_with_dns = min(heuristic_raw + dns_penalty, 100)
            threat_score = min(int(round((ai_score * 0.40) + (heuristic_with_dns * 0.60))), 100)
            subject = verdict.get("subject") or "(No Subject)"
            _gateway_timing("after", "ML + Heuristic scoring")

            if not mx_valid:
                decision = "BLOCK"
            elif threat_score >= 70:
                decision = "BLOCK"
            elif threat_score >= 35:
                decision = "QUARANTINE"
            else:
                decision = "ALLOW"
            verdict_str = decision

            # Collect clear, human-readable detection reasons
            reasons: list[str] = []
            if not mx_valid:
                reasons.append("Recipient domain has no valid DNS MX record")
            if ai_score >= 50:
                reasons.append(f"Phishing urgency language detected (ML Confidence: {ai_score}%)")
            for r in verdict.get("reasons", []):
                if r and r != "No threat indicators or suspicious patterns detected.":
                    reasons.append(r)
            for dr in dns_info.get("dns_reasons", []):
                if dr:
                    reasons.append(dr)
            if not reasons:
                reasons.append("No threat indicators or suspicious patterns detected.")

            reasons_json = json.dumps(reasons)

            # 4. Write Audit Record to SQLite Database (5s lock wait; WAL via get_db)
            _gateway_timing("before", "SQLite insert")
            with get_db(self.db_path, timeout=5.0) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO messages (
                        timestamp, sender, recipient, subject, score, decision, sha256_hash, eml_path,
                        ai_score, threat_score, verdict, reasons, spf_status, dmarc_status, mx_target
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        sender,
                        recipients,
                        subject,
                        float(threat_score),
                        decision,
                        sha256_hash,
                        eml_path,
                        ai_score,
                        threat_score,
                        verdict_str,
                        reasons_json,
                        spf_status,
                        dmarc_status,
                        mx_target,
                    ),
                )
                msg_id = cursor.lastrowid
            _gateway_timing("after", "SQLite insert")

            # 4b. Real-Time Push: Notify dashboard via WebSocket relay
            _notify_dashboard({
                "id": msg_id,
                "timestamp": timestamp,
                "sender": sender,
                "recipient": recipients,
                "subject": subject,
                "score": threat_score,
                "decision": decision,
                "sha256_hash": sha256_hash,
                "ai_score": ai_score,
                "threat_score": threat_score,
                "verdict": verdict_str,
                "reasons": reasons,
                "spf_status": spf_status,
                "dmarc_status": dmarc_status,
                "mx_target": mx_target,
            })

            logger.info(
                "[MSG #%s] From: %s | To: %s | MX: %s | SPF: %s | DMARC: %s | Score: %s/100 | Verdict: %s",
                msg_id,
                sender,
                recipients,
                mx_target,
                spf_status,
                dmarc_status,
                threat_score,
                decision,
            )

            # 5. Enforcement & SMTP Response
            if not mx_valid:
                logger.warning("[!] [MSG #%s] Rejected at ingress: %s", msg_id, MX_MISSING_SMTP_ERROR)
                return MX_MISSING_SMTP_ERROR

            if decision == "BLOCK":
                logger.info("[!] [MSG #%s] Blocked by Security Gateway (Score: %s/100).", msg_id, threat_score)
                return f"550 5.7.1 Message blocked by Security Gateway (Score: {threat_score}/100). Reasons: {'; '.join(reasons)}"

            # Forward ALLOW and QUARANTINE messages to resolved MX host/port (e.g. 127.0.0.1:1026).
            # A 3s SMTP timeout plus a broad except keeps a dead port 1026 from hanging handle_DATA.
            _gateway_timing("before", "Relay to 1026")
            try:
                try:
                    parsed_relay = BytesParser(policy=policy.default).parsebytes(content_bytes)
                    parsed_relay["X-Phishing-Verdict"] = verdict_str
                    parsed_relay["X-Threat-Score"] = str(threat_score)
                    parsed_relay["X-AI-Score"] = str(ai_score)
                    parsed_relay["X-SPF-Status"] = spf_status
                    parsed_relay["X-DMARC-Status"] = dmarc_status
                    relay_bytes = parsed_relay.as_bytes()
                except Exception:
                    relay_bytes = content_bytes

                # Group recipients by their resolved MX target
                mx_groups: dict[tuple[str, int], list[str]] = {}
                for rcpt, mx_res in zip(rcpt_list, mx_results):
                    mx_host = mx_res.get("host") or self.upstream_host
                    mx_port = int(mx_res.get("port") or self.upstream_port)
                    mx_groups.setdefault((mx_host, mx_port), []).append(rcpt)

                for (mx_host, mx_port), group_rcpts in mx_groups.items():
                    try:
                        with smtplib.SMTP(mx_host, mx_port, timeout=3) as relay:
                            relay.sendmail(sender, group_rcpts, relay_bytes)
                        logger.info(
                            "[->] [MSG #%s] Relayed (%s) upstream to %s:%s",
                            msg_id, decision, mx_host, mx_port,
                        )
                    except Exception as e:
                        logger.warning(
                            "[*] [MSG #%s] Upstream relay %s:%s offline/unreachable: %s. Logged safely.",
                            msg_id,
                            mx_host,
                            mx_port,
                            e,
                        )
            except Exception as e:
                logger.warning(
                    "[*] [MSG #%s] Upstream relay (%s) offline/unreachable: %s. Logged safely.",
                    msg_id,
                    mx_target,
                    e,
                )
            _gateway_timing("after", "Relay to 1026")

            return "250 Message accepted for delivery"
        except Exception as exc:
            logger.exception("Unexpected error processing email in handle_DATA: %s", exc)
            return "451 4.3.0 Internal security gateway processing error"


def create_gateway_controller(
    host: str = "127.0.0.1",
    port: int = GATEWAY_PORT,
    upstream_host: str = "127.0.0.1",
    upstream_port: int = RECEIVER_SMTP_PORT,
    evidence_dir: str = EVIDENCE_DIR,
    db_path: str = DB_PATH,
    zones_path: str = DNS_ZONES_PATH,
) -> Controller:
    """Instantiate and configure the aiosmtpd Controller."""
    init_gateway_db(db_path=db_path)
    ensure_dns_zones_file(zones_path)
    handler = ThreatGatewayHandler(
        upstream_host=upstream_host,
        upstream_port=upstream_port,
        evidence_dir=evidence_dir,
        db_path=db_path,
        zones_path=zones_path,
    )
    return Controller(handler, hostname=host, port=port)


def run_gateway(
    host: Optional[str] = None,
    port: Optional[int] = None,
    upstream_host: str = "127.0.0.1",
    upstream_port: int = RECEIVER_SMTP_PORT,
) -> None:
    """Run the Email Security Gateway service continuously."""
    bind_host = host or os.getenv("GATEWAY_HOST", "127.0.0.1")
    bind_port = port or int(os.getenv("GATEWAY_PORT", GATEWAY_PORT))

    ensure_dns_zones_file()
    try:
        controller = create_gateway_controller(
            host=bind_host,
            port=bind_port,
            upstream_host=upstream_host,
            upstream_port=upstream_port,
        )
        controller.start()
    except OSError as exc:
        logger.error(
            "FATAL: Cannot bind gateway SMTP server on %s:%s - %s. "
            "Is another process already using port %s?",
            bind_host, bind_port, exc, bind_port,
        )
        raise SystemExit(1) from exc

    print(
        f"Gateway listening on {bind_host}:{bind_port} "
        f"(relay -> {upstream_host}:{upstream_port})",
        flush=True,
    )
    logger.info(
        "Threat Gateway active on %s:%s (Relaying ALLOW to %s:%s)...",
        bind_host, bind_port, upstream_host, upstream_port,
    )

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Stopping Threat Gateway service...")
    finally:
        controller.stop()


if __name__ == "__main__":
    run_gateway()
