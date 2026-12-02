"""Master launcher for the Phishing Email Security Gateway platform (Windows).

This script starts the platform services in dependency order using ``subprocess.Popen``:

1. ``services/gateway/app.py``   - Threat gateway (SMTP server, port 1025)
2. ``services/dashboard/app.py`` - Flask audit dashboard (port 5000)
3. ``services/webmail/app.py``   - Unified webmail (UI port 8000, inbox SMTP port 1026)

The separate sender (8001) and receiver (8002) simulators are left in the tree for
their tests. They are not launched here because webmail owns the gateway's relay
port 1026.

It forwards ``KeyboardInterrupt`` (Ctrl+C) to shut down all child processes cleanly.

Usage::

    python -m pip install -r requirements.txt  # install deps
    python start_platform.py                    # launch all services

The script uses the current Python interpreter (``sys.executable``) with
``cwd=PROJECT_ROOT`` so the virtual-environment activation is respected.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TextIO

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Pre-initialize data directories & lab DNS zones
try:
    from services.gateway.dns_resolver import ensure_dns_zones_file
    ensure_dns_zones_file()
except Exception as e:
    print(f"[Platform] Warning: pre-init DNS zones check: {e}", flush=True)

# Define the services and their script entrypoints relative to PROJECT_ROOT
SERVICES = [
    ("Gateway", "services/gateway/app.py"),
    ("Dashboard", "services/dashboard/app.py"),
    ("Webmail", "services/webmail/app.py"),
]


def _pump_stream(
    name: str,
    pipe: TextIO | None,
    buffer: list[str],
    lock: threading.Lock,
    is_stderr: bool = False,
) -> None:
    """Stream lines from a subprocess pipe to console immediately and record them."""
    if pipe is None:
        return
    target = sys.stderr if is_stderr else sys.stdout
    prefix = f"[{name} STDERR]" if is_stderr else f"[{name}]"
    try:
        for line in iter(pipe.readline, ""):
            if not line:
                break
            clean = line.rstrip("\r\n")
            with lock:
                buffer.append(clean)
            print(f"{prefix} {clean}", file=target, flush=True)
    except Exception:
        pass


def launch_service(name: str, script_rel_path: str) -> dict:
    """Launch a service script via ``sys.executable`` with ``cwd=PROJECT_ROOT``."""
    script_path = PROJECT_ROOT / script_rel_path
    cmd = [sys.executable, str(script_path)]
    creationflags = 0
    if sys.platform.startswith("win"):
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

    env = {
        **os.environ,
        "PYTHONUNBUFFERED": "1",
        "PYTHONUTF8": "1",
        "PYTHONPATH": str(PROJECT_ROOT) + (
            os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""
        ),
    }

    print(f"Starting {name} ({sys.executable}): {' '.join(cmd)}", flush=True)
    proc = subprocess.Popen(
        cmd,
        cwd=PROJECT_ROOT,
        env=env,
        creationflags=creationflags,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    stdout_lines: list[str] = []
    stderr_lines: list[str] = []
    lock = threading.Lock()
    t_out = threading.Thread(
        target=_pump_stream, args=(name, proc.stdout, stdout_lines, lock, False), daemon=True
    )
    t_err = threading.Thread(
        target=_pump_stream, args=(name, proc.stderr, stderr_lines, lock, True), daemon=True
    )
    t_out.start()
    t_err.start()

    return {
        "name": name,
        "script": script_rel_path,
        "proc": proc,
        "stdout_lines": stdout_lines,
        "stderr_lines": stderr_lines,
        "lock": lock,
        "threads": (t_out, t_err),
    }


def _dump_gateway_error(entry: dict, reason: str) -> None:
    """Print captured gateway stdout/stderr diagnostics when port 1025 fails to open."""
    proc: subprocess.Popen = entry["proc"]
    for t in entry["threads"]:
        t.join(timeout=0.5)
    with entry["lock"]:
        err_lines = list(entry["stderr_lines"])
        out_lines = list(entry["stdout_lines"])

    print(f"[Platform] ERROR: {reason} (exit_code={proc.poll()})", file=sys.stderr, flush=True)
    if err_lines:
        print("[Platform] --- Gateway stderr ---", file=sys.stderr, flush=True)
        for line in err_lines:
            print(f"  {line}", file=sys.stderr, flush=True)
    if out_lines:
        print("[Platform] --- Gateway stdout ---", file=sys.stderr, flush=True)
        for line in out_lines:
            print(f"  {line}", file=sys.stderr, flush=True)
    if not err_lines and not out_lines:
        print("[Platform] (No output emitted by gateway process)", file=sys.stderr, flush=True)


def wait_for_port(
    host: str,
    port: int,
    entry: dict,
    timeout: float = 3.0,
    grace_timeout: float = 7.0,
    label: str = "Threat Gateway",
) -> bool:
    """Wait up to *timeout* seconds for *host*:*port* to accept connections.

    If the subprocess exits early or the port does not open within *timeout* seconds,
    prints the exact captured stdout/stderr output immediately. If the process is still
    alive past *timeout* (e.g. cold antivirus import scan), waits up to *grace_timeout*
    more seconds before aborting.
    """
    proc: subprocess.Popen = entry["proc"]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _dump_gateway_error(entry, f"{label} process terminated before opening {host}:{port}")
            return False
        try:
            with socket.create_connection((host, port), timeout=0.5):
                print(f"[Platform] {label} is up on {host}:{port}", flush=True)
                return True
        except OSError:
            time.sleep(0.1)

    _dump_gateway_error(entry, f"{label} did not open {host}:{port} within {timeout:.1f}s")
    if proc.poll() is not None or grace_timeout <= 0:
        return False

    print(
        f"[Platform] {label} process is still running; waiting up to {grace_timeout:.0f}s more...",
        file=sys.stderr,
        flush=True,
    )
    grace_deadline = time.monotonic() + grace_timeout
    while time.monotonic() < grace_deadline:
        if proc.poll() is not None:
            _dump_gateway_error(entry, f"{label} process exited with error")
            return False
        try:
            with socket.create_connection((host, port), timeout=0.5):
                print(f"[Platform] {label} is up on {host}:{port}", flush=True)
                return True
        except OSError:
            time.sleep(0.1)

    return False


def main() -> None:
    proc_list: list[dict] = []
    running = True

    def _handle_shutdown_signal(signum, frame) -> None:
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, _handle_shutdown_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_shutdown_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _handle_shutdown_signal)

    try:
        # --- Step 1: Start Gateway first and wait until port 1025 is live ---
        gw_name, gw_script = SERVICES[0]
        gw_entry = launch_service(gw_name, gw_script)
        proc_list.append(gw_entry)

        print("[Platform] Waiting up to 3s for Threat Gateway on 127.0.0.1:1025...", flush=True)
        gw_ready = wait_for_port("127.0.0.1", 1025, gw_entry, timeout=3.0, label="Threat Gateway")
        if not gw_ready:
            # Give a dead process no further chance; if still alive after diagnostic print, allow brief extra check?
            # If gateway exited, abort immediately. Even if hung past 3s, abort cleanly so error is visible.
            print("[Platform] Gateway failed to bind 127.0.0.1:1025 - aborting platform launch.", file=sys.stderr, flush=True)
            running = False

        # --- Step 2: Start Dashboard and Webmail once gateway is confirmed live ---
        if running:
            for name, script_rel in SERVICES[1:]:
                entry = launch_service(name, script_rel)
                proc_list.append(entry)

        # Monitoring loop - automatically restart Gateway if it exits unexpectedly after boot
        while running:
            for idx, entry in enumerate(proc_list):
                name = entry["name"]
                script_rel = entry["script"]
                proc: subprocess.Popen = entry["proc"]
                ret = proc.poll()
                if ret is not None:
                    print(f"[{name}] Process exited unexpectedly with code {ret}!", file=sys.stderr, flush=True)
                    if name == "Gateway":
                        print("[Gateway] Automatically restarting Threat Gateway in 1 second...", flush=True)
                        time.sleep(1)
                        new_entry = launch_service(name, script_rel)
                        proc_list[idx] = new_entry
                        wait_for_port("127.0.0.1", 1025, new_entry, timeout=3.0, label="Threat Gateway")
                    else:
                        print(f"[{name}] Critical service exited. Shutting down platform...", flush=True)
                        running = False
                        break
            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\nKeyboardInterrupt received - terminating services...", flush=True)
    finally:
        # Terminate all child processes gracefully
        for entry in proc_list:
            name = entry["name"]
            proc: subprocess.Popen = entry["proc"]
            if proc.poll() is None:
                try:
                    if sys.platform.startswith("win"):
                        proc.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                print(f"{name} stopped.", flush=True)


if __name__ == "__main__":
    main()
