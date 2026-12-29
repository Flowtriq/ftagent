#!/usr/bin/env python3
from __future__ import annotations
"""
Flowtriq DDoS Detection Agent
Monitors network traffic on Linux servers and reports to the Flowtriq API.
"""

import argparse
import collections
import heapq
import json
import logging
import math
import os
import queue
import re
import signal
import shlex
import shutil
import struct
import sys
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.9.67"
CONFIG_PATH = "/etc/ftagent/config.json"
DEFAULT_CONFIG = {
    "api_key": "",
    "node_uuid": "",  # Required — copy from Flowtriq dashboard → Nodes
    "api_base": "https://flowtriq.com/api/v1",
    "interface": "auto",
    "pcap_enabled": True,
    "pcap_mode": "tcpdump",  # "tcpdump" (recommended, near-zero CPU) or "scapy" (per-packet Python analysis — high CPU on busy servers)
    "pcap_dir": "/var/lib/ftagent/pcaps",
    "log_file": "/var/log/ftagent.log",
    "log_level": "INFO",
    "baseline_window": 300,
    "health_port": 9100,
    "auto_update": True,
    # Flow protocol collector (sFlow/NetFlow/IPFIX)
    "flow_enabled": False,
    "flow_protocol": "auto",  # "auto", "sflow", "netflow_v5", "netflow_v9", "ipfix"
    "flow_port": 0,           # 0 = use protocol default (6343/2055/4739)
    "flow_bind": "0.0.0.0",
    "flow_sample_rate": 0,    # Override sample rate (0 = use what's in the packets)
    "flow_source_ips": [],    # Allowed source IPs (empty = accept all)
    # GRE encapsulation deduplication (Feature 1)
    # "auto"     = detect GRE interface automatically on startup; enable if found
    # "enabled"  = always strip GRE headers before counting stats
    # "disabled" = never strip (use for bare-metal interfaces, not GRE tunnels)
    "gre_mode": "auto",
    "gre_max_depth": 3,       # max nested GRE layers to strip (handles double/triple GRE)
    # Hypervisor mode — per-VM/per-IP differentiation (Feature 2)
    # When True + GRE mode active, tracks inner dst IP per customer VM
    "hypervisor_mode": False,
    "vm_labels": {},          # {"10.0.0.5": "Customer A", "10.0.0.6": "Customer B"}
    # Mirror/SPAN mode — monitor an entire network segment from a SPAN port
    # Instead of monitoring this server's own traffic, capture mirrored packets
    # and run per-destination-IP detection across an entire network segment.
    "mirror_mode": False,
    "mirror_interface": "",        # NIC connected to SPAN/mirror port (required when mirror_mode=True)
    "mirror_subnets": [],          # Only monitor these destination CIDRs ["10.0.0.0/24"]
    "mirror_ip_labels": {},        # {"10.0.0.5": "Web Server", "10.0.0.6": "DB Server"}
    "mirror_capture_mode": "af_packet",  # "af_packet" (Linux, high perf) or "tcpdump" (fallback)
    # Velocity detection — triggers on rapid PPS ramp-up even before absolute
    # threshold is crossed.  Opt-in because bursty workloads can false-positive.
    "velocity_detection": False,
    # Agones GameServer integration — label attacked pods via SDK sidecar
    "agones_sidecar": False,
    "agones_sidecar_port": 59358,      # Agones SDK HTTP port (default 59358)
    "pcap_lazy": False,  # Only capture PCAP during attacks (saves disk/CPU)
}

# Flow collector (built-in, no extra deps)
from ftagent.flow_collector import FlowCollector

# Optional dependency imports
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    from scapy.all import IP, TCP, UDP, ICMP, DNS, Raw, PcapWriter, sniff, GRE
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init()
    COLOR = True
except ImportError:
    COLOR = False


# ---------------------------------------------------------------------------
# Update Checker
# ---------------------------------------------------------------------------

def check_for_updates(force: bool = False, interactive: bool = True) -> None:
    """Check GitHub releases for a newer agent version. Optionally prompt to upgrade."""
    import urllib.request
    import json as _json

    # Throttle: only check once per day unless forced
    # Use /var/lib/ftagent if available (systemd StateDirectory), fall back to home
    _state_dir = "/var/lib/ftagent" if os.path.isdir("/var/lib/ftagent") else os.path.expanduser("~")
    state_file = os.path.join(_state_dir, ".ftagent_update_check")
    if not force:
        try:
            mtime = os.path.getmtime(state_file)
            if time.time() - mtime < 86400:
                return
        except OSError:
            pass

    try:
        # Try GitHub releases first, fall back to tags
        latest = None
        for api_url in [
            "https://api.github.com/repos/Flowtriq/ftagent/releases/latest",
            "https://api.github.com/repos/Flowtriq/ftagent/tags?per_page=1",
        ]:
            try:
                req = urllib.request.Request(api_url, headers={"User-Agent": f"ftagent/{VERSION}"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = _json.loads(resp.read().decode())
                if isinstance(data, list) and data:
                    latest = data[0].get("name", "").lstrip("v")
                elif isinstance(data, dict):
                    latest = data.get("tag_name", "").lstrip("v")
                if latest:
                    break
            except Exception:
                continue

        if not latest:
            return

        # Record check time
        Path(state_file).touch()

        def _ver(v):
            try:
                return tuple(int(x) for x in v.split("."))
            except (ValueError, AttributeError):
                return (0,)

        if _ver(latest) <= _ver(VERSION):
            return  # Up to date

        msg = f"A newer version of ftagent is available: v{latest} (you have v{VERSION})"

        if not interactive:
            # Running as daemon: just log it
            try:
                logger.warning("%s. Run: pip install --upgrade ftagent", msg)
            except Exception:
                print(f"  {msg}")
                print("  Run: pip install --upgrade ftagent")
            return

        # Interactive: prompt to upgrade
        print(f"\n  {msg}")
        print(f"  Release: https://github.com/Flowtriq/ftagent/releases/tag/v{latest}\n")

        try:
            answer = input("  Would you like to update now? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if answer not in ("y", "yes"):
            return

        _do_pip_upgrade()

    except Exception as exc:
        if interactive:
            print(f"  Update check failed: {exc}")
        # Never let update check break the agent


def _verify_installed_version(expected_version: str) -> bool:
    """Verify the installed ftagent version matches what we expected from PyPI."""
    try:
        import importlib.metadata
        # Force re-read by clearing any cached data
        installed = importlib.metadata.version("ftagent")
        if installed == expected_version:
            return True
        logger.warning(
            "Update verification: expected version %s but got %s",
            expected_version, installed)
        return False
    except Exception as exc:
        logger.warning("Update verification: cannot read installed version: %s", exc)
        return False


def _verify_module_imports() -> bool:
    """Sanity-check that the new ftagent module loads without errors."""
    import subprocess as _sp
    result = _sp.run(
        [sys.executable, "-c", "import ftagent.agent; print('ok')"],
        capture_output=True, text=True, timeout=30,
    )
    return result.returncode == 0 and "ok" in result.stdout


def _pip_install_version(version: str, break_system: bool = False) -> bool:
    """Install a specific ftagent version. Returns True on success."""
    import subprocess as _sp
    pip_cmd = [sys.executable, "-m", "pip", "install", f"ftagent=={version}"]
    if break_system:
        pip_cmd.insert(-1, "--break-system-packages")
    result = _sp.run(pip_cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0 and "externally-managed-environment" in result.stderr and not break_system:
        return _pip_install_version(version, break_system=True)
    return result.returncode == 0


def _get_pypi_latest_version() -> str | None:
    """Query PyPI for the latest ftagent version string."""
    import urllib.request
    import json as _json
    try:
        req = urllib.request.Request(
            "https://pypi.org/pypi/ftagent/json",
            headers={"User-Agent": f"ftagent/{VERSION}"})
        resp = urllib.request.urlopen(req, timeout=15)
        data = _json.loads(resp.read())
        return data.get("info", {}).get("version", "") or None
    except Exception:
        return None


def _get_binary_version() -> str | None:
    """Run the ftagent binary from PATH and return its reported version."""
    import subprocess as _sp
    import shutil
    ftagent_bin = shutil.which("ftagent")
    if not ftagent_bin:
        return None
    try:
        result = _sp.run(
            [ftagent_bin, "--version"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            # Output is like "ftagent 1.9.32"
            return result.stdout.strip().split()[-1]
    except Exception:
        pass
    return None


def _do_pip_upgrade() -> None:
    """Run pip upgrade with post-install integrity verification."""
    import subprocess as _sp
    import shutil

    previous_version = VERSION
    # Determine what PyPI says is latest before we install
    pypi_latest = _get_pypi_latest_version()
    target = pypi_latest or "latest"

    break_system = False

    def _run_pip(cmd, sudo=False):
        """Run a pip command, handling PEP 668. Returns (success, break_system_used)."""
        nonlocal break_system
        if sudo:
            cmd = ["sudo"] + cmd
        result = _sp.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0 and "externally-managed-environment" in result.stderr:
            cmd.insert(-1, "--break-system-packages")
            break_system = True
            result = _sp.run(cmd, capture_output=True, text=True, timeout=120)
        return result.returncode == 0, result.stderr.strip()[:300]

    # Step 1: Try normal pip upgrade
    print("  Updating ftagent...")
    pip_cmd = [sys.executable, "-m", "pip", "install", "--no-cache-dir",
               "--upgrade", "ftagent"]
    ok, err = _run_pip(pip_cmd)
    if not ok:
        print(f"  Update failed: {err}")
        print("  Try manually: pip install --upgrade ftagent")
        return

    # Step 2: Check if the actual binary picked up the new version
    binary_ver = _get_binary_version()
    if binary_ver and pypi_latest and binary_ver != pypi_latest:
        # pip likely installed to user site but binary loads from system site.
        # Retry with --force-reinstall (no-deps to keep it fast) then sudo.
        print(f"  Binary still reports v{binary_ver}, forcing reinstall...")
        force_cmd = [sys.executable, "-m", "pip", "install", "--no-cache-dir",
                     "--force-reinstall", "--no-deps", f"ftagent=={pypi_latest}"]
        ok, _ = _run_pip(force_cmd)
        binary_ver = _get_binary_version() if ok else binary_ver

        if binary_ver != pypi_latest:
            print(f"  Binary still v{binary_ver}, retrying with sudo...")
            sudo_cmd = [sys.executable, "-m", "pip", "install", "--no-cache-dir",
                        "--force-reinstall", "--no-deps", f"ftagent=={pypi_latest}"]
            ok, err = _run_pip(sudo_cmd, sudo=True)
            if ok:
                binary_ver = _get_binary_version()
            else:
                print(f"  sudo install failed: {err}")

    # Post-install verification
    verified = True

    # 1. Verify installed version matches PyPI's advertised latest
    if pypi_latest:
        if not _verify_installed_version(pypi_latest):
            print(f"  WARNING: Version mismatch after install (expected {pypi_latest})")
            verified = False

    # 2. Verify the module imports cleanly
    if not _verify_module_imports():
        print("  WARNING: New version fails to import")
        verified = False

    if not verified:
        print(f"  Rolling back to v{previous_version}...")
        if _pip_install_version(previous_version, break_system=break_system):
            print(f"  Rolled back to v{previous_version}. Update aborted.")
        else:
            print(f"  Rollback failed. Manual intervention required.")
            print(f"  Try: pip install ftagent=={previous_version}")
        return

    # 3. Final check: verify the actual binary reports the correct version
    binary_ver = _get_binary_version()
    if binary_ver and pypi_latest and binary_ver != pypi_latest:
        # Don't rollback here — pip metadata is fine, it's a PATH/install location issue
        print(f"  WARNING: ftagent binary still reports v{binary_ver} instead of v{pypi_latest}")
        print(f"  The package was installed but the binary in PATH may be from a different install.")
        print(f"  Try: sudo {sys.executable} -m pip install --force-reinstall ftagent=={pypi_latest}")
        return

    print(f"  Updated successfully to v{binary_ver or pypi_latest}.")

    # Re-exec so the user immediately sees the new version
    ftagent_bin = shutil.which("ftagent")
    if ftagent_bin:
        print("  Restarting with new version...\n")
        os.execv(ftagent_bin, ["ftagent", "--version"])


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger("ftagent")


def setup_logging(log_file: str, log_level: str) -> None:
    from logging.handlers import RotatingFileHandler

    level = getattr(logging, log_level.upper(), logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    logger.setLevel(level)
    logger.handlers.clear()

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)

    try:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            log_file, maxBytes=10 * 1024 * 1024, backupCount=5)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError as exc:
        logger.warning("Cannot open log file %s: %s", log_file, exc)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def load_config(path: str) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        logger.warning("Config not found at %s — using defaults", path)
    except json.JSONDecodeError as exc:
        logger.error("Invalid JSON in %s: %s", path, exc)
    return cfg


def save_config(path: str, cfg: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(path, 0o600)
    logger.info("Config saved to %s", path)


# ---------------------------------------------------------------------------
# API Client
# ---------------------------------------------------------------------------

class APIClient:
    # Circuit breaker settings
    CB_FAILURE_THRESHOLD = 5       # consecutive failures to trip open
    CB_RECOVERY_TIMEOUT  = 60      # seconds before half-open probe
    CB_HALF_OPEN_MAX     = 1       # probes allowed in half-open state

    def __init__(self, cfg: dict):
        self.base = cfg["api_base"].rstrip("/")
        self.api_key = cfg["api_key"]
        self.node_uuid = cfg["node_uuid"]
        if not self.api_key or not self.node_uuid:
            raise ValueError(
                "API key and node UUID are required. Run 'sudo ftagent --setup' to configure."
            )
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {self.api_key}",
            "X-Node-UUID": self.node_uuid,
            "Content-Type": "application/json",
            "User-Agent": f"ftagent/{VERSION}",
        })
        self.retry_queue: collections.deque = collections.deque(maxlen=2000)
        # Circuit breaker state
        self._cb_state = "closed"          # closed | open | half-open
        self._cb_failures = 0
        self._cb_last_failure: float = 0.0
        self._cb_lock = threading.Lock()

    def _cb_record_success(self) -> None:
        with self._cb_lock:
            self._cb_failures = 0
            if self._cb_state != "closed":
                logger.info("Circuit breaker closed — API recovered")
                self._cb_state = "closed"

    def _cb_record_failure(self) -> None:
        with self._cb_lock:
            self._cb_failures += 1
            self._cb_last_failure = time.monotonic()
            if self._cb_failures >= self.CB_FAILURE_THRESHOLD and self._cb_state == "closed":
                self._cb_state = "open"
                logger.warning("Circuit breaker OPEN after %d consecutive failures — "
                               "blocking API calls for %ds",
                               self._cb_failures, self.CB_RECOVERY_TIMEOUT)

    def _cb_allow_request(self) -> bool:
        with self._cb_lock:
            if self._cb_state == "closed":
                return True
            elapsed = time.monotonic() - self._cb_last_failure
            if self._cb_state == "open" and elapsed >= self.CB_RECOVERY_TIMEOUT:
                self._cb_state = "half-open"
                logger.info("Circuit breaker half-open — allowing probe request")
                return True
            if self._cb_state == "half-open":
                return True  # allow the single probe
            return False

    @property
    def circuit_breaker_state(self) -> str:
        return self._cb_state

    def _post(self, path: str, payload: dict, timeout: int = 10,
              retries: int = 3) -> Optional[dict]:
        if not self._cb_allow_request():
            self.retry_queue.append(("POST", path, payload, timeout))
            return None
        url = f"{self.base}{path}"
        for attempt in range(1, retries + 1):
            try:
                resp = self.session.post(url, json=payload, timeout=timeout)
                if resp.status_code == 503:
                    retry_after = resp.headers.get("Retry-After")
                    if retry_after:
                        try:
                            delay = int(retry_after)
                        except ValueError:
                            delay = 2 ** attempt
                    else:
                        delay = min(2 ** attempt, 16)
                    logger.warning(
                        "API POST %s returned 503 (attempt %d/%d), "
                        "retrying in %ds", path, attempt, retries, delay)
                    if attempt < retries:
                        time.sleep(delay)
                        continue
                    else:
                        self._cb_record_failure()
                        self.retry_queue.append(("POST", path, payload, timeout))
                        return None
                # 4xx client errors (400, 404, etc.) mean the server IS
                # responding — don't count them as circuit breaker failures.
                # Only connectivity issues (timeouts, 5xx) should trip the CB.
                if 400 <= resp.status_code < 500:
                    logger.warning("API POST %s returned %d: %s",
                                   path, resp.status_code,
                                   resp.text[:200] if resp.text else "")
                    self._cb_record_success()
                    return None
                resp.raise_for_status()
                self._cb_record_success()
                if resp.content:
                    return resp.json()
                return {}
            except Exception as exc:
                logger.warning("API POST %s attempt %d/%d failed: %s",
                               path, attempt, retries, exc)
                if attempt < retries:
                    time.sleep(min(2 ** attempt, 10))
                else:
                    self._cb_record_failure()
                    self.retry_queue.append(("POST", path, payload, timeout))
        return None

    def _get(self, path: str, timeout: int = 10,
             retries: int = 3) -> Optional[dict]:
        if not self._cb_allow_request():
            return None
        url = f"{self.base}{path}"
        for attempt in range(1, retries + 1):
            try:
                resp = self.session.get(url, timeout=timeout)
                if resp.status_code == 503:
                    retry_after = resp.headers.get("Retry-After")
                    if retry_after:
                        try:
                            delay = int(retry_after)
                        except ValueError:
                            delay = 2 ** attempt
                    else:
                        delay = min(2 ** attempt, 16)
                    logger.warning(
                        "API GET %s returned 503 (attempt %d/%d), "
                        "retrying in %ds", path, attempt, retries, delay)
                    if attempt < retries:
                        time.sleep(delay)
                        continue
                    else:
                        self._cb_record_failure()
                        return None
                if 400 <= resp.status_code < 500:
                    logger.warning("API GET %s returned %d: %s",
                                   path, resp.status_code,
                                   resp.text[:200] if resp.text else "")
                    self._cb_record_success()
                    return None
                resp.raise_for_status()
                self._cb_record_success()
                return resp.json()
            except Exception as exc:
                logger.warning("API GET %s attempt %d/%d failed: %s",
                               path, attempt, retries, exc)
                if attempt < retries:
                    time.sleep(min(2 ** attempt, 10))
                else:
                    self._cb_record_failure()
        return None

    def send_metrics(self, data: dict) -> None:
        self._post("/agent/metrics", data, timeout=5)

    def open_incident(self, data: dict) -> Optional[dict]:
        return self._post("/agent/incidents", data, timeout=15, retries=3)

    def update_incident(self, inc_uuid: str, data: dict) -> None:
        self._post(f"/agent/incidents/{inc_uuid}", data, timeout=10, retries=3)

    def resolve_incident(self, inc_uuid: str, data: dict) -> None:
        self._post(f"/agent/incidents/{inc_uuid}/resolve", data, timeout=15,
                   retries=3)

    # Max PCAP size to upload (500 MB); files larger than this get truncated
    # to preserve a representative sample while staying within server limits.
    MAX_PCAP_UPLOAD_BYTES = 500 * 1024 * 1024

    def _truncate_pcap(self, filepath: str) -> str:
        """Truncate an oversized PCAP to MAX_PCAP_UPLOAD_BYTES while keeping
        a valid PCAP header so the sample remains usable for analysis."""
        file_size = os.path.getsize(filepath)
        if file_size <= self.MAX_PCAP_UPLOAD_BYTES:
            return filepath
        logger.warning("PCAP too large (%.1f MB), truncating to %.0f MB sample: %s",
                       file_size / 1048576, self.MAX_PCAP_UPLOAD_BYTES / 1048576, filepath)
        with open(filepath, "r+b") as f:
            f.truncate(self.MAX_PCAP_UPLOAD_BYTES)
        logger.info("PCAP truncated: %s now %.1f MB",
                    filepath, os.path.getsize(filepath) / 1048576)
        return filepath

    def upload_pcap(self, inc_uuid: str, filepath: str,
                    retries: int = 3) -> None:
        url = f"{self.base}/agent/incidents/{inc_uuid}/pcap"
        chunk_size = 2 * 1024 * 1024  # 2 MB chunks
        # Unique upload ID prevents server-side chunk directory collisions
        # when multiple pcap files are uploaded for the same incident
        upload_id = uuid.uuid4().hex[:16]

        # Enforce size limit: truncate to a representative sample if too large
        try:
            self._truncate_pcap(filepath)
            file_size = os.path.getsize(filepath)
        except FileNotFoundError:
            logger.warning("PCAP file not found for upload, skipping: %s", filepath)
            return

        for attempt in range(1, retries + 1):
            try:
                if file_size <= chunk_size:
                    # Small file: single upload
                    with open(filepath, "rb") as f:
                        resp = self.session.post(
                            url,
                            files={"pcap": (os.path.basename(filepath), f,
                                            "application/octet-stream")},
                            headers={"Content-Type": None},
                            timeout=120,
                        )
                        resp.raise_for_status()
                else:
                    # Large file: chunked streaming upload
                    total_chunks = math.ceil(file_size / chunk_size)
                    logger.info("PCAP chunked upload: %d chunks (%.1f MB)",
                                total_chunks, file_size / 1048576)
                    with open(filepath, "rb") as f:
                        for i in range(total_chunks):
                            chunk_data = f.read(chunk_size)
                            if not chunk_data:
                                break
                            resp = self.session.post(
                                url,
                                data=chunk_data,
                                headers={
                                    "Content-Type": "application/octet-stream",
                                    "X-Chunk-Index": str(i),
                                    "X-Chunk-Total": str(total_chunks),
                                    "X-Upload-Id": upload_id,
                                },
                                timeout=60,
                            )
                            resp.raise_for_status()
                            logger.debug("Chunk %d/%d uploaded", i + 1,
                                         total_chunks)

                logger.info("PCAP uploaded for incident %s (attempt %d)",
                            inc_uuid, attempt)
                # Remove local file after successful upload
                try:
                    os.unlink(filepath)
                    logger.debug("PCAP file removed after upload: %s", filepath)
                except OSError as rm_err:
                    logger.warning("Could not remove uploaded PCAP %s: %s",
                                   filepath, rm_err)
                return
            except Exception as exc:
                logger.warning("PCAP upload attempt %d/%d failed for %s: %s",
                               attempt, retries, inc_uuid, exc)
                if attempt < retries:
                    time.sleep(min(2 ** attempt, 15))

        logger.error("PCAP upload failed after %d attempts for %s",
                     retries, inc_uuid)

    def heartbeat(self, data: dict) -> None:
        result = self._post("/agent/heartbeat", data, timeout=10)
        if result is not None:
            self.flush_retry_queue()

    def get_config(self) -> Optional[dict]:
        return self._get("/agent/config", timeout=10)

    def flush_retry_queue(self) -> None:
        flushed = 0
        _consecutive_failures = 0
        while self.retry_queue:
            method, path, payload, timeout = self.retry_queue.popleft()
            url = f"{self.base}{path}"
            try:
                resp = self.session.post(url, json=payload, timeout=timeout)
                resp.raise_for_status()
                flushed += 1
            except Exception as exc:
                _consecutive_failures += 1
                if _consecutive_failures >= 3:
                    break  # API is down, stop trying
                continue  # skip this item, try next
        if flushed:
            logger.info("Flushed %d queued requests", flushed)

    def test_connectivity(self) -> bool:
        try:
            resp = self.session.post(
                f"{self.base}/agent/heartbeat",
                json={"version": VERSION, "baseline_ready": False,
                      "baseline_avg_pps": 0, "baseline_p99_pps": 0,
                      "baseline_hourly_ready": False,
                      "baseline_current_hour_p99": 0},
                timeout=10,
            )
            resp.raise_for_status()
            return True
        except Exception as exc:
            logger.error("Connectivity test failed: %s", exc)
            return False


# ---------------------------------------------------------------------------
# PPS Monitor — reads /proc/net/dev and /proc/net/snmp
# ---------------------------------------------------------------------------

class PPSMonitor:
    def __init__(self, interface: str = "auto"):
        self.interface = self._resolve_interface(interface)
        self.prev_rx_packets = 0
        self.prev_rx_bytes = 0
        self.prev_time = 0.0
        self.prev_tcp = 0
        self.prev_udp = 0
        self.prev_icmp = 0
        self.first_read = True
        self.pps = 0.0
        self.bps = 0.0
        self.tcp_pct = 0.0
        self.udp_pct = 0.0
        self.icmp_pct = 0.0
        self.conn_count = 0
        self._conn_count_interval = 15  # seconds between /proc/net/tcp reads
        self._last_conn_read = 0.0
        logger.info("Monitoring interface: %s", self.interface)

    @staticmethod
    def _resolve_interface(iface: str) -> str:
        if iface != "auto":
            return iface
        # Pick the non-lo interface with the most received bytes.
        # Handles servers with docker0, br-*, veth*, virbr*, dummy*, tun*, etc.
        skip = {"lo", "docker0"}
        skip_prefix = ("br-", "veth", "virbr", "dummy", "tun", "tap", "flannel", "cni", "cali")
        best_name = None
        best_bytes = -1
        try:
            with open("/proc/net/dev") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) != 2:
                        continue
                    name = parts[0].strip()
                    if name in skip or name.startswith(skip_prefix):
                        continue
                    fields = parts[1].split()
                    if len(fields) >= 1:
                        rx_bytes = int(fields[0])
                        if rx_bytes > best_bytes:
                            best_bytes = rx_bytes
                            best_name = name
        except (OSError, ValueError):
            pass
        if best_name:
            return best_name
        # Fallback: first non-lo interface
        try:
            with open("/proc/net/dev") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) == 2:
                        name = parts[0].strip()
                        if name != "lo":
                            return name
        except OSError:
            pass
        return "eth0"

    def read(self) -> bool:
        now = time.monotonic()
        rx_packets, rx_bytes = self._read_dev()
        tcp_in, udp_in, icmp_in = self._read_snmp()

        if self.first_read:
            self.prev_rx_packets = rx_packets
            self.prev_rx_bytes = rx_bytes
            self.prev_time = now
            self.prev_tcp = tcp_in
            self.prev_udp = udp_in
            self.prev_icmp = icmp_in
            self.first_read = False
            return False

        dt = now - self.prev_time
        if dt <= 0:
            return False

        d_packets = rx_packets - self.prev_rx_packets
        d_bytes = rx_bytes - self.prev_rx_bytes

        # Counter wrap or interface reset: discard this sample
        if d_packets < 0 or d_bytes < 0:
            self.prev_rx_packets = rx_packets
            self.prev_rx_bytes = rx_bytes
            self.prev_tcp = tcp_in
            self.prev_udp = udp_in
            self.prev_icmp = icmp_in
            self.prev_time = now
            return False

        self.pps = d_packets / dt
        self.bps = d_bytes * 8 / dt

        d_tcp = tcp_in - self.prev_tcp
        d_udp = udp_in - self.prev_udp
        d_icmp = icmp_in - self.prev_icmp
        # Counter wrap on protocol counters: reset to avoid negative percentages
        if d_tcp < 0 or d_udp < 0 or d_icmp < 0:
            d_tcp = max(0, d_tcp)
            d_udp = max(0, d_udp)
            d_icmp = max(0, d_icmp)
        total_proto = d_tcp + d_udp + d_icmp

        if total_proto > 0:
            self.tcp_pct = round(d_tcp / total_proto * 100, 1)
            self.udp_pct = round(d_udp / total_proto * 100, 1)
            self.icmp_pct = round(d_icmp / total_proto * 100, 1)

        # /proc/net/tcp is expensive (kernel serializes full socket table).
        # Read every 15s instead of every tick — not needed for detection.
        # Auto-scale interval: if server has many connections, read less often
        # to avoid CPU spikes (100K+ conns can take 50-100ms to enumerate).
        if now - self._last_conn_read >= self._conn_count_interval:
            self.conn_count = self._read_conn_count()
            self._last_conn_read = now
            # Back off to 60s if server has many connections
            if self.conn_count > 50000:
                self._conn_count_interval = 60
            elif self.conn_count > 10000:
                self._conn_count_interval = 30
            else:
                self._conn_count_interval = 15

        self.prev_rx_packets = rx_packets
        self.prev_rx_bytes = rx_bytes
        self.prev_time = now
        self.prev_tcp = tcp_in
        self.prev_udp = udp_in
        self.prev_icmp = icmp_in
        return True

    def _read_dev(self) -> tuple:
        try:
            with open("/proc/net/dev") as f:
                for line in f:
                    if line.strip().startswith(self.interface + ":"):
                        fields = line.split(":")[1].split()
                        return int(fields[1]), int(fields[0])
        except (OSError, IndexError, ValueError):
            pass
        return 0, 0

    @staticmethod
    def _read_snmp() -> tuple:
        tcp_in = udp_in = icmp_in = 0
        try:
            with open("/proc/net/snmp") as f:
                lines = f.readlines()
            for i in range(0, len(lines) - 1, 2):
                header = lines[i].strip()
                values = lines[i + 1].strip()
                if header.startswith("Tcp:"):
                    cols = header.split()
                    vals = values.split()
                    if "InSegs" in cols:
                        tcp_in = int(vals[cols.index("InSegs")])
                elif header.startswith("Udp:"):
                    cols = header.split()
                    vals = values.split()
                    # InDatagrams only counts datagrams delivered to an open
                    # socket. A flood aimed at closed ports lands in NoPorts and
                    # a socket-buffer overflow in InErrors, so without them a
                    # UDP flood is invisible here and reads as TCP traffic.
                    for _col in ("InDatagrams", "NoPorts", "InErrors"):
                        if _col in cols:
                            udp_in += int(vals[cols.index(_col)])
                elif header.startswith("Icmp:"):
                    cols = header.split()
                    vals = values.split()
                    if "InMsgs" in cols:
                        icmp_in = int(vals[cols.index("InMsgs")])
        except (OSError, IndexError, ValueError):
            pass
        return tcp_in, udp_in, icmp_in

    @staticmethod
    def _read_conn_count() -> int:
        # Reading /proc/net/tcp line-by-line is expensive on busy servers
        # (kernel serializes the full socket table). Use a bulk read + count
        # newlines instead, which is ~3x faster on servers with 100K+ conns.
        count = 0
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(path, "rb") as f:
                    buf = f.read()
                    count += buf.count(b"\n") - 1  # subtract header line
            except OSError:
                pass
        return max(count, 0)


# ---------------------------------------------------------------------------
# Baseline Manager
# ---------------------------------------------------------------------------

class BaselineManager:
    _RECALC_EVERY = 10  # recalculate percentiles every N samples
    # Use a low default floor (150 PPS) only before baseline is established.
    # Once baseline is ready, threshold is purely data-driven (p99 * 3).
    _DEFAULT_FLOOR = 10000
    # Minimum threshold after baseline is ready. Even if p99 * 4 is lower,
    # never trigger below this. Small spikes on quiet servers are normal
    # traffic variation, not DDoS attacks.
    _MIN_READY_THRESHOLD = 10000
    # Hourly baseline: samples needed per hour bucket before it's trusted.
    _HOURLY_MIN_SAMPLES = 60
    # Per-hour deque size: 360 samples = ~6 hours of data for each hour slot.
    _HOURLY_WINDOW = 360

    # BPS baseline: catch amplification attacks that are low PPS but high bandwidth.
    # NTP amplification at 2000 PPS with 1400-byte packets = 22 Gbps.
    _BPS_MULTIPLIER = 3  # trigger at 3x p99 BPS
    _MIN_READY_BPS_THRESHOLD = 50_000_000  # 50 Mbps minimum (below this, BPS trigger is off)

    # Extended warmup: during the first 30 minutes, use 5x multiplier instead
    # of 3x. The baseline at 5 min (300 samples) is based on very little data
    # and can be skewed by a burst. 5x still catches real DDoS (which typically
    # exceeds 10-50x baseline) but prevents false positives from normal traffic
    # variation during the learning period.
    WARMUP_PERIOD = 1800  # 30 minutes in seconds (1 tick = 1 second)

    def __init__(self, window: int = 300):
        self.WINDOW = window
        self.samples: collections.deque = collections.deque(maxlen=self.WINDOW)
        self.avg_pps = 0.0
        self.p95_pps = 0.0
        self.p99_pps = 0.0
        self.threshold = self._DEFAULT_FLOOR
        self.baseline_ready = False
        self._since_recalc = 0
        self._running_sum = 0.0
        # Total samples ever added (not bounded by deque window).
        # Used for warmup period tracking and baseline quality assessment.
        self._total_samples: int = 0
        self._became_ready: bool = False  # tracks first transition to ready
        # BPS baseline for bandwidth-based detection
        self.bps_samples: collections.deque = collections.deque(maxlen=self.WINDOW)
        self.avg_bps = 0.0
        self.p99_bps = 0.0
        self.bps_threshold = 0.0
        self._bps_running_sum = 0.0
        # Time-of-day baselines: per-hour deques for adaptive thresholds
        self._hourly_baselines: dict[int, collections.deque] = {
            h: collections.deque(maxlen=self._HOURLY_WINDOW) for h in range(24)
        }
        self._hourly_p99: dict[int, float] = {}
        self._hourly_ready: bool = False  # True once current hour has enough data

    def add(self, pps: float, bps: float = 0.0) -> None:
        # Track evicted sample for running sum
        if len(self.samples) == self.samples.maxlen:
            self._running_sum -= self.samples[0]
        self.samples.append(pps)
        self._running_sum += pps
        self._total_samples += 1

        # BPS tracking for bandwidth-based detection
        if len(self.bps_samples) == self.bps_samples.maxlen:
            self._bps_running_sum -= self.bps_samples[0]
        self.bps_samples.append(bps)
        self._bps_running_sum += bps

        # Feed into the hourly bucket for time-of-day awareness
        current_hour = datetime.now().hour
        self._hourly_baselines[current_hour].append(pps)

        n = len(self.samples)
        if n < 2:
            return

        self.avg_pps = self._running_sum / n
        self._since_recalc += 1

        # Full percentile sort only every N ticks (expensive O(n log n))
        if self._since_recalc >= self._RECALC_EVERY:
            self._since_recalc = 0
            sorted_s = sorted(self.samples)
            # Use min(index, n-1) to avoid index-equals-max for small sample sets
            self.p95_pps = sorted_s[min(int(n * 0.95), n - 1)]
            self.p99_pps = sorted_s[min(int(n * 0.99), n - 1)]

            # BPS percentile
            bps_n = len(self.bps_samples)
            if bps_n >= 2:
                self.avg_bps = self._bps_running_sum / bps_n
                sorted_bps = sorted(self.bps_samples)
                self.p99_bps = sorted_bps[min(int(bps_n * 0.99), bps_n - 1)]
                if self.baseline_ready:
                    self.bps_threshold = max(self.p99_bps * self._BPS_MULTIPLIER,
                                             self._MIN_READY_BPS_THRESHOLD)

            # Compute hourly p99 for the current hour if enough samples
            hourly_samples = self._hourly_baselines[current_hour]
            hourly_n = len(hourly_samples)
            hour_has_data = hourly_n >= self._HOURLY_MIN_SAMPLES
            self._hourly_ready = hour_has_data

            if hour_has_data:
                sorted_h = sorted(hourly_samples)
                hourly_p99 = sorted_h[min(int(hourly_n * 0.99), hourly_n - 1)]
                self._hourly_p99[current_hour] = hourly_p99
                # Hourly p99 drives the threshold, but never below half of
                # the flat p99 to avoid dangerously low thresholds.
                effective_p99 = max(hourly_p99, self.p99_pps * 0.5)
            else:
                effective_p99 = self.p99_pps

            # Before baseline is ready, use a default floor so low-traffic nodes
            # can still detect attacks. Once ready, use data-driven threshold
            # but never go below _MIN_READY_THRESHOLD -- a tiny spike on a
            # quiet server is not a DDoS attack.
            #
            # Extended warmup: during the first WARMUP_PERIOD samples after
            # baseline becomes ready, use a higher multiplier (5x instead of 3x).
            # The baseline at 300 samples can be skewed by a burst during the
            # first 5 minutes. 5x catches real attacks while avoiding false
            # positives from normal traffic variance on a young baseline.
            if self.baseline_ready:
                warmup_active = self._total_samples < self.WARMUP_PERIOD
                multiplier = 6.0 if warmup_active else 4.0
                self.threshold = max(effective_p99 * multiplier, self._MIN_READY_THRESHOLD)
            else:
                self.threshold = max(effective_p99 * 4, self._DEFAULT_FLOOR)

        was_ready = self.baseline_ready
        if n >= self.WINDOW:
            self.baseline_ready = True
        # Log the transition from not-ready to ready exactly once
        if self.baseline_ready and not was_ready and not self._became_ready:
            self._became_ready = True
            warmup_remaining = max(0, (self.WARMUP_PERIOD - self._total_samples) // 60)
            logger.info("Baseline established: avg=%.0f PPS, p99=%.0f PPS, threshold=%.0f PPS "
                        "(%d samples). Extended warmup active for %d more minutes.",
                        self.avg_pps, self.p99_pps, self.threshold,
                        self._total_samples, warmup_remaining)

    @property
    def warmup_active(self) -> bool:
        """Whether the extended warmup period is still in effect."""
        return self.baseline_ready and self._total_samples < self.WARMUP_PERIOD

    @property
    def baseline_quality(self) -> str:
        """Quality indicator based on how many samples have been collected.
        - 'learning': < 300 samples (baseline not ready)
        - 'low': 300-1800 samples (5-30 min, warmup period)
        - 'medium': 1800-3600 samples (30-60 min)
        - 'high': 3600+ samples (1 hour+)
        """
        if self._total_samples < 300:
            return "learning"
        elif self._total_samples < 1800:
            return "low"
        elif self._total_samples < 3600:
            return "medium"
        else:
            return "high"

    @property
    def total_samples(self) -> int:
        """Total number of samples ever added (not bounded by deque window)."""
        return self._total_samples

    @property
    def hourly_ready(self) -> bool:
        """Whether the current hour's bucket has enough samples."""
        return self._hourly_ready

    @property
    def current_hour_p99(self) -> float:
        """P99 for the current hour, or 0.0 if not enough data yet."""
        current_hour = datetime.now().hour
        return self._hourly_p99.get(current_hour, 0.0)

    def save_state(self, path: str) -> None:
        """Serialize baseline state to disk for persistence across restarts."""
        state = {
            'samples': list(self.samples),
            'bps_samples': list(self.bps_samples),
            'avg_pps': self.avg_pps,
            'p99_pps': self.p99_pps,
            'avg_bps': self.avg_bps,
            'p99_bps': self.p99_bps,
            'threshold': self.threshold,
            'bps_threshold': self.bps_threshold,
            'baseline_ready': self.baseline_ready,
            'total_samples': self._total_samples,
            'saved_at': time.time(),
        }
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + '.tmp', 'w') as f:
                json.dump(state, f)
            os.replace(path + '.tmp', path)
        except Exception as e:
            logger.debug("Baseline save failed: %s", e)

    def restore_state(self, path: str) -> bool:
        """Restore baseline state from disk. Returns True if restored.
        Rejects baselines older than 24 hours to prevent stale thresholds."""
        try:
            with open(path) as f:
                state = json.load(f)
            samples = state.get('samples', [])
            if not samples or len(samples) < 50:
                return False
            # Reject stale baselines (>24 hours old)
            saved_at = state.get('saved_at', 0)
            if saved_at and time.time() - saved_at > 86400:
                age_h = (time.time() - saved_at) / 3600
                logger.info("Baseline too old (%.1f hours), discarding", age_h)
                return False
            self.samples = collections.deque(samples, maxlen=self.WINDOW)
            self._running_sum = sum(self.samples)
            bps_s = state.get('bps_samples', [])
            if bps_s:
                self.bps_samples = collections.deque(bps_s, maxlen=self.WINDOW)
                self._bps_running_sum = sum(self.bps_samples)
            self.avg_pps = state.get('avg_pps', 0.0)
            self.p99_pps = state.get('p99_pps', 0.0)
            self.avg_bps = state.get('avg_bps', 0.0)
            self.p99_bps = state.get('p99_bps', 0.0)
            self.threshold = state.get('threshold', self._DEFAULT_FLOOR)
            self.bps_threshold = state.get('bps_threshold', 0.0)
            self.baseline_ready = state.get('baseline_ready', False)
            self._total_samples = state.get('total_samples', len(self.samples))
            if self.baseline_ready:
                self._became_ready = True
            logger.info("Baseline restored from disk: %d samples (total=%d, quality=%s), "
                        "p99=%.0f, threshold=%.0f",
                        len(self.samples), self._total_samples, self.baseline_quality,
                        self.p99_pps, self.threshold)
            return True
        except (FileNotFoundError, json.JSONDecodeError, KeyError, ValueError):
            return False


# ---------------------------------------------------------------------------
# Per-IP Baseline Manager (Mirror Mode)
# ---------------------------------------------------------------------------

class PerIPBaselineManager:
    """Maintains independent BaselineManager instances per destination IP.

    Used by MirrorAgent to detect DDoS attacks on individual IPs within
    a monitored network segment (SPAN/mirror port).

    Memory bounded: LRU eviction at max_ips, stale eviction after 10 min.
    """

    def __init__(self, window: int = 300, max_ips: int = 50_000,
                 stale_seconds: float = 600.0):
        self._window = window
        self._max_ips = max_ips
        self._stale_seconds = stale_seconds
        self._baselines: collections.OrderedDict[str, BaselineManager] = (
            collections.OrderedDict())
        self._last_seen: dict[str, float] = {}
        self._last_prune: float = 0.0

    def add(self, ip: str, pps: float, bps: float = 0.0) -> None:
        """Feed a PPS/BPS sample for this IP into its baseline."""
        now = time.monotonic()
        self._last_seen[ip] = now

        bl = self._baselines.get(ip)
        if bl is None:
            # Evict if at capacity
            while len(self._baselines) >= self._max_ips:
                oldest_ip, _ = self._baselines.popitem(last=False)
                self._last_seen.pop(oldest_ip, None)
            bl = BaselineManager(window=self._window)
            self._baselines[ip] = bl
        else:
            # LRU touch
            self._baselines.move_to_end(ip)

        bl.add(pps, bps)

        # Periodic stale eviction (every 60s)
        if now - self._last_prune >= 60:
            self._last_prune = now
            self._prune_stale(now)

    def check(self, ip: str, pps: float, bps: float = 0.0) -> bool:
        """Returns True if this IP's PPS or BPS exceeds its threshold.
        BPS check catches low-PPS high-bandwidth amplification attacks
        (e.g. NTP monlist at 2K PPS but 20 Gbps)."""
        bl = self._baselines.get(ip)
        if bl is None:
            return pps >= 10000 or bps >= 500_000_000  # 500 Mbps absolute floor
        if not bl.baseline_ready:
            return pps >= 10000 or bps >= 500_000_000
        if pps > bl.threshold:
            return True
        # BPS trigger: 3x the baseline BPS average (if we have BPS data)
        if bps > 0 and hasattr(bl, 'avg_bps') and bl.avg_bps > 0:
            return bps > bl.avg_bps * 10  # 10x average BPS
        return False

    def get_threshold(self, ip: str) -> float:
        """Returns current threshold for an IP (0 if unknown)."""
        bl = self._baselines.get(ip)
        if bl is None:
            return 0.0
        return bl.threshold

    def get_baseline(self, ip: str) -> dict:
        """Returns baseline stats for an IP."""
        bl = self._baselines.get(ip)
        if bl is None:
            return {"ready": False, "avg_pps": 0, "p99_pps": 0, "threshold": 0}
        return {
            "ready": bl.baseline_ready,
            "avg_pps": round(bl.avg_pps, 1),
            "p99_pps": round(bl.p99_pps, 1),
            "threshold": round(bl.threshold, 1),
        }

    def _prune_stale(self, now: float) -> None:
        """Remove IPs with no traffic for stale_seconds."""
        cutoff = now - self._stale_seconds
        stale = [ip for ip, ts in self._last_seen.items() if ts < cutoff]
        for ip in stale:
            self._baselines.pop(ip, None)
            self._last_seen.pop(ip, None)
        if stale:
            logger.debug("PerIPBaseline: pruned %d stale IPs", len(stale))

    @property
    def ip_count(self) -> int:
        return len(self._baselines)

    def baseline_summary(self, n: int = 20) -> list[dict]:
        """Top N IPs by threshold for health/debugging."""
        items = [(ip, bl) for ip, bl in self._baselines.items()
                 if bl.baseline_ready]
        items.sort(key=lambda x: x[1].threshold, reverse=True)
        return [
            {"ip": ip, "threshold": round(bl.threshold, 1),
             "avg_pps": round(bl.avg_pps, 1), "p99_pps": round(bl.p99_pps, 1)}
            for ip, bl in items[:n]
        ]


# ---------------------------------------------------------------------------
# HyperLogLog (probabilistic cardinality estimator)
# ---------------------------------------------------------------------------

class HyperLogLog:
    """Probabilistic cardinality estimator. O(1) per add, O(1) count, ~0.8% error at 16KB."""
    def __init__(self, p: int = 14):
        self.p = p
        self.m = 1 << p
        self.registers = bytearray(self.m)
        self._alpha = 0.7213 / (1 + 1.079 / self.m)

    def add(self, item: str) -> None:
        h = hash(item) & 0xFFFFFFFFFFFFFFFF
        idx = h & (self.m - 1)
        w = h >> self.p
        self.registers[idx] = max(self.registers[idx], self._rho(w))

    @staticmethod
    def _rho(w: int) -> int:
        return (w.bit_length() - 64 + 1) if w else 65  # position of first 1-bit

    def count(self) -> int:
        z = sum(2.0 ** (-r) for r in self.registers)
        e = self._alpha * self.m * self.m / z
        # Small range correction
        if e <= 2.5 * self.m:
            v = self.registers.count(0)
            if v > 0:
                e = self.m * math.log(self.m / v)
        return int(e)


# Known amplification payload signatures (first bytes of response packets)
_PAYLOAD_SIGS = {
    b'\x17\x00\x03\x2a': 'ntp_monlist',      # NTP monlist response
    b'\xd7\x00\x03\x2a': 'ntp_monlist',      # NTP monlist alt
    b'STAT\r\n': 'memcached',                 # Memcached stats response
    b'VALUE ': 'memcached',                    # Memcached value response
    b'\x30\x84': 'cldap',                     # CLDAP SearchResult (ASN.1 long form)
    b'\x30\x82': 'cldap',                     # CLDAP SearchResult (ASN.1)
    b'\xff\xff\xff\xff\xff\xff': 'chargen',   # Chargen padding
}


# ---------------------------------------------------------------------------
# Traffic Analyser
# ---------------------------------------------------------------------------

class TrafficAnalyser:
    def __init__(self):
        self._lock = threading.Lock()
        self.reset()

    # Memory safety caps — prevent OOM on large botnets (10M+ source IPs)
    MAX_SRC_IPS = 100_000       # max unique source IPs tracked
    MAX_PKT_SAMPLES = 50_000    # max packet length / TTL samples
    MAX_DNS_QUERIES = 10_000    # max unique DNS query names
    MAX_IOC_HITS = 5_000        # max IOC match entries
    MAX_TTL_PER_IP = 10         # max unique TTLs per source IP
    MAX_INNER_IPS = 1_000       # max inner dst IPs (VMs) tracked per hypervisor

    def reset(self) -> None:
        with self._lock:
            self._reset_unlocked()

    def _reset_unlocked(self) -> None:
        self.tcp_flags = {"SYN": 0, "ACK": 0, "RST": 0, "FIN": 0,
                          "PSH": 0, "URG": 0}
        self.src_ips: dict = {}        # ip -> count
        self.src_ip_detail: dict = {}  # ip -> {tcp, udp, icmp, other, syn, ack, bytes, ttls}
        self.dst_ports: dict = {}
        self.src_ports: dict = {}      # source port -> count (for amplification detection)
        self.pkt_lengths: list = []
        self.ttl_values: list = []
        self.dns_queries: dict = {}
        self.total_packets = 0
        self.fragment_count = 0        # IP fragmented packets (MF flag or frag offset > 0)
        self.ioc_hits: list = []
        self.payload_signatures: dict = {}  # {"ntp_monlist": 5, "memcached": 0, ...}
        self._src_ip_hll = HyperLogLog()
        self._src_ip_overflow = False   # flag: True once we hit cap
        # Per-VM tracking (Feature 2): inner dst IP after GRE decapsulation
        self.inner_dst_ips: dict = {}  # inner_dst_ip -> packet count
        self.per_vm_detail: dict = {}  # inner_dst_ip -> {pps, bps, tcp, udp, icmp, src_ips}

    def _evict_low_count_ips(self) -> None:
        """Cap src_ips dict at MAX_SRC_IPS. The HLL tracks true cardinality
        regardless, so eviction only affects the detailed per-IP breakdown."""
        if len(self.src_ips) <= self.MAX_SRC_IPS:
            return
        # Phase 1: remove count=1 one-hit wonders
        to_remove = [ip for ip, c in self.src_ips.items() if c <= 1]
        for ip in to_remove[:len(self.src_ips) - self.MAX_SRC_IPS + 1000]:
            del self.src_ips[ip]
            self.src_ip_detail.pop(ip, None)
        # Phase 2: if still over cap, remove lowest-count IPs
        if len(self.src_ips) > self.MAX_SRC_IPS:
            excess = len(self.src_ips) - self.MAX_SRC_IPS + 1000
            lowest = sorted(self.src_ips.items(), key=lambda x: x[1])[:excess]
            for ip, _ in lowest:
                del self.src_ips[ip]
                self.src_ip_detail.pop(ip, None)
            self._src_ip_overflow = True

    def process_packet(self, pkt, ioc_matcher=None, gre_decap=None,
                       hypervisor_mode: bool = False) -> None:
        """
        Analyse one packet for stats. Thread-safe: called from PCAP thread
        while main thread may call reset().
        """
        with self._lock:
            self._process_packet_unlocked(pkt, ioc_matcher, gre_decap, hypervisor_mode)

    def _process_packet_unlocked(self, pkt, ioc_matcher=None, gre_decap=None,
                                  hypervisor_mode: bool = False) -> None:
        self.total_packets += 1

        if not SCAPY_AVAILABLE:
            return

        # GRE decapsulation for stats (Feature 1).
        # stats_pkt = inner packet (stripped of GRE headers).
        # Original pkt is unchanged — caller writes it to PCAP as-is.
        inner_dst_ip = None
        stats_pkt = pkt
        if gre_decap and gre_decap.enabled:
            stats_pkt, was_gre = gre_decap.decapsulate_scapy(pkt)
            if was_gre and hypervisor_mode and stats_pkt.haslayer(IP):
                inner_dst_ip = stats_pkt[IP].dst

        if stats_pkt.haslayer(IP):
            ip = stats_pkt[IP]
            src = ip.src

            # Track IP fragments (MF flag set or fragment offset > 0)
            if ip.flags.MF or ip.frag > 0:
                self.fragment_count += 1

            # Bounded src_ips: only track new IPs if under cap
            if src in self.src_ips:
                self.src_ips[src] += 1
            elif len(self.src_ips) < self.MAX_SRC_IPS:
                self.src_ips[src] = 1
            else:
                # Evict one-hit wonders to make room for new IPs
                self._evict_low_count_ips()
            self._src_ip_hll.add(src)

            # Bounded packet length / TTL samples (use inner packet length)
            if len(self.pkt_lengths) < self.MAX_PKT_SAMPLES:
                self.pkt_lengths.append(len(stats_pkt))
            if len(self.ttl_values) < self.MAX_PKT_SAMPLES:
                self.ttl_values.append(ip.ttl)

            # Bounded per-IP detail tracking
            if src in self.src_ip_detail:
                d = self.src_ip_detail[src]
            elif len(self.src_ip_detail) < self.MAX_SRC_IPS:
                d = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0, "syn": 0, "ack": 0, "bytes": 0, "ttls": set()}
                self.src_ip_detail[src] = d
            else:
                d = None

            if d is not None:
                d["bytes"] += len(stats_pkt)
                if len(d["ttls"]) < self.MAX_TTL_PER_IP:
                    d["ttls"].add(ip.ttl)

            if stats_pkt.haslayer(TCP):
                tcp = stats_pkt[TCP]
                self.dst_ports[tcp.dport] = self.dst_ports.get(tcp.dport, 0) + 1
                self.src_ports[tcp.sport] = self.src_ports.get(tcp.sport, 0) + 1
                if d is not None:
                    d["tcp"] += 1
                flags = tcp.flags
                if flags & 0x02:
                    self.tcp_flags["SYN"] += 1
                    if d is not None: d["syn"] += 1
                if flags & 0x10:
                    self.tcp_flags["ACK"] += 1
                    if d is not None: d["ack"] += 1
                if flags & 0x04:
                    self.tcp_flags["RST"] += 1
                if flags & 0x01:
                    self.tcp_flags["FIN"] += 1
                if flags & 0x08:
                    self.tcp_flags["PSH"] += 1
                if flags & 0x20:
                    self.tcp_flags["URG"] += 1

            elif stats_pkt.haslayer(UDP):
                self.dst_ports[stats_pkt[UDP].dport] = (
                    self.dst_ports.get(stats_pkt[UDP].dport, 0) + 1)
                self.src_ports[stats_pkt[UDP].sport] = (
                    self.src_ports.get(stats_pkt[UDP].sport, 0) + 1)
                if d is not None:
                    d["udp"] += 1

            elif stats_pkt.haslayer(ICMP):
                if d is not None:
                    d["icmp"] += 1

            else:
                # GRE/ESP/IPIP/other protocols
                if d is not None:
                    d["other"] += 1

            if stats_pkt.haslayer(DNS) and stats_pkt[DNS].qr == 0:
                try:
                    qname = stats_pkt[DNS].qd.qname.decode(errors="ignore")
                    if qname in self.dns_queries or len(self.dns_queries) < self.MAX_DNS_QUERIES:
                        self.dns_queries[qname] = self.dns_queries.get(qname, 0) + 1
                except Exception:
                    pass

            # Per-VM inner dst IP tracking (Feature 2)
            if inner_dst_ip:
                if inner_dst_ip in self.inner_dst_ips:
                    self.inner_dst_ips[inner_dst_ip] += 1
                elif len(self.inner_dst_ips) < self.MAX_INNER_IPS:
                    self.inner_dst_ips[inner_dst_ip] = 1
                # Update per-VM protocol detail
                if inner_dst_ip in self.per_vm_detail:
                    vm = self.per_vm_detail[inner_dst_ip]
                elif len(self.per_vm_detail) < self.MAX_INNER_IPS:
                    vm = {"tcp": 0, "udp": 0, "icmp": 0, "bytes": 0, "src_ips": set()}
                    self.per_vm_detail[inner_dst_ip] = vm
                else:
                    vm = None
                if vm is not None:
                    vm["bytes"] += len(stats_pkt)
                    if src not in vm["src_ips"] and len(vm["src_ips"]) < 500:
                        vm["src_ips"].add(src)
                    if stats_pkt.haslayer(TCP):
                        vm["tcp"] += 1
                    elif stats_pkt.haslayer(UDP):
                        vm["udp"] += 1
                    elif stats_pkt.haslayer(ICMP):
                        vm["icmp"] += 1

        if ioc_matcher and pkt.haslayer(Raw):
            hit = ioc_matcher.check(bytes(pkt[Raw].load))
            if hit and len(self.ioc_hits) < self.MAX_IOC_HITS:
                self.ioc_hits.append(hit)

        # Payload signature matching for amplification identification
        if pkt.haslayer(Raw) and len(self.payload_signatures) < 100:
            payload = bytes(pkt[Raw].load[:8])
            for sig, name in _PAYLOAD_SIGS.items():
                if payload.startswith(sig):
                    self.payload_signatures[name] = self.payload_signatures.get(name, 0) + 1
                    break

    def ingest_raw(self, src: str, proto: int, sport: int, dport: int,
                   tcp_flags: int, length: int, ttl: int, frag: bool,
                   payload: bytes = b"", ioc_matcher=None, weight: int = 1) -> None:
        """Record one packet parsed from a tcpdump ring file (no scapy).
        Mirrors _process_packet_unlocked so tcpdump mode gets the same
        protocol, flag, source, port, size and TTL statistics as scapy mode.
        weight > 1 when the ring reader samples every Nth packet."""
        with self._lock:
            w = max(1, int(weight))
            self.total_packets += w
            if frag:
                self.fragment_count += w
            if src in self.src_ips:
                self.src_ips[src] += w
            elif len(self.src_ips) < self.MAX_SRC_IPS:
                self.src_ips[src] = w
            else:
                self._evict_low_count_ips()
            self._src_ip_hll.add(src)
            if len(self.pkt_lengths) < self.MAX_PKT_SAMPLES:
                self.pkt_lengths.append(length)
            if len(self.ttl_values) < self.MAX_PKT_SAMPLES:
                self.ttl_values.append(ttl)
            if src in self.src_ip_detail:
                d = self.src_ip_detail[src]
            elif len(self.src_ip_detail) < self.MAX_SRC_IPS:
                d = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0, "syn": 0, "ack": 0, "bytes": 0, "ttls": set()}
                self.src_ip_detail[src] = d
            else:
                d = None
            if d is not None:
                d["bytes"] += length * w
                if len(d["ttls"]) < self.MAX_TTL_PER_IP:
                    d["ttls"].add(ttl)
            if proto == 6:
                self.dst_ports[dport] = self.dst_ports.get(dport, 0) + w
                self.src_ports[sport] = self.src_ports.get(sport, 0) + w
                if d is not None:
                    d["tcp"] += w
                if tcp_flags & 0x02:
                    self.tcp_flags["SYN"] += w
                    if d is not None: d["syn"] += w
                if tcp_flags & 0x10:
                    self.tcp_flags["ACK"] += w
                    if d is not None: d["ack"] += w
                if tcp_flags & 0x04: self.tcp_flags["RST"] += w
                if tcp_flags & 0x01: self.tcp_flags["FIN"] += w
                if tcp_flags & 0x08: self.tcp_flags["PSH"] += w
                if tcp_flags & 0x20: self.tcp_flags["URG"] += w
            elif proto == 17:
                self.dst_ports[dport] = self.dst_ports.get(dport, 0) + w
                self.src_ports[sport] = self.src_ports.get(sport, 0) + w
                if d is not None:
                    d["udp"] += w
                # DNS query name (standard query, QR=0) to UDP/53
                if dport == 53 and len(payload) > 12 and not (payload[2] & 0x80):
                    try:
                        labels, i = [], 12
                        while i < len(payload) and payload[i] and len(labels) < 20:
                            n = payload[i]
                            labels.append(payload[i + 1:i + 1 + n].decode(errors="ignore"))
                            i += 1 + n
                        qname = ".".join(labels) + "."
                        if qname in self.dns_queries or len(self.dns_queries) < self.MAX_DNS_QUERIES:
                            self.dns_queries[qname] = self.dns_queries.get(qname, 0) + w
                    except Exception:
                        pass
            elif proto == 1:
                if d is not None:
                    d["icmp"] += w
            else:
                if d is not None:
                    d["other"] += w
            if payload:
                if ioc_matcher is not None and len(self.ioc_hits) < self.MAX_IOC_HITS:
                    hit = ioc_matcher.check(payload)
                    if hit:
                        self.ioc_hits.append(hit)
                if len(self.payload_signatures) < 100:
                    head = payload[:8]
                    for sig, name in _PAYLOAD_SIGS.items():
                        if head.startswith(sig):
                            self.payload_signatures[name] = self.payload_signatures.get(name, 0) + w
                            break

    def src_ip_entropy(self) -> float:
        total = sum(self.src_ips.values())
        if total == 0:
            return 0.0
        entropy = 0.0
        for count in self.src_ips.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)
        return round(entropy, 3)

    def ttl_entropy(self) -> float:
        if not self.ttl_values:
            return 0.0
        freq: dict = {}
        for t in self.ttl_values:
            freq[t] = freq.get(t, 0) + 1
        total = len(self.ttl_values)
        entropy = 0.0
        for count in freq.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)
        return round(entropy, 3)

    def spoofing_detected(self) -> bool:
        # Spoofing = high source IP diversity + high TTL entropy (random fake IPs
        # traverse different path lengths producing varied TTLs) + uniform packet
        # characteristics (attack tools produce identical packets from different "sources").
        # The OLD heuristic (low TTL entropy + many IPs) was inverted: that pattern
        # indicates a real botnet (many hosts at similar hop counts), not spoofing.
        if len(self.src_ips) < 500:
            return False
        ttl_ent = self.ttl_entropy()
        src_ent = self.src_ip_entropy()
        # High TTL entropy (>4.0) with high source entropy (>8.0) suggests spoofing
        if ttl_ent > 4.0 and src_ent > 8.0:
            return True
        # Very high source count with near-uniform distribution (each IP sends ~same count)
        if len(self.src_ips) > 5000 and src_ent > 10.0:
            return True
        return False

    def botnet_detected(self) -> bool:
        # Heuristic: many source IPs (raised from 300 to 5000 to avoid flagging
        # legitimate flash crowds from viral events or product launches)
        if len(self.src_ips) > 5000:
            return True
        # IOC-based: any botnet family signature matched
        botnet_keywords = ("mirai", "gafgyt", "bashlite", "mozi", "xorddos",
                           "muhstik", "tsunami", "kaiten", "hajime", "meris",
                           "mantis", "fodcha", "botnet")
        for hit in self.ioc_hits:
            if any(kw in hit.lower() for kw in botnet_keywords):
                return True
        return False

    def blocklist_ratio(self) -> float:
        """Fraction of source IPs that match the threat intel blocklist."""
        if not self.src_ips or not hasattr(self, '_blocklist') or not self._blocklist:
            return 0.0
        matched = sum(1 for ip in self.src_ips if ip in self._blocklist)
        return matched / len(self.src_ips) if self.src_ips else 0.0

    def top_src_ips(self, n: int = 20) -> list:
        total = self.total_packets or 1
        result = []
        for ip, c in heapq.nlargest(n, self.src_ips.items(), key=lambda x: x[1]):
            entry = {"ip": ip, "count": c}
            d = self.src_ip_detail.get(ip)
            if d:
                pct = c / total
                # Confidence scoring: higher = more likely attacker
                conf = 0
                # High packet contribution = likely attacker
                if pct > 0.05: conf += 30
                elif pct > 0.02: conf += 15
                # SYN-only (no ACK) = likely SYN flood source
                if d["tcp"] > 0 and d["ack"] == 0 and d["syn"] > 0:
                    conf += 25
                # Single TTL = likely spoofed
                if len(d["ttls"]) <= 1 and c > 50:
                    conf += 20
                # Pure single-protocol = more suspicious
                protos_used = (1 if d["tcp"] > 0 else 0) + \
                              (1 if d["udp"] > 0 else 0) + \
                              (1 if d["icmp"] > 0 else 0)
                if protos_used == 1 and c > 100:
                    conf += 10
                # Very high packet count (>500 in capture window)
                if c > 500: conf += 15
                elif c > 200: conf += 5
                # Low byte/pkt ratio for UDP = amplification
                avg_pkt = d["bytes"] / max(c, 1)
                if d["udp"] > d["tcp"] and avg_pkt < 100 and c > 100:
                    conf += 10

                conf = min(conf, 100)
                entry["confidence"] = conf
                entry["tcp"] = d["tcp"]
                entry["udp"] = d["udp"]
                entry["icmp"] = d["icmp"]
                entry["ttl_unique"] = len(d["ttls"])
                entry["pct"] = round(pct * 100, 2)
            # Check against threat intel blocklist
            if hasattr(self, '_blocklist') and ip in self._blocklist:
                entry["threat_intel"] = True
                entry["confidence"] = max(entry.get("confidence", 0), 90)
            result.append(entry)
        return result

    def top_dst_ports(self, n: int = 20) -> list:
        return [{"port": p, "count": c}
                for p, c in heapq.nlargest(n, self.dst_ports.items(), key=lambda x: x[1])]

    def top_src_ports(self, n: int = 20) -> list:
        return [{"port": p, "count": c}
                for p, c in heapq.nlargest(n, self.src_ports.items(), key=lambda x: x[1])]

    def protocol_breakdown(self) -> dict:
        """Compute protocol percentages from actual packet inspection (scapy).
        This is authoritative — unlike /proc/net/snmp which misses dropped packets."""
        tcp_total = udp_total = icmp_total = other_total = 0
        for d in self.src_ip_detail.values():
            tcp_total += d["tcp"]
            udp_total += d["udp"]
            icmp_total += d["icmp"]
            other_total += d.get("other", 0)
        grand = tcp_total + udp_total + icmp_total + other_total
        frag_pct = round(self.fragment_count / max(self.total_packets, 1) * 100, 1)
        if grand == 0:
            return {"tcp": 0, "udp": 0, "icmp": 0, "other": 0, "fragments": frag_pct}
        return {
            "tcp": round(tcp_total / grand * 100, 1),
            "udp": round(udp_total / grand * 100, 1),
            "icmp": round(icmp_total / grand * 100, 1),
            "other": round(other_total / grand * 100, 1),
            "fragments": frag_pct,
        }

    def fragment_pct(self) -> float:
        """Percentage of total packets that are IP fragments."""
        if self.total_packets == 0:
            return 0.0
        return round(self.fragment_count / self.total_packets * 100, 1)

    def syn_ratio(self) -> float:
        """SYN ratio from captured TCP flags."""
        total = sum(self.tcp_flags.values())
        return (self.tcp_flags["SYN"] / total) if total > 0 else 0.0

    def pkt_length_histogram(self) -> dict:
        buckets = {"0-64": 0, "65-128": 0, "129-256": 0, "257-512": 0,
                   "513-1024": 0, "1025-1500": 0, "1500+": 0}
        for length in self.pkt_lengths:
            if length <= 64:
                buckets["0-64"] += 1
            elif length <= 128:
                buckets["65-128"] += 1
            elif length <= 256:
                buckets["129-256"] += 1
            elif length <= 512:
                buckets["257-512"] += 1
            elif length <= 1024:
                buckets["513-1024"] += 1
            elif length <= 1500:
                buckets["1025-1500"] += 1
            else:
                buckets["1500+"] += 1
        return buckets

    def ttl_distribution(self) -> dict:
        dist: dict = {}
        for t in self.ttl_values:
            dist[t] = dist.get(t, 0) + 1
        return dict(sorted(dist.items(), key=lambda x: x[1], reverse=True)[:15])

    def avg_pkt_length(self) -> float:
        if not self.pkt_lengths:
            return 0.0
        return round(sum(self.pkt_lengths) / len(self.pkt_lengths), 1)

    def pkt_length_std(self) -> float:
        """Standard deviation of packet lengths. Low std = uniform sizes (attack tool signature)."""
        if len(self.pkt_lengths) < 2:
            return 999.0  # not enough data, return high value (= not uniform)
        avg = sum(self.pkt_lengths) / len(self.pkt_lengths)
        variance = sum((x - avg) ** 2 for x in self.pkt_lengths) / len(self.pkt_lengths)
        return round(variance ** 0.5, 1)

    def dns_query_stats(self) -> dict:
        return {
            "total": sum(self.dns_queries.values()),
            "unique": len(self.dns_queries),
            "top": sorted(self.dns_queries.items(),
                          key=lambda x: x[1], reverse=True)[:10],
        }

    def top_inner_dst_ips(self, n: int = 20) -> list:
        """Top destination IPs inside GRE tunnels (per-VM targets). Feature 2."""
        return [
            {"inner_ip": ip, "count": c}
            for ip, c in sorted(
                self.inner_dst_ips.items(), key=lambda x: x[1], reverse=True
            )[:n]
        ]

    def per_vm_breakdown(self, vm_labels: dict = None) -> list:
        """
        Per-VM traffic breakdown for hypervisor nodes. Feature 2.
        Returns list of per-inner-IP stats, sorted by packet count descending.
        vm_labels: optional {inner_ip: display_name} mapping from config.
        """
        labels = vm_labels or {}
        result = []
        total = max(1, sum(self.inner_dst_ips.values()))
        for ip, count in sorted(
            self.inner_dst_ips.items(), key=lambda x: x[1], reverse=True
        )[:50]:
            vm = self.per_vm_detail.get(ip, {})
            vm_total = max(1, vm.get("tcp", 0) + vm.get("udp", 0) + vm.get("icmp", 0))
            entry = {
                "inner_ip": ip,
                "pps": count,
                "bps": vm.get("bytes", 0),
                "tcp_pct": round(vm.get("tcp", 0) / vm_total * 100, 2),
                "udp_pct": round(vm.get("udp", 0) / vm_total * 100, 2),
                "icmp_pct": round(vm.get("icmp", 0) / vm_total * 100, 2),
                "src_ip_count": len(vm.get("src_ips", set())),
            }
            label = labels.get(ip)
            if label:
                entry["label"] = label
            result.append(entry)
        return result

    def top_attacked_vm(self) -> str:
        """Return the inner dst IP with the most traffic — the primary attack target. Feature 2."""
        if not self.inner_dst_ips:
            return ""
        return max(self.inner_dst_ips.items(), key=lambda x: x[1])[0]


# ---------------------------------------------------------------------------
# IOC Matcher
# ---------------------------------------------------------------------------

class IOCMatcher:
    def __init__(self):
        self.patterns: list = []

    def load(self, patterns: list) -> None:
        self.patterns = patterns
        logger.info("Loaded %d IOC patterns", len(patterns))

    def check(self, payload: bytes) -> Optional[str]:
        for p in self.patterns:
            try:
                if p["pattern"].encode() in payload:
                    return f"{p['attack_name']}:{p['attack_family']}"
            except Exception:
                continue
        return None


# ---------------------------------------------------------------------------
# GRE Decapsulator (Feature 1: GRE Encapsulation Traffic Deduplication)
# ---------------------------------------------------------------------------

class GREDecapsulator:
    """
    Strips GRE encapsulation before counting bytes/PPS for traffic stats.

    Protocol: IP protocol 47 (GRE, RFC 2784/2890/3931)

    Why this matters: On GRE tunnel interfaces the same traffic appears at
    multiple layers — outer IP+GRE wrapper + inner payload. Without stripping,
    bandwidth and PPS stats are inflated by 10-25% (GRE/IP header overhead)
    or more with nested GRE.

    PCAP forensics are NEVER stripped — the full original packet with all
    encapsulation headers is always written to disk for forensic analysis.

    Handles:
    - Single GRE (standard hosting provider setup)
    - Nested GRE-in-GRE (double/triple encapsulation, rare but real)
    - Mixed traffic: non-GRE packets pass through unchanged
    - Malformed GRE: falls back to original packet safely
    """

    GRE_PROTO = 47  # IP protocol number for GRE

    def __init__(self, max_depth: int = 3):
        self.max_depth = max_depth
        self.enabled = False
        # Stats for overhead ratio calculation (reset each tick)
        self._outer_bytes = 0
        self._inner_bytes = 0
        self._gre_pkt_count = 0
        self._total_pkt_count = 0

    def decapsulate_scapy(self, pkt):
        """
        Strip GRE layers from a Scapy packet for stats.
        Returns (inner_pkt, was_gre).
        Original pkt is unchanged — caller passes original to PCAP.
        """
        self._total_pkt_count += 1

        if not SCAPY_AVAILABLE or not pkt.haslayer(GRE):
            return pkt, False

        self._gre_pkt_count += 1
        outer_len = len(pkt)

        # Strip up to max_depth GRE layers
        inner = pkt
        for _ in range(self.max_depth):
            if not inner.haslayer(GRE):
                break
            inner = inner[GRE].payload

        inner_len = len(inner)
        self._outer_bytes += outer_len
        self._inner_bytes += inner_len
        return inner, True

    def decapsulate_raw(self, data: bytes):
        """
        Strip GRE from raw packet bytes (no Scapy dependency).
        Used in tcpdump mode for BPS correction calculations.
        Returns (inner_bytes, was_gre).
        """
        self._total_pkt_count += 1
        original = data

        for _ in range(self.max_depth):
            if len(data) < 24:  # min: 20 IP + 4 GRE
                break
            # Validate IP version nibble (must be 4 for IPv4)
            if (data[0] >> 4) != 4:
                break
            # Parse IP header length and protocol
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or ihl > 60:  # valid IHL range: 20-60 bytes
                break
            if len(data) < ihl + 4:
                break
            proto = data[9]
            if proto != self.GRE_PROTO:
                break
            gre_flags = struct.unpack('!H', data[ihl:ihl + 2])[0]
            gre_hdr_len = 4
            if gre_flags & 0x8000:  # Checksum + reserved (4 bytes)
                gre_hdr_len += 4
            if gre_flags & 0x2000:  # Key field (4 bytes)
                gre_hdr_len += 4
            if gre_flags & 0x1000:  # Sequence number (4 bytes)
                gre_hdr_len += 4
            inner_start = ihl + gre_hdr_len
            if inner_start >= len(data):
                break
            inner_data = data[inner_start:]
            # Validate inner packet is IP before continuing recursion
            if len(inner_data) < 20 or (inner_data[0] >> 4) != 4:
                break
            data = inner_data

        was_gre = data is not original
        if was_gre:
            self._gre_pkt_count += 1
            self._outer_bytes += len(original)
            self._inner_bytes += len(data)
        return data, was_gre

    @property
    def overhead_ratio(self) -> float:
        """Fraction of bytes that are GRE encapsulation overhead (0.0–1.0)."""
        if self._outer_bytes == 0:
            return 0.0
        return max(0.0, (self._outer_bytes - self._inner_bytes) / self._outer_bytes)

    @property
    def gre_traffic_ratio(self) -> float:
        """Fraction of packets that are GRE-encapsulated (0.0–1.0)."""
        if self._total_pkt_count == 0:
            return 0.0
        return self._gre_pkt_count / self._total_pkt_count

    def reset_window(self) -> None:
        """Reset per-window stats (call each metrics tick)."""
        self._outer_bytes = 0
        self._inner_bytes = 0
        self._gre_pkt_count = 0
        self._total_pkt_count = 0


def detect_gre_interface(iface: str) -> bool:
    """
    Return True if the given interface is a GRE tunnel.
    Uses `ip -d link show` which shows interface type metadata.
    Safe to call on any interface — returns False if indeterminate.
    """
    try:
        import subprocess
        out = subprocess.run(
            ["ip", "-d", "link", "show", iface],
            capture_output=True, text=True, timeout=5,
        )
        lower = out.stdout.lower()
        return any(t in lower for t in ("gre ", "gre\n", "gretap", "ip6gre", "ip6gretap"))
    except Exception:
        return False


def detect_gre_tunnels() -> list:
    """
    Enumerate active GRE tunnel interfaces and their endpoints.
    Returns list of dicts: [{name, remote, local, type}, ...]
    Uses `ip tunnel show` (iproute2, standard on all modern Linux).
    """
    tunnels = []
    try:
        import subprocess
        # ip tunnel show lists all GRE/IPIP tunnels with remote+local
        out = subprocess.run(
            ["ip", "tunnel", "show"],
            capture_output=True, text=True, timeout=5,
        )
        for line in out.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            # Pattern: "gre1: ip/gre remote 203.0.113.1 local 192.0.2.1 ..."
            m = re.match(
                r'(\S+):\s+(ip[/\w]*)(?:/gre|6gre)?\s+remote\s+([\d.a-fA-F:]+)\s+local\s+([\d.a-fA-F:]+)',
                line, re.I,
            )
            if m:
                tunnels.append({
                    "name":      m.group(1),
                    "type":      m.group(2),
                    "remote_ip": m.group(3),
                    "local_ip":  m.group(4),
                })
    except Exception as exc:
        logger.debug("GRE tunnel detection failed: %s", exc)
    return tunnels


# ---------------------------------------------------------------------------
# PCAP Capture
# ---------------------------------------------------------------------------

class RingTailer:
    """Packet statistics for tcpdump mode, read from the tail of the ring files.

    tcpdump never hands packets to Python, so without this the analyser stays
    empty and classification, source IPs, ports, packet sizes and TTLs fall
    back to kernel counters or nothing. Each call reads at most a fixed number
    of bytes from the end of the newest ring file, finds the first complete
    record in that slice and parses forward (raw struct parsing, no scapy).
    The cost is the same at 1,000 or 10,000,000 packets per second, so it can
    never hold up the detection loop."""

    TAIL_BYTES = 2 * 1024 * 1024
    MAX_PACKETS = 20000

    def __init__(self, pcap: "PcapCapture"):
        self.pcap = pcap
        self._last_fed_ts = 0.0
        self._local_ips: set = set()
        self._local_ips_at = 0.0

    def local_ips(self) -> set:
        """Addresses on this host. tcpdump records both directions, and the
        host's own replies (RSTs, ICMP unreachables) must not count as attack
        traffic or be listed as an attacker. Refreshed every 5 minutes."""
        if time.time() - self._local_ips_at < 300 and self._local_ips:
            return self._local_ips
        ips = set()
        try:
            import subprocess
            out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True,
                                 text=True, timeout=3).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
                    ips.add(parts[3].split("/")[0])
        except Exception:
            pass
        self._local_ips = ips
        self._local_ips_at = time.time()
        return ips

    @staticmethod
    def _open_header(f):
        import struct
        hdr = f.read(24)
        if len(hdr) < 24:
            return None
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):
            endian = "<"
        elif magic in (0xd4c3b2a1, 0x4d3cb2a1):
            endian = ">"
        else:
            return None
        nsec = magic in (0xa1b23c4d, 0x4d3cb2a1)
        linktype = struct.unpack(endian + "I", hdr[20:24])[0]
        return endian, linktype, nsec

    @staticmethod
    def parse_packet(data: bytes, linktype: int):
        """Return (src, proto, sport, dport, flags, ip_len, ttl, frag, payload)
        for an IPv4 or IPv6 packet, or None."""
        import struct
        import socket as _sock
        if linktype == 1:            # Ethernet
            if len(data) < 14:
                return None
            off = 12
            etype = struct.unpack("!H", data[off:off + 2])[0]
            off = 14
            while etype in (0x8100, 0x88a8) and len(data) >= off + 4:
                etype = struct.unpack("!H", data[off + 2:off + 4])[0]
                off += 4
        elif linktype == 113:        # Linux cooked (SLL)
            if len(data) < 16:
                return None
            etype = struct.unpack("!H", data[14:16])[0]
            off = 16
        elif linktype == 276:        # Linux cooked v2 (SLL2)
            if len(data) < 20:
                return None
            etype = struct.unpack("!H", data[0:2])[0]
            off = 20
        elif linktype in (101, 12, 228, 229):  # raw IP
            if not data:
                return None
            etype = 0x0800 if (data[0] >> 4) == 4 else 0x86DD
            off = 0
        else:
            return None
        if etype == 0x0800:
            if len(data) < off + 20:
                return None
            vihl = data[off]
            ihl = (vihl & 0x0F) * 4
            ip_len = struct.unpack("!H", data[off + 2:off + 4])[0]
            fl = struct.unpack("!H", data[off + 6:off + 8])[0]
            frag = bool(fl & 0x2000) or (fl & 0x1FFF) > 0
            ttl = data[off + 8]
            proto = data[off + 9]
            src = _sock.inet_ntoa(data[off + 12:off + 16])
            l4 = off + ihl
            first_frag = (fl & 0x1FFF) == 0
        elif etype == 0x86DD:
            if len(data) < off + 40:
                return None
            ip_len = struct.unpack("!H", data[off + 4:off + 6])[0] + 40
            proto = data[off + 6]
            ttl = data[off + 7]
            src = _sock.inet_ntop(_sock.AF_INET6, data[off + 8:off + 24])
            l4 = off + 40
            frag = proto == 44
            first_frag = True
            if proto == 44 and len(data) >= l4 + 8:
                proto = data[l4]
                first_frag = (struct.unpack("!H", data[l4 + 2:l4 + 4])[0] >> 3) == 0
                l4 += 8
            if proto == 58:
                proto = 1           # count ICMPv6 with ICMP
        else:
            return None
        sport = dport = flags = 0
        payload = b""
        if first_frag and proto == 6 and len(data) >= l4 + 14:
            sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
            flags = data[l4 + 13]
            doff = (data[l4 + 12] >> 4) * 4
            payload = data[l4 + doff:l4 + doff + 256]
        elif first_frag and proto == 17 and len(data) >= l4 + 8:
            sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
            payload = data[l4 + 8:l4 + 8 + 256]
        return src, proto, sport, dport, flags, ip_len, ttl, frag, payload

    @staticmethod
    def _plausible(buf, off: int, endian: str, nsec: bool, now: int) -> int:
        """Return incl_len if a record header at off looks real, else -1."""
        import struct
        if off + 16 > len(buf):
            return -1
        ts, frac, incl, orig = struct.unpack_from(endian + "IIII", buf, off)
        if not (now - 300 <= ts <= now + 60):
            return -1
        if frac >= (1000000000 if nsec else 1000000):
            return -1
        if incl == 0 or incl > 262144 or orig < incl or orig > 262144:
            return -1
        return incl

    def sample(self, since_ts: float = 0.0, max_packets: int = 0) -> list:
        """Parse up to MAX_PACKETS records from the tail of the newest ring
        files. Returns [(ts, parsed_tuple)] in time order."""
        import glob as _glob
        import struct
        ring_dir = self.pcap._ring_dir
        if not ring_dir:
            return []
        try:
            files = sorted(_glob.glob(os.path.join(ring_dir, "ring*")),
                           key=lambda f: os.path.getmtime(f))
        except OSError:
            return []
        now = int(time.time())
        out: list = []
        cap = max_packets or self.MAX_PACKETS
        budget = self.TAIL_BYTES if cap >= self.MAX_PACKETS else max(65536, cap * 120)
        for path in reversed(files[-2:]):     # newest first, at most two files
            if budget <= 0 or len(out) >= cap:
                break
            try:
                with open(path, "rb") as f:
                    h = self._open_header(f)
                    if h is None:
                        continue
                    endian, linktype, nsec = h
                    size = os.path.getsize(path)
                    start = max(24, size - budget)
                    f.seek(start)
                    buf = f.read(size - start)
            except OSError:
                continue
            budget -= len(buf)
            off = 0
            if start > 24:
                # Mid-file: find an offset where three consecutive headers chain.
                found = -1
                limit = min(len(buf), 300000)
                while off < limit:
                    n1 = self._plausible(buf, off, endian, nsec, now)
                    if n1 >= 0:
                        o2 = off + 16 + n1
                        n2 = self._plausible(buf, o2, endian, nsec, now)
                        if n2 >= 0 and self._plausible(buf, o2 + 16 + n2, endian, nsec, now) >= 0:
                            found = off
                            break
                    off += 1
                if found < 0:
                    continue
                off = found
            recs = []
            while off + 16 <= len(buf):
                ts, frac, incl, _orig = struct.unpack_from(endian + "IIII", buf, off)
                if incl > 262144 or off + 16 + incl > len(buf):
                    break
                t = ts + frac / (1e9 if nsec else 1e6)
                if t > since_ts:
                    recs.append((t, off + 16, incl))
                off += 16 + incl
            local = self.local_ips()
            for t, o, n in recs[-(cap - len(out)):]:
                pkt = self.parse_packet(bytes(buf[o:o + n]), linktype)
                if pkt is not None and pkt[0] not in local:
                    out.append((t, pkt))
        out.sort(key=lambda x: x[0])
        return out

    def window(self, seconds: int = 5, max_packets: int = 0) -> dict:
        """Protocol, flag, source and port counts for the last `seconds`."""
        out = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0, "syn": 0, "ack": 0,
               "src": {}, "dport": {}, "packets": 0}
        for _t, pkt in self.sample(since_ts=time.time() - seconds, max_packets=max_packets):
            src, proto, _sport, dport, flags, _l, _ttl, _frag, _pl = pkt
            key = "tcp" if proto == 6 else "udp" if proto == 17 else "icmp" if proto == 1 else "other"
            out[key] += 1
            out["packets"] += 1
            if proto == 6:
                if flags & 0x02: out["syn"] += 1
                if flags & 0x10: out["ack"] += 1
            out["src"][src] = out["src"].get(src, 0) + 1
            if dport:
                out["dport"][dport] = out["dport"].get(dport, 0) + 1
        return out

    def feed_analyser(self, packets_since: float) -> int:
        """Sample the packets written since the last call and add them to the
        analyser, each weighted so the totals match the packet count the
        kernel saw (`packets_since`). Returns the number of packets parsed."""
        since = self._last_fed_ts or (time.time() - 5)
        sampled = self.sample(since_ts=since)
        if not sampled:
            return 0
        self._last_fed_ts = sampled[-1][0]
        weight = max(1, int(round(packets_since / len(sampled)))) if packets_since > 0 else 1
        analyser, ioc = self.pcap.analyser, self.pcap.ioc_matcher
        for _t, pkt in sampled:
            src, proto, sport, dport, flags, ip_len, ttl, frag, payload = pkt
            analyser.ingest_raw(src, proto, sport, dport, flags, ip_len, ttl, frag,
                                payload, ioc, weight=weight)
        return len(sampled)

    def reset(self) -> None:
        self._last_fed_ts = time.time() - 5


class PcapCapture:
    def __init__(self, cfg: dict, iface: str, analyser: TrafficAnalyser,
                 ioc_matcher: IOCMatcher, gre_decap: "GREDecapsulator" = None,
                 hypervisor_mode: bool = False):
        self.pcap_mode = cfg.get("pcap_mode", "tcpdump")
        self.enabled = cfg.get("pcap_enabled", True) and (SCAPY_AVAILABLE or self.pcap_mode == "tcpdump")

        # Warn loudly when scapy mode is configured but scapy isn't installed
        if self.pcap_mode == "scapy" and not SCAPY_AVAILABLE and cfg.get("pcap_enabled", True):
            self._scapy_unavailable(cfg.get("_config_path", CONFIG_PATH))

        self.config_path = cfg.get("_config_path", CONFIG_PATH)
        self.pcap_dir = cfg.get("pcap_dir", "/var/lib/ftagent/pcaps")
        self.snaplen = cfg.get("pcap_snaplen", 0)  # 0 = full packet, or set to e.g. 256 for high-traffic links
        self.iface = iface
        self._tcpdump_proc = None
        self._ring_dir = None
        self.tailer = RingTailer(self)
        self.analyser = analyser
        self.ioc_matcher = ioc_matcher
        self._gre_decap = gre_decap
        self._hypervisor_mode = hypervisor_mode
        # In Scapy mode, each packet object can be 1-50KB in memory.
        # Keep ring buffer small (200) to limit memory to ~5-10MB.
        # tcpdump mode writes to disk files, so this buffer is only used
        # as a fallback for pre-attack packet capture in Scapy mode.
        _ring_size = 200 if self.pcap_mode == "scapy" else 1000
        self.ring_buffer: collections.deque = collections.deque(maxlen=_ring_size)
        self._ring_lock = threading.Lock()
        self.capture_packets: list = []
        self._capture_lock = threading.Lock()
        self.capturing = False
        self.max_capture = 10000
        self._thread = None
        self._stop_event = threading.Event()
        self._pkt_counter = 0
        self._analyse_every = 10  # deep-analyse every Nth packet during capture
        # Retention / disk-cap settings
        self.retention_days = cfg.get("pcap_retention_days", 7)
        self.max_disk_mb = cfg.get("pcap_max_disk_mb", 2000)  # 2 GB default cap
        self._last_cleanup = 0.0

    def background_ring(self, shutdown: threading.Event) -> None:
        if not self.enabled:
            return

        if self.pcap_mode == "tcpdump":
            self._background_ring_tcpdump(shutdown)
        else:
            self._background_ring_scapy(shutdown)

    def _tcpdump_unavailable(self, reason: str) -> None:
        """Handle tcpdump being unavailable — warn the user, prompt to disable
        pcap or let them fix it.  Never silently fall back to scapy."""
        border = "=" * 72
        msg = f"""
{border}
  PCAP CAPTURE UNAVAILABLE — tcpdump could not be started
{border}

  Reason: {reason}

  Your pcap_mode is set to "tcpdump", which is the recommended mode for
  servers handling significant traffic.  tcpdump captures packets at
  native speed with near-zero CPU overhead.

  The alternative "scapy" mode processes every packet in Python and WILL
  cause extremely high CPU usage (90%+) on busy servers — such as game
  servers, proxies, or anything above a few thousand packets/sec.
  If you still want to use scapy, you can change pcap_mode to "scapy"
  in your config file:  {self.config_path}

  You can also ingest traffic data from an upstream router or switch
  using our built-in flow collector instead of local packet capture.
  We support sFlow, NetFlow v5, NetFlow v9, and IPFIX.
  Enable it in your config with "flow_enabled": true — see docs for
  details.

{border}
"""
        # Log it so it always appears in journalctl / log file
        for line in msg.strip().splitlines():
            logger.error(line)

        # Interactive prompt — if stdin is available, let the user choose.
        # In daemon/systemd context this will fall through to disabling pcap.
        try:
            if sys.stdin is not None and sys.stdin.isatty():
                print(msg, file=sys.stderr)
                print(
                    "  WARNING: Disabling packet capture removes a core feature\n"
                    "  of the Flowtriq agent.  Attack analysis, traffic fingerprinting,\n"
                    "  and PCAP evidence collection will all be unavailable.\n"
                    "  This will severely limit our ability to analyze and mitigate attacks.\n",
                    file=sys.stderr,
                )
                answer = input("  Disable packet capture and continue without it? [y/N] ").strip().lower()
                if answer == "y":
                    logger.warning("Packet capture disabled by user — running without PCAP")
                    print("\n  Packet capture disabled.  The agent will continue running but\n"
                          "  attack analysis capabilities are severely reduced.\n",
                          file=sys.stderr)
                    self.enabled = False
                    return
                else:
                    logger.error("User chose not to disable pcap — exiting so tcpdump can be fixed")
                    print("\n  Please install tcpdump and restart the agent.\n"
                          "  On Debian/Ubuntu:  apt-get install -y tcpdump\n"
                          "  On RHEL/CentOS:    yum install -y tcpdump\n"
                          "  On Alpine:         apk add tcpdump\n",
                          file=sys.stderr)
                    os._exit(1)
            else:
                # Non-interactive (systemd, nohup, etc.) — cannot prompt, disable pcap
                logger.error(
                    "Non-interactive session — disabling packet capture.  "
                    "Install tcpdump and restart the agent to restore full functionality."
                )
                self.enabled = False
        except (EOFError, OSError):
            logger.error(
                "Cannot prompt for input — disabling packet capture.  "
                "Install tcpdump and restart the agent to restore full functionality."
            )
            self.enabled = False

    def _scapy_unavailable(self, config_path: str) -> None:
        """Handle scapy mode configured but scapy not installed.
        Mirrors the tcpdump diagnostic so the user knows exactly what happened."""
        border = "=" * 72
        msg = f"""
{border}
  PCAP CAPTURE UNAVAILABLE - scapy is not installed
{border}

  Your pcap_mode is set to "scapy" but the scapy package is not installed.
  Packet captures will be DISABLED until scapy is installed.

  To fix this, run:
      pip install scapy

  Or switch to tcpdump mode in {config_path}:
      "pcap_mode": "tcpdump"

  tcpdump must be installed:
      apt install tcpdump    (Debian/Ubuntu)
      yum install tcpdump    (RHEL/CentOS)
      apk add tcpdump        (Alpine)

  You can also ingest traffic data from an upstream router or switch
  using our built-in flow collector instead of local packet capture.
  We support sFlow, NetFlow v5, NetFlow v9, and IPFIX.
  Enable it in your config with "flow_enabled": true.

{border}
"""
        # Log it so it always appears in journalctl / log file
        for line in msg.strip().splitlines():
            logger.warning(line)

        # Also print to stderr for immediate visibility during startup
        try:
            print(msg, file=sys.stderr)
        except Exception:
            pass

    def _cleanup_ring_dir(self, keep_latest: int = 3) -> None:
        """Hard-enforce ring buffer size: keep only the newest `keep_latest`
        files and delete everything else.  Called on startup, before each
        tcpdump restart, and periodically from cleanup_pcaps()."""
        ring_dir = getattr(self, '_ring_dir', None)
        if not ring_dir:
            ring_dir = os.path.join(self.pcap_dir, "_ring")
        try:
            ring_path = Path(ring_dir)
            if not ring_path.is_dir():
                return
            files = sorted(ring_path.glob("*.pcap"), key=lambda f: f.stat().st_mtime)
            to_delete = files[:-keep_latest] if len(files) > keep_latest else []
            for f in to_delete:
                try:
                    sz = f.stat().st_size
                    f.unlink()
                    logger.info("Ring cleanup: deleted %s (%.1f MB)", f.name, sz / 1048576)
                except OSError:
                    pass
            if to_delete:
                logger.info("Ring cleanup: removed %d old file(s), kept %d",
                            len(to_delete), min(len(files), keep_latest))
        except Exception as exc:
            logger.error("Ring cleanup error: %s", exc)

    def _background_ring_tcpdump(self, shutdown: threading.Event) -> None:
        """Use tcpdump for continuous capture. Native speed, near-zero CPU.
        Rotates files every 30s, keeps last 3 as a ring buffer.
        Full-fidelity capture of every packet at any PPS."""
        import subprocess
        ring_dir = os.path.join(self.pcap_dir, "_ring")
        os.makedirs(ring_dir, mode=0o700, exist_ok=True)
        os.chmod(ring_dir, 0o700)
        self._ring_dir = ring_dir

        # Clean up any orphaned ring files from previous runs on startup
        self._cleanup_ring_dir(keep_latest=3)

        ring_file = os.path.join(ring_dir, "ring_%Y%m%d_%H%M%S.pcap")
        snaplen = str(self.snaplen) if self.snaplen else "0"
        tcpdump_cmd = [
            "tcpdump", "-i", self.iface, "-w", ring_file,
            # No -W: with -G, "-W 3" makes tcpdump exit after three files, so the
            # ring had a capture gap every 90 seconds and the pre-attack buffer was
            # often empty. _cleanup_ring_dir keeps the newest three files instead.
            "-G", "30", "-s", snaplen, "-q",
            "-Z", "root",  # Don't drop privileges — ring dir is root-owned 0700
        ]

        logger.info("PCAP ring buffer active on %s (tcpdump mode)", self.iface)
        try:
            import subprocess

            # Auto-install tcpdump if not present (it's a prerequisite)
            # Use shutil.which instead of shell `which` — more reliable under systemd
            # where PATH may be restricted
            import shutil
            if not shutil.which("tcpdump"):
                logger.info("tcpdump not found, attempting to install...")
                installed = False
                for pm_cmd in [
                    ["apt-get", "install", "-y", "tcpdump"],
                    ["yum", "install", "-y", "tcpdump"],
                    ["dnf", "install", "-y", "tcpdump"],
                    ["apk", "add", "tcpdump"],
                    ["pacman", "-S", "--noconfirm", "tcpdump"],
                ]:
                    try:
                        r = subprocess.run(pm_cmd, capture_output=True, timeout=60)
                        if r.returncode == 0:
                            logger.info("tcpdump installed via %s", pm_cmd[0])
                            installed = True
                            break
                    except (FileNotFoundError, subprocess.TimeoutExpired):
                        continue
                if not installed:
                    self._tcpdump_unavailable(
                        "tcpdump is not installed and automatic installation failed.  "
                        "Install it manually (e.g. apt-get install tcpdump) and restart the agent."
                    )
                    return

            # Auto-install mergecap for PCAP merging
            if not shutil.which("mergecap"):
                for pm_cmd in [
                    ["apt-get", "install", "-y", "wireshark-common"],
                    ["yum", "install", "-y", "wireshark-cli"],
                    ["dnf", "install", "-y", "wireshark-cli"],
                ]:
                    try:
                        r = subprocess.run(pm_cmd, capture_output=True, timeout=120)
                        if r.returncode == 0:
                            logger.info("mergecap installed via %s", pm_cmd[0])
                            break
                    except (FileNotFoundError, subprocess.TimeoutExpired):
                        continue

            self._tcpdump_proc = subprocess.Popen(
                tcpdump_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            _restarts = 0
            _last_start = time.monotonic()
            while not shutdown.is_set():
                shutdown.wait(1)
                if self._tcpdump_proc.poll() is not None:
                    _ran_for = time.monotonic() - _last_start
                    _exit_code = self._tcpdump_proc.returncode
                    # Normal rotation: tcpdump -G exits cleanly after each interval
                    if _exit_code == 0 and _ran_for >= 20:
                        _restarts = 0  # reset — this was a healthy rotation, not a crash
                    else:
                        logger.warning("tcpdump exited (code %d, ran %.0fs)",
                                       _exit_code, _ran_for)
                        _stderr_out = ""
                        try:
                            _stderr_out = self._tcpdump_proc.stderr.read().decode(errors='replace').strip()
                        except Exception:
                            pass
                        if _stderr_out:
                            logger.warning("tcpdump stderr: %s", _stderr_out[:500])
                        _restarts += 1
                    if _restarts > 5:
                        self._tcpdump_unavailable(
                            f"tcpdump crashed {_restarts} times consecutively.  "
                            "It may be incompatible with this system or missing permissions."
                        )
                        return
                    # Fully reap the old process before spawning a new one
                    try:
                        self._tcpdump_proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        self._tcpdump_proc.kill()
                        self._tcpdump_proc.wait(timeout=3)
                    # Exponential backoff: 5s, 10s, 20s, 40s, ...
                    _backoff = min(5 * (2 ** (_restarts - 1)), 60)
                    shutdown.wait(_backoff)
                    if not shutdown.is_set():
                        # Clean orphaned files before restart
                        self._cleanup_ring_dir(keep_latest=3)
                        logger.info("Restarting tcpdump (attempt %d, backoff %ds)...",
                                    _restarts, _backoff)
                        self._tcpdump_proc = subprocess.Popen(
                            tcpdump_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE)
                        _last_start = time.monotonic()

            self._tcpdump_proc.terminate()
            try:
                self._tcpdump_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._tcpdump_proc.kill()

        except FileNotFoundError:
            self._tcpdump_unavailable(
                "tcpdump binary not found on this system."
            )
        except Exception as exc:
            self._tcpdump_unavailable(f"Unexpected error starting tcpdump: {exc}")

    def _background_ring_scapy(self, shutdown: threading.Event) -> None:
        """Scapy sniff mode — per-packet Python analysis. Only runs when
        pcap_mode is explicitly set to 'scapy' in the config."""
        logger.warning("PCAP ring buffer active on %s (scapy mode — high CPU on busy servers)", self.iface)
        try:
            sniff(iface=self.iface, prn=self._ring_cb, store=False,
                  stop_filter=lambda _: shutdown.is_set())
        except Exception as exc:
            logger.warning("Ring buffer sniff error: %s", exc)

    def _ring_cb(self, pkt) -> None:
        with self._ring_lock:
            self.ring_buffer.append(pkt)
        if self.capturing and len(self.capture_packets) < self.max_capture:
            with self._capture_lock:
                self.capture_packets.append(pkt)  # always store original (unstripped) for forensics
            self._pkt_counter += 1
            if self._pkt_counter % self._analyse_every == 0:
                self.analyser.process_packet(
                    pkt, self.ioc_matcher,
                    gre_decap=self._gre_decap,
                    hypervisor_mode=self._hypervisor_mode,
                )

    def sample_tcp_flags_from_ring(self, max_packets: int = 5000) -> dict:
        """Parse TCP flags from the latest ring pcap file (tcpdump mode).
        Returns flag counts dict. Uses raw struct parsing, no scapy needed.
        Samples up to max_packets TCP packets to keep CPU bounded."""
        flags = {"SYN": 0, "ACK": 0, "RST": 0, "FIN": 0, "PSH": 0, "URG": 0}
        if self.pcap_mode != "tcpdump" or not self._ring_dir:
            return flags
        import glob as _glob
        import struct
        ring_files = sorted(
            _glob.glob(os.path.join(self._ring_dir, "ring*")),
            key=lambda f: os.path.getmtime(f), reverse=True)
        # Also check capture dir if we have one (attack-time pcap)
        if hasattr(self, '_tcpdump_capture_dir') and self._tcpdump_capture_dir:
            cap_files = sorted(
                _glob.glob(os.path.join(self._tcpdump_capture_dir, "*.pcap")),
                key=lambda f: os.path.getmtime(f), reverse=True)
            ring_files = cap_files + ring_files
        tcp_count = 0
        for pcap_path in ring_files[:3]:  # at most 3 files
            try:
                with open(pcap_path, "rb") as f:
                    hdr = f.read(24)
                    if len(hdr) < 24:
                        continue
                    magic = struct.unpack("<I", hdr[:4])[0]
                    if magic == 0xa1b2c3d4:
                        endian = "<"
                    elif magic == 0xd4c3b2a1:
                        endian = ">"
                    else:
                        continue
                    link_type = struct.unpack(endian + "I", hdr[20:24])[0]
                    # 1 = Ethernet, 113 = Linux cooked capture (SLL)
                    if link_type == 1:
                        l2_skip = 14
                    elif link_type == 113:
                        l2_skip = 16
                    else:
                        continue
                    while tcp_count < max_packets:
                        rec_hdr = f.read(16)
                        if len(rec_hdr) < 16:
                            break
                        incl_len, orig_len = struct.unpack(endian + "II", rec_hdr[8:16])
                        pkt_data = f.read(incl_len)
                        if len(pkt_data) < incl_len:
                            break
                        # Parse Ethernet/SLL -> IP -> TCP
                        if len(pkt_data) < l2_skip + 20:
                            continue
                        # Check EtherType (or SLL protocol) for IPv4
                        if link_type == 1:
                            ethertype = struct.unpack("!H", pkt_data[12:14])[0]
                            # Skip 802.1Q VLAN tag
                            offset = l2_skip
                            if ethertype == 0x8100 and len(pkt_data) >= l2_skip + 4:
                                ethertype = struct.unpack("!H", pkt_data[l2_skip + 2:l2_skip + 4])[0]
                                offset = l2_skip + 4
                            if ethertype != 0x0800:
                                continue
                        else:
                            proto_type = struct.unpack("!H", pkt_data[14:16])[0]
                            offset = l2_skip
                            if proto_type != 0x0800:
                                continue
                        if len(pkt_data) < offset + 20:
                            continue
                        ip_byte0 = pkt_data[offset]
                        ihl = (ip_byte0 & 0x0F) * 4
                        protocol = pkt_data[offset + 9]
                        if protocol != 6:  # not TCP
                            continue
                        tcp_offset = offset + ihl
                        if len(pkt_data) < tcp_offset + 14:
                            continue
                        tcp_flags_byte = pkt_data[tcp_offset + 13]
                        if tcp_flags_byte & 0x02:
                            flags["SYN"] += 1
                        if tcp_flags_byte & 0x10:
                            flags["ACK"] += 1
                        if tcp_flags_byte & 0x04:
                            flags["RST"] += 1
                        if tcp_flags_byte & 0x01:
                            flags["FIN"] += 1
                        if tcp_flags_byte & 0x08:
                            flags["PSH"] += 1
                        if tcp_flags_byte & 0x20:
                            flags["URG"] += 1
                        tcp_count += 1
            except Exception as exc:
                logger.debug("Ring pcap flag sampling error on %s: %s", pcap_path, exc)
        return flags

    # Max total size for pre-attack ring snapshot: 100MB
    # This prevents copying multi-GB ring files on high-traffic links
    _MAX_RING_SNAPSHOT_BYTES = 100 * 1024 * 1024

    def start_capture(self, incident_uuid: str = "",
                       api_client=None) -> None:
        if self.pcap_mode == "tcpdump":
            import subprocess
            self._tcpdump_capture_dir = os.path.join(self.pcap_dir, f"_capture_{incident_uuid[:8]}")
            os.makedirs(self._tcpdump_capture_dir, exist_ok=True)

            # Snapshot pre-attack ring files (if ring buffer is active)
            if self._ring_dir:
                import glob
                import shutil as _shutil
                ring_files = sorted(
                    glob.glob(os.path.join(self._ring_dir, "ring*")),
                    key=lambda f: os.path.getmtime(f), reverse=True)
                copied_bytes = 0
                for rf in ring_files:
                    try:
                        rf_size = os.path.getsize(rf)
                        if copied_bytes + rf_size > self._MAX_RING_SNAPSHOT_BYTES:
                            if copied_bytes == 0:
                                # At least copy one ring file even if oversized, but truncate it
                                dst = os.path.join(self._tcpdump_capture_dir, os.path.basename(rf))
                                with open(rf, "rb") as src_f, open(dst, "wb") as dst_f:
                                    remaining = self._MAX_RING_SNAPSHOT_BYTES
                                    while remaining > 0:
                                        chunk = src_f.read(min(65536, remaining))
                                        if not chunk:
                                            break
                                        dst_f.write(chunk)
                                        remaining -= len(chunk)
                                copied_bytes = self._MAX_RING_SNAPSHOT_BYTES
                            break
                        _shutil.copy2(rf, self._tcpdump_capture_dir)
                        copied_bytes += rf_size
                    except Exception:
                        pass

            # Start a dedicated tcpdump for this incident (works even when
            # _ring_dir is None, e.g. lazy PCAP where the ring buffer thread
            # wasn't running before the attack started)
            self._capture_file = os.path.join(self._tcpdump_capture_dir, "attack.pcap")
            try:
                _snaplen = str(self.snaplen) if self.snaplen else "0"
                self._capture_proc = subprocess.Popen(
                    ["tcpdump", "-i", self.iface, "-w", self._capture_file,
                     "-s", _snaplen, "-Z", "root", "-c", str(self.max_capture), "-q"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except FileNotFoundError:
                self._capture_proc = None
        else:
            self._tcpdump_capture_dir = None
            self._capture_proc = None

        with self._capture_lock:
            self.capture_packets = list(self.ring_buffer)
        self.capturing = True
        self._incident_uuid = incident_uuid
        self._api_client = api_client
        self._chunk_index = 0
        self._chunk_size = 500  # packets per chunk file (small for fast first upload)
        self._uploaded_chunks: list = []
        if self.pcap_mode == "tcpdump":
            logger.info("PCAP capture started (pre-attack ring files copied to %s)",
                        self._tcpdump_capture_dir)
        else:
            logger.info("PCAP capture started (%d pre-attack packets)",
                        len(self.capture_packets))
        # Start background chunk uploader thread
        if api_client and incident_uuid:
            self._chunk_stop = threading.Event()
            # Immediately flush pre-buffer packets so backend gets early sample
            if len(self.capture_packets) >= 50:
                threading.Thread(
                    target=self._flush_chunk, daemon=True,
                    name="pcap-early-flush").start()
            self._chunk_thread = threading.Thread(
                target=self._chunk_upload_loop, daemon=True,
                name="pcap-chunk-upload")
            self._chunk_thread.start()

    def _chunk_upload_loop(self) -> None:
        """Periodically write and upload PCAP chunks during an attack."""
        while not self._chunk_stop.is_set():
            self._chunk_stop.wait(10)  # check every 10 seconds
            if self._chunk_stop.is_set():
                break
            with self._capture_lock:
                pkt_count = len(self.capture_packets)
            threshold = (self._chunk_index + 1) * self._chunk_size
            if pkt_count >= threshold:
                self._flush_chunk()

    def _check_disk_space(self, min_mb: int = 500) -> bool:
        """Check free disk space AND enforce max_disk_mb cap before writes."""
        try:
            import shutil
            usage = shutil.disk_usage(self.pcap_dir)
            free_mb = usage.free // (1024 * 1024)
            if free_mb < min_mb:
                logger.warning("PCAP write skipped: only %d MB free (minimum %d MB)", free_mb, min_mb)
                return False
        except Exception:
            pass  # If we can't check free space, proceed cautiously

        # Enforce max_disk_mb cap synchronously before every write
        try:
            pcap_root = Path(self.pcap_dir)
            if pcap_root.is_dir():
                pcap_files = [f for f in pcap_root.glob("*.pcap") if f.is_file()]
                total_bytes = sum(f.stat().st_size for f in pcap_files)
                max_bytes = self.max_disk_mb * 1024 * 1024
                if total_bytes >= max_bytes:
                    logger.warning(
                        "PCAP write skipped: %.1f MB on disk >= %d MB cap, "
                        "triggering cleanup", total_bytes / 1048576, self.max_disk_mb)
                    self.cleanup_pcaps()
                    # Re-check after cleanup
                    total_bytes = sum(
                        f.stat().st_size for f in pcap_root.glob("*.pcap")
                        if f.is_file())
                    if total_bytes >= max_bytes:
                        return False
        except Exception:
            pass
        return True

    def _flush_chunk(self) -> Optional[str]:
        """Write current packets to a chunk file and upload it."""
        start_idx = self._chunk_index * self._chunk_size
        end_idx = start_idx + self._chunk_size
        with self._capture_lock:
            chunk_pkts = self.capture_packets[start_idx:end_idx]
        if not chunk_pkts:
            return None
        if not self._check_disk_space():
            return None
        Path(self.pcap_dir).mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filepath = os.path.join(
            self.pcap_dir,
            f"{self._incident_uuid}_{ts}_chunk{self._chunk_index}.pcap")
        try:
            writer = PcapWriter(filepath, append=False, sync=True)
            for pkt in chunk_pkts:
                writer.write(pkt)
            writer.close()
            logger.info("PCAP chunk %d written: %s (%d packets)",
                        self._chunk_index, filepath, len(chunk_pkts))
            self._chunk_index += 1
            # Upload in background, then delete the chunk file from disk
            if self._api_client:
                def _upload_and_delete(api, uuid, path):
                    try:
                        api.upload_pcap(uuid, path)
                    except Exception:
                        pass
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                threading.Thread(
                    target=_upload_and_delete,
                    args=(self._api_client, self._incident_uuid, filepath),
                    daemon=True,
                ).start()
            else:
                # No API client; delete immediately (no point keeping chunks)
                try:
                    os.unlink(filepath)
                except OSError:
                    pass
            self._uploaded_chunks.append(filepath)
            return filepath
        except Exception as exc:
            logger.error("PCAP chunk write failed: %s", exc)
            return None

    def cleanup_pcaps(self) -> None:
        """Remove old / excess pcap files to prevent disk exhaustion."""
        try:
            pcap_root = Path(self.pcap_dir)
            if not pcap_root.is_dir():
                return

            # 1. Remove orphaned temp capture dirs older than 1 hour
            for entry in pcap_root.iterdir():
                if entry.is_dir() and entry.name.startswith("_capture_"):
                    try:
                        age_s = time.time() - entry.stat().st_mtime
                        if age_s > 3600:
                            import shutil
                            shutil.rmtree(entry, ignore_errors=True)
                            logger.info("Cleaned orphaned capture dir: %s", entry.name)
                    except OSError:
                        pass

            # 2. Enforce ring buffer cap (tcpdump -W can fail on restart)
            self._cleanup_ring_dir(keep_latest=3)

            # 3. Collect final pcap files (skip _ring/ and _capture_*/ dirs)
            pcap_files = sorted(
                (f for f in pcap_root.glob("*.pcap") if f.is_file()),
                key=lambda f: f.stat().st_mtime,
            )
            if not pcap_files:
                return

            now = time.time()
            max_age = self.retention_days * 86400
            removed = 0

            # 4. Delete files older than retention_days
            remaining = []
            for f in pcap_files:
                try:
                    if now - f.stat().st_mtime > max_age:
                        f.unlink()
                        removed += 1
                    else:
                        remaining.append(f)
                except OSError:
                    remaining.append(f)

            # 5. Enforce disk cap (delete oldest first)
            max_bytes = self.max_disk_mb * 1024 * 1024
            total = sum(f.stat().st_size for f in remaining)
            while remaining and total > max_bytes:
                oldest = remaining.pop(0)
                try:
                    sz = oldest.stat().st_size
                    oldest.unlink()
                    total -= sz
                    removed += 1
                except OSError:
                    pass

            if removed:
                logger.info("PCAP cleanup: removed %d file(s), %d remaining (%.1f MB)",
                            removed, len(remaining), total / 1048576)
        except Exception as exc:
            logger.error("PCAP cleanup error: %s", exc)

    def stop_capture(self, incident_uuid: str) -> Optional[str]:
        self.capturing = False

        # tcpdump mode: stop capture process and merge files
        if self.pcap_mode == "tcpdump" and hasattr(self, '_capture_proc') and self._capture_proc:
            self._capture_proc.terminate()
            try:
                self._capture_proc.wait(timeout=5)
            except Exception:
                self._capture_proc.kill()

            # Check disk space before merge write
            if not self._check_disk_space():
                import shutil
                shutil.rmtree(self._tcpdump_capture_dir, ignore_errors=True)
                return None

            # Merge ring snapshots + attack capture into one file
            import glob
            Path(self.pcap_dir).mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            filepath = os.path.join(self.pcap_dir, f"{incident_uuid}_{ts}.pcap")

            ring_files = sorted(glob.glob(os.path.join(self._tcpdump_capture_dir, "ring*")))
            attack_file = os.path.join(self._tcpdump_capture_dir, "attack.pcap")
            all_files = ring_files + ([attack_file] if os.path.exists(attack_file) else [])

            if all_files:
                try:
                    # Use mergecap if available, else copy first valid file
                    import subprocess
                    merge_result = subprocess.run(
                        ["mergecap", "-w", filepath] + all_files,
                        capture_output=True, timeout=30)
                    if merge_result.returncode != 0:
                        # Fallback: use the largest individual PCAP file
                        # (concatenation corrupts the PCAP global header)
                        best = max(all_files, key=lambda f: os.path.getsize(f))
                        import shutil
                        shutil.copy2(best, filepath)
                    logger.info("PCAP merged: %s (%d source files)", filepath, len(all_files))
                except FileNotFoundError:
                    # No mergecap, just use the attack file
                    if os.path.exists(attack_file):
                        import shutil
                        shutil.move(attack_file, filepath)
                except Exception as exc:
                    logger.error("PCAP merge failed: %s", exc)

            # Cleanup temp dir
            import shutil
            shutil.rmtree(self._tcpdump_capture_dir, ignore_errors=True)

            if os.path.exists(filepath) and os.path.getsize(filepath) > 0:
                # Truncate merged output if still oversized (safety net)
                max_bytes = self._api_client.MAX_PCAP_UPLOAD_BYTES if hasattr(self, '_api_client') and self._api_client else 500 * 1024 * 1024
                if os.path.getsize(filepath) > max_bytes:
                    with open(filepath, "r+b") as f:
                        f.truncate(max_bytes)
                return filepath
            return None

        # Stop chunk upload thread and clean up leftover chunk files
        if hasattr(self, '_chunk_stop'):
            self._chunk_stop.set()
        for chunk_path in getattr(self, '_uploaded_chunks', []):
            try:
                if os.path.exists(chunk_path):
                    os.unlink(chunk_path)
            except OSError:
                pass
        self._uploaded_chunks = []
        with self._capture_lock:
            packets_copy = list(self.capture_packets)
            self.capture_packets = []
        if not packets_copy:
            return None
        if not self._check_disk_space():
            return None
        Path(self.pcap_dir).mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filepath = os.path.join(self.pcap_dir, f"{incident_uuid}_{ts}.pcap")
        try:
            writer = PcapWriter(filepath, append=False, sync=True)
            for pkt in packets_copy:
                writer.write(pkt)
            writer.close()
            logger.info("PCAP written: %s (%d packets)",
                        filepath, len(packets_copy))
            return filepath
        except Exception as exc:
            logger.error("PCAP write failed: %s", exc)
            return None


# ---------------------------------------------------------------------------
# L7 (HTTP) Detection Module
# ---------------------------------------------------------------------------

WEB_SERVER_LOG_PATHS = {
    "nginx": [
        "/var/log/nginx/access.log",
        "/var/log/nginx/access_log",
        "/usr/local/nginx/logs/access.log",
    ],
    "apache": [
        "/var/log/apache2/access.log",
        "/var/log/apache2/other_vhosts_access.log",
        "/var/log/httpd/access_log",
        "/var/log/httpd/access.log",
        "/var/log/apache/access.log",
    ],
    "caddy": ["/var/log/caddy/access.log"],
    "litespeed": [
        "/var/log/litespeed/access.log",
        "/usr/local/lsws/logs/access.log",
    ],
    "haproxy": ["/var/log/haproxy.log"],
}

LOG_PATTERN_COMBINED = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(HTTP/\S+)"\s+(\d{3})\s+(\S+)'
    r'(?:\s+"[^"]*"\s+"([^"]*)")?'
)

# Additional log format patterns for more web servers
LOG_PATTERN_TOMCAT = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d{3})\s+(\S+)'
    r'(?:\s+(\d+))?'  # optional response time in ms
)
LOG_PATTERN_GUNICORN = re.compile(
    r'^(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d{3})\s+(\S+)'
    r'(?:\s+"[^"]*"\s+"([^"]*)")?'
)

# ── L7 threat pattern signatures ──
L7_THREAT_PATTERNS = {
    "sqli": re.compile(
        r"(?:union\s+select|'?\s*or\s+['\d]|select\s+.*from\s|insert\s+into|"
        r"drop\s+table|update\s+\w+\s+set|;\s*(?:drop|delete|alter)\s)", re.I),
    "xss": re.compile(
        r"(?:<script|javascript:|on(?:error|load|click|mouseover)\s*=|"
        r"eval\s*\(|document\.(?:cookie|write)|alert\s*\()", re.I),
    "path_traversal": re.compile(r"(?:\.\./|\.\.\\|%2e%2e[%/])", re.I),
    "rfi_lfi": re.compile(
        r"(?:(?:file|php|zip|data|expect|glob|phar)://|/etc/(?:passwd|shadow)|"
        r"/proc/self/)", re.I),
    "wordpress": re.compile(
        r"(?:/wp-(?:admin|login|content|includes|config|cron)|/xmlrpc\.php|"
        r"/wp-json/wp/)", re.I),
    "scanner_probe": re.compile(
        r"(?:/\.env|/\.git/|/config\.php|/phpinfo|/server-status|/actuator|"
        r"/containers/json|/debug/vars|/solr/admin|/_cat/indices|/elmah\.axd|"
        r"/telescope/requests|/\.well-known/security\.txt)", re.I),
    "shell_shock": re.compile(r"\(\)\s*\{", re.I),
    "log4j": re.compile(r"\$\{(?:jndi|lower|upper|env):", re.I),
    "api_abuse": re.compile(
        r"(?:/graphql|/api/v\d+/(?:admin|users|tokens|keys)|/oauth/token|"
        r"/\.well-known/openid)", re.I),
    "cve_exploit": re.compile(
        r"(?:/cgi-bin/|/shell|/cmd\.php|/c99\.php|/r57\.php|"
        r"/eval-stdin\.php|/vendor/phpunit)", re.I),
}

# ── Known bot User-Agent patterns ──
L7_BOT_UA_PATTERNS = re.compile(
    r"(?:python-requests|python-urllib|Go-http-client|java/|curl/|"
    r"wget/|libwww-perl|PHP/|Scrapy|nikto|sqlmap|nmap|masscan|"
    r"zgrab|httpx|nuclei|dirsearch|gobuster|ffuf|wfuzz|"
    r"bot|spider|crawl|scan|attack|exploit|hack)", re.I)

def _normalize_http_version(raw: str) -> str:
    """Normalize HTTP protocol string to version shorthand.
    'HTTP/1.1' -> '1.1', 'HTTP/2.0' -> '2', 'HTTP/3.0' -> '3', 'h2' -> '2', etc."""
    if not raw:
        return ""
    r = raw.strip().upper()
    if r.startswith("HTTP/"):
        ver = r[5:]
        # "2.0" -> "2", "3.0" -> "3", "1.1" stays "1.1", "1.0" stays "1.0"
        if ver in ("2.0", "2"):
            return "2"
        if ver in ("3.0", "3"):
            return "3"
        return ver
    r_low = raw.strip().lower()
    if r_low in ("h2", "h2c"):
        return "2"
    if r_low in ("h3",):
        return "3"
    return ""


# ── L7 subtype classification helpers ──
def _classify_l7_subtype(stats: dict) -> str:
    """Classify L7 attack subtype from traffic characteristics."""
    rps = stats.get("rps", 0)
    unique_ips = stats.get("unique_ips", 0)
    error_rate = stats.get("error_rate", 0)
    top_paths = stats.get("top_paths", {})
    top_ips = stats.get("top_ips", {})
    total = stats.get("total_requests", 0)

    if not total:
        return "l7_flood"

    # ── HTTP/2-specific attack pattern detection ──
    h2_pct = stats.get("h2_pct", 0.0)
    h3_pct = stats.get("h3_pct", 0.0)
    status_499 = stats.get("status_499", 0)
    rps_per_ip = stats.get("rps_per_ip", 0.0)

    if h2_pct > 30:
        # HTTP/2 Rapid Reset (CVE-2023-44487): extremely high RPS with many
        # 499/client-closed responses from relatively few source IPs.
        # Attackers open streams then immediately RST them.
        status_499_pct = (status_499 / max(total, 1)) * 100
        if rps > 200 and status_499_pct > 20 and rps_per_ip > 50:
            return "h2_rapid_reset"

        # HTTP/2 SETTINGS flood: few IPs generating extreme per-IP RPS
        # via connection-level abuse (multiplexed streams)
        if rps_per_ip > 200 and unique_ips < 20 and rps > 500:
            return "h2_settings_flood"

        # HTTP/2 CONTINUATION flood (CVE-2024-27983): few IPs, many
        # 400-series errors from malformed continuation frames
        status_4xx = stats.get("status_4xx", 0)
        status_4xx_pct = (status_4xx / max(total, 1)) * 100
        if rps_per_ip > 100 and unique_ips < 30 and status_4xx_pct > 40:
            return "h2_continuation_flood"

    # ── HTTP/3 (QUIC) flood detection ──
    if h3_pct > 30 and rps > 300 and unique_ips > 5:
        return "quic_flood"

    # Single source abuse
    if unique_ips <= 2 and total > 50:
        return "single_source_abuse"

    # Check path concentration for scraping / endpoint targeting
    if top_paths:
        top_path, top_count = max(top_paths.items(), key=lambda x: x[1])
        path_pct = top_count / max(total, 1)

        # Credential stuffing: high error rate on auth endpoints
        auth_paths = {"/login", "/signin", "/auth", "/oauth", "/api/login",
                      "/wp-login.php", "/admin/login", "/user/login"}
        if path_pct > 0.5 and error_rate > 40:
            for ap in auth_paths:
                if ap in top_path.lower():
                    return "credential_stuffing"

        # Scraping: one path hammered, low error rate
        if path_pct > 0.7 and error_rate < 20:
            return "scraping"

        # API abuse: targeting API endpoints
        if "/api/" in top_path.lower() or "/graphql" in top_path.lower():
            return "api_abuse"

    # Slowloris: low RPS but from many IPs (agent won't catch true slowloris
    # since it's connection-based, but low-and-slow patterns show up)
    if rps < 50 and unique_ips > 20 and error_rate > 60:
        return "slow_rate"

    # High volume from many sources = volumetric HTTP flood
    if rps > 500 and unique_ips > 10:
        return "volumetric_flood"

    return "l7_flood"


def detect_web_server() -> dict:
    """Auto-detect running web server and locate access log files."""
    import subprocess

    result = {"web_server": None, "server_version": None, "detected_paths": []}
    checks = [
        ("nginx",     ["nginx", "-v"]),
        ("apache",    ["apache2", "-v"]),
        ("apache",    ["httpd", "-v"]),
        ("caddy",     ["caddy", "version"]),
        ("litespeed", ["litespeed", "-v"]),
        ("haproxy",   ["haproxy", "-v"]),
    ]

    for name, cmd in checks:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if r.returncode == 0 or (r.stderr and name in r.stderr.lower()):
                version_text = (r.stderr or r.stdout).strip().split("\n")[0]
                result["web_server"] = name
                result["server_version"] = version_text[:100]
                break
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue

    if not result["web_server"]:
        try:
            r = subprocess.run(["ps", "aux"], capture_output=True, text=True, timeout=5)
            ps_out = r.stdout.lower()
            for name in ["nginx", "apache2", "httpd", "caddy", "litespeed", "haproxy"]:
                if name in ps_out:
                    result["web_server"] = "apache" if name in ("apache2", "httpd") else name
                    break
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    if not result["web_server"]:
        return result

    candidates = WEB_SERVER_LOG_PATHS.get(result["web_server"], [])
    all_paths = set()
    for paths in WEB_SERVER_LOG_PATHS.values():
        all_paths.update(paths)
    ordered = list(candidates) + [p for p in all_paths if p not in candidates]

    for path in ordered:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            result["detected_paths"].append(path)

    return result


class L7Monitor:
    """Monitors HTTP access logs for L7 attack patterns."""

    def __init__(self, log_path: str, api: APIClient, l7_config: dict = None):
        self.log_path = log_path
        self.api = api
        self.file = None
        self.inode = 0
        self._window = 10
        self._requests: list = []
        self._baseline_rps: float = 0.0
        self._baseline_samples: int = 0
        self._attack_active = False
        self._attack_start = 0.0
        self._attack_uuid = ""
        self._attack_peak_rps = 0.0
        # Configurable thresholds (from server config)
        cfg = l7_config or {}
        self._rps_threshold_override = cfg.get("rps_threshold")       # None = auto
        self._error_rate_threshold = cfg.get("error_rate_threshold", 50)
        sensitivity = cfg.get("sensitivity", "medium")
        self._sensitivity_multiplier = {"low": 8, "medium": 5, "high": 3}.get(sensitivity, 5)
        self._min_rps = {"low": 250, "medium": 150, "high": 75}.get(sensitivity, 150)
        # Accumulated attack-wide stats (capped to prevent memory bloat
        # from attackers rotating user-agents, paths, or source IPs)
        self._MAX_ATTACK_KEYS = 10_000
        self._attack_ua_counts: dict = {}
        self._attack_threat_hits: dict = {}
        self._attack_status_totals: dict = {}
        self._attack_path_totals: dict = {}
        self._attack_ip_totals: dict = {}
        self._attack_total_requests: int = 0
        self._attack_version_totals: dict = {}  # HTTP version -> request count

    def open(self) -> bool:
        try:
            self.file = open(self.log_path, "r")
            self.file.seek(0, 2)
            self.inode = os.stat(self.log_path).st_ino
            logger.info("L7: tailing %s", self.log_path)
            return True
        except (OSError, IOError) as exc:
            logger.error("L7: cannot open %s: %s", self.log_path, exc)
            return False

    def tick(self) -> Optional[dict]:
        if not self.file:
            return None

        try:
            current_inode = os.stat(self.log_path).st_ino
            if current_inode != self.inode:
                logger.info("L7: log rotated, reopening %s", self.log_path)
                try:
                    self.file.close()
                except Exception:
                    pass
                self.file = None
                self.open()
        except OSError:
            # Log file was deleted, not just rotated
            if self.file:
                self.file.close()
            self.file = None

        if not self.file:
            return None

        new_lines = []
        try:
            while True:
                line = self.file.readline()
                if not line:
                    break
                new_lines.append(line.rstrip("\n"))
        except (OSError, IOError):
            pass

        now = time.monotonic()
        for line in new_lines:
            parsed = self._parse_line(line)
            if parsed:
                self._requests.append((now, *parsed))

        cutoff = now - self._window
        self._requests = [r for r in self._requests if r[0] >= cutoff]
        # Hard safety cap in case clock skew breaks window filtering
        if len(self._requests) > 20_000:
            self._requests = self._requests[-10_000:]

        if not self._requests:
            # Traffic stopped completely. During an attack, still hand back
            # (empty) stats so the end-of-attack check runs; returning None here
            # left L7 incidents open until the next request arrived.
            return self._compute_stats(now) if self._attack_active else None
        return self._compute_stats(now)

    _LOOPBACK_IPS = frozenset({"127.0.0.1", "::1", "127.0.0.53"})

    def _parse_line(self, line: str) -> Optional[tuple]:
        # JSON format (nginx json_combined, Caddy, Node.js Morgan/Pino, Go, Python)
        if line.startswith("{"):
            try:
                d = json.loads(line)
                ip = (d.get("remote_addr") or d.get("client_ip") or d.get("host")
                      or d.get("remoteAddress") or d.get("remote_ip")  # Node.js / Go
                      or d.get("clientip") or "")                      # Gunicorn
                method = (d.get("method") or d.get("request_method")
                          or d.get("httpMethod") or "GET")
                path = (d.get("uri") or d.get("path") or d.get("request_uri")
                        or d.get("url") or d.get("pathname") or "/")
                status = int(d.get("status") or d.get("status_code")
                             or d.get("statusCode") or d.get("response_code") or 0)
                size = int(d.get("body_bytes_sent") or d.get("bytes")
                           or d.get("content_length") or d.get("responseSize") or 0)
                ua = (d.get("http_user_agent") or d.get("user_agent")
                      or d.get("userAgent") or d.get("user-agent") or "")
                resp_time = d.get("request_time") or d.get("response_time") or d.get("duration") or d.get("latency")
                if resp_time is not None:
                    try:
                        resp_time = float(resp_time)
                        # Normalize: if > 1000, assume already ms; otherwise assume seconds
                        if resp_time < 100:
                            resp_time = resp_time * 1000
                    except (ValueError, TypeError):
                        resp_time = None
                # HTTP protocol version (e.g. "HTTP/2.0", "HTTP/1.1", "HTTP/3.0")
                raw_proto = (d.get("server_protocol") or d.get("protocol")
                             or d.get("httpVersion") or d.get("http_version") or "")
                http_version = _normalize_http_version(raw_proto)
                if ip and status and ip not in self._LOOPBACK_IPS:
                    return (ip, method, path, status, size, ua, resp_time, http_version)
            except (json.JSONDecodeError, ValueError, TypeError):
                pass
            return None

        # Standard combined/CLF format (nginx, Apache, Tomcat, Gunicorn, LiteSpeed, HAProxy)
        m = LOG_PATTERN_COMBINED.match(line)
        if m:
            ip = m.group(1)
            method, path = m.group(3), m.group(4)
            raw_proto = m.group(5)  # e.g. "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"
            status = int(m.group(6))
            size_str = m.group(7)
            ua = m.group(8) or ""
            size = int(size_str) if size_str != "-" else 0
            path = path.split("?")[0] if "?" in path else path
            http_version = _normalize_http_version(raw_proto)
            if ip not in self._LOOPBACK_IPS:
                return (ip, method, path, status, size, ua, None, http_version)
        return None

    def _compute_stats(self, now: float) -> dict:
        n = len(self._requests)
        elapsed = max(1.0, now - self._requests[0][0]) if n > 1 else self._window
        rps = n / elapsed

        ip_counts: dict = {}
        path_counts: dict = {}
        status_counts: dict = {}
        ua_counts: dict = {}
        threat_hits: dict = {}
        resp_times: list = []
        bot_request_count = 0
        version_counts: dict = {}  # HTTP version -> count ("1.1", "2", "3")
        # HTTP/2 rapid reset heuristic: count 499/client-closed status codes
        status_499_count = 0

        for req in self._requests:
            ts, ip, method, path, status, size, ua = req[0], req[1], req[2], req[3], req[4], req[5], req[6]
            resp_time = req[7] if len(req) > 7 else None
            http_version = req[8] if len(req) > 8 else ""

            ip_counts[ip] = ip_counts.get(ip, 0) + 1
            path_counts[path] = path_counts.get(path, 0) + 1
            code_group = f"{status // 100}xx"
            status_counts[code_group] = status_counts.get(code_group, 0) + 1

            # Track HTTP protocol version distribution
            if http_version:
                version_counts[http_version] = version_counts.get(http_version, 0) + 1

            # Track 499 (nginx client closed request) for rapid reset detection
            if status == 499:
                status_499_count += 1

            # User-Agent tracking
            if ua:
                ua_short = ua[:120]
                ua_counts[ua_short] = ua_counts.get(ua_short, 0) + 1
                if L7_BOT_UA_PATTERNS.search(ua):
                    bot_request_count += 1

            # Threat pattern detection on path + query.
            # Fast-path: skip regex if path is short and has no suspicious chars.
            # This avoids 12 regex matches on clean paths like "/", "/index.html".
            full_path = path
            _lp = full_path.lower()
            if len(full_path) > 6 or "'" in _lp or "." in _lp or "$" in _lp or "<" in _lp or "(" in _lp or "/" in _lp[1:]:
                for pattern_name, pattern_re in L7_THREAT_PATTERNS.items():
                    if pattern_re.search(full_path):
                        threat_hits[pattern_name] = threat_hits.get(pattern_name, 0) + 1

            if resp_time is not None:
                resp_times.append(resp_time)

        error_count = status_counts.get("4xx", 0) + status_counts.get("5xx", 0)
        error_rate = (error_count / max(n, 1)) * 100

        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:50]
        top_paths = sorted(path_counts.items(), key=lambda x: x[1], reverse=True)[:20]
        top_uas = sorted(ua_counts.items(), key=lambda x: x[1], reverse=True)[:20]
        avg_resp_ms = round(sum(resp_times) / len(resp_times), 1) if resp_times else None

        # Protocol version distribution as percentages
        version_total = sum(version_counts.values())
        protocol_versions = {}
        if version_total > 0:
            for ver, cnt in version_counts.items():
                protocol_versions[ver] = round(cnt / version_total * 100, 1)

        # RPS per unique IP (for concurrency-based H2 attack detection)
        rps_per_ip = rps / max(len(ip_counts), 1)

        return {
            "rps": round(rps, 1),
            "error_rate": round(error_rate, 1),
            "unique_ips": len(ip_counts),
            "total_requests": n,
            "top_paths": dict(top_paths),
            "top_ips": dict(top_ips),
            "status_codes": status_counts,
            "window_seconds": round(elapsed, 1),
            "top_user_agents": dict(top_uas),
            "threat_patterns": threat_hits,
            "bot_request_pct": round((bot_request_count / max(n, 1)) * 100, 1),
            "avg_response_ms": avg_resp_ms,
            "status_5xx": status_counts.get("5xx", 0),
            "status_4xx": status_counts.get("4xx", 0),
            "status_499": status_499_count,
            "protocol_versions": protocol_versions,
            "rps_per_ip": round(rps_per_ip, 1),
            "h2_pct": protocol_versions.get("2", 0.0),
            "h3_pct": protocol_versions.get("3", 0.0),
        }

    def check_attack(self, stats: dict) -> Optional[dict]:
        rps = stats["rps"]
        total = stats["total_requests"]
        unique_ips = stats.get("unique_ips", 0)
        error_rate = stats.get("error_rate", 0)

        # Need enough requests in the window to make a judgement
        if total < 15:
            if self._attack_active:
                self._accumulate_attack_stats(stats)
                return self._check_attack_end(stats)
            return None

        # Update baseline only when NOT under attack and traffic looks clean.
        # Skip baseline learning if error rate is very high (likely attack traffic
        # arriving during warmup) or RPS is already extreme.
        # Traffic shape: one IP or one path dominating the window is what a
        # flood looks like. Such windows must not teach the baseline, or a flood
        # that starts before the site has organic traffic becomes the baseline
        # and is never detected.
        _shape_hits = 0
        if stats["top_ips"]:
            _tip = max(stats["top_ips"].values())
            if _tip / max(total, 1) > 0.3 and _tip > 20:
                _shape_hits += 1
        if stats["top_paths"]:
            _tpa = max(stats["top_paths"].values())
            if _tpa / max(total, 1) > 0.6 and _tpa > 30:
                _shape_hits += 1
        if not self._attack_active:
            is_clean = (error_rate < 60 and _shape_hits < 2
                        and (self._baseline_samples < 3 or rps < self._baseline_rps * 10))
            if is_clean:
                if self._baseline_samples < 300:
                    alpha = 1 / (self._baseline_samples + 1)
                else:
                    alpha = 0.01
                self._baseline_rps = (1 - alpha) * self._baseline_rps + alpha * rps
                self._baseline_samples += 1

        signals = 0
        reasons = []
        warmup = self._baseline_samples < 10
        baseline_ready = self._baseline_samples >= 30

        # RPS threshold: use override if set, otherwise auto-calculate.
        # During warmup (< 10 samples), use a high floor to avoid false positives.
        # Once baseline is established (>= 30 samples), go purely data-driven.
        if self._rps_threshold_override:
            rps_threshold = self._rps_threshold_override
        elif warmup:
            # Not enough data yet -- use high absolute floor, unless the window
            # already looks like a flood (one IP and one path dominating).
            rps_threshold = self._min_rps if _shape_hits >= 2 else 500
        elif baseline_ready:
            # Baseline established -- purely data-driven, no minimum floor
            mult = self._sensitivity_multiplier
            rps_threshold = self._baseline_rps * mult if self._baseline_rps > 1 else 100
        else:
            # Partial baseline -- use data but keep a modest floor
            mult = self._sensitivity_multiplier
            rps_threshold = max(self._baseline_rps * mult, self._min_rps) if self._baseline_rps > 5 else self._min_rps
        if rps > rps_threshold:
            signals += 2
            reasons.append(f"RPS spike: {rps:.0f} (threshold {rps_threshold:.0f})")

        if stats["top_ips"]:
            top_ip_name, top_ip_count = max(stats["top_ips"].items(), key=lambda x: x[1])
            ip_pct = top_ip_count / max(total, 1)
            if ip_pct > 0.3 and top_ip_count > 20:
                signals += 1
                reasons.append(f"IP concentration: {top_ip_name} = {ip_pct:.0%}")

        if stats["top_paths"]:
            top_path_name, top_path_count = max(stats["top_paths"].items(), key=lambda x: x[1])
            path_pct = top_path_count / max(total, 1)
            if path_pct > 0.6 and top_path_count > 30:
                signals += 1
                reasons.append(f"Path focus: {top_path_name} = {path_pct:.0%}")

        # Error rate anomaly (configurable threshold)
        err_threshold = self._error_rate_threshold
        if stats["error_rate"] > err_threshold and total > 20:
            signals += 1
            reasons.append(f"Error rate: {stats['error_rate']:.0f}% (threshold {err_threshold:.0f}%)")

        # 5xx spike: backend under stress (separate signal from general error rate)
        if stats.get("status_5xx", 0) > max(total * 0.3, 15):
            signals += 1
            reasons.append(f"5xx spike: {stats['status_5xx']} server errors")

        # High bot UA percentage
        bot_pct = stats.get("bot_request_pct", 0)
        if bot_pct > 70 and total > 30:
            signals += 1
            reasons.append(f"Bot traffic: {bot_pct:.0f}% from known bot UAs")

        # Threat pattern hits (SQLi, XSS, path traversal, etc.)
        threat_total = sum(stats.get("threat_patterns", {}).values())
        if threat_total > max(total * 0.2, 10):
            signals += 1
            top_threat = max(stats["threat_patterns"].items(), key=lambda x: x[1])[0] if stats.get("threat_patterns") else "unknown"
            reasons.append(f"Threat patterns: {threat_total} hits (top: {top_threat})")

        # Need at least 2 signals AND multiple source IPs (a single IP is usually
        # a scanner, not a flood). Exception: one or two IPs hammering at more
        # than twice the threshold with 3+ signals is a single-source flood.
        _single_source_flood = rps > rps_threshold * 2 and signals >= 3
        if signals >= 2 and (unique_ips >= 3 or _single_source_flood) and not self._attack_active:
            self._attack_active = True
            self._attack_start = time.monotonic()
            self._attack_peak_rps = rps
            self._below_count = 0
            self._reset_attack_accumulators()
            self._accumulate_attack_stats(stats)
            subtype = _classify_l7_subtype(stats)
            self._attack_subtype = subtype
            return {
                "type": "l7_flood",
                "attack_family": "http_flood",
                "attack_subtype": subtype,
                "rps": rps,
                "baseline_rps": round(self._baseline_rps, 1),
                "reasons": reasons,
                "stats": stats,
            }
        elif self._attack_active:
            if rps > self._attack_peak_rps:
                self._attack_peak_rps = rps
            self._accumulate_attack_stats(stats)
            return self._check_attack_end(stats)

        return None

    def _reset_attack_accumulators(self):
        """Reset accumulated attack-wide stats for a new incident."""
        self._attack_ua_counts = {}
        self._attack_threat_hits = {}
        self._attack_status_totals = {}
        self._attack_path_totals = {}
        self._attack_ip_totals = {}
        self._attack_total_requests = 0
        self._attack_version_totals = {}

    def _capped_merge(self, target: dict, source: dict) -> None:
        """Merge counts into target dict, ignoring new keys once cap is hit."""
        cap = self._MAX_ATTACK_KEYS
        for key, cnt in source.items():
            if key in target:
                target[key] += cnt
            elif len(target) < cap:
                target[key] = cnt

    def _accumulate_attack_stats(self, stats: dict):
        """Merge per-window stats into attack-wide accumulators."""
        self._attack_total_requests += stats.get("total_requests", 0)
        self._capped_merge(self._attack_ua_counts, stats.get("top_user_agents", {}))
        self._capped_merge(self._attack_threat_hits, stats.get("threat_patterns", {}))
        self._capped_merge(self._attack_status_totals, stats.get("status_codes", {}))
        self._capped_merge(self._attack_path_totals, stats.get("top_paths", {}))
        self._capped_merge(self._attack_ip_totals, stats.get("top_ips", {}))
        # Accumulate protocol version counts (convert percentages back to counts)
        pv = stats.get("protocol_versions", {})
        total = stats.get("total_requests", 0)
        if pv and total > 0:
            for ver, pct in pv.items():
                cnt = round(pct / 100 * total)
                self._attack_version_totals[ver] = self._attack_version_totals.get(ver, 0) + cnt

    def get_attack_summary(self) -> dict:
        """Return accumulated attack-wide data for incident enrichment."""
        top_uas = sorted(self._attack_ua_counts.items(), key=lambda x: x[1], reverse=True)[:20]
        top_paths = sorted(self._attack_path_totals.items(), key=lambda x: x[1], reverse=True)[:20]
        top_ips = sorted(self._attack_ip_totals.items(), key=lambda x: x[1], reverse=True)[:50]
        # Protocol version distribution as percentages
        ver_total = sum(self._attack_version_totals.values())
        protocol_versions = {}
        if ver_total > 0:
            for ver, cnt in self._attack_version_totals.items():
                protocol_versions[ver] = round(cnt / ver_total * 100, 1)
        return {
            "top_user_agents": dict(top_uas),
            "threat_patterns": self._attack_threat_hits,
            "status_codes": self._attack_status_totals,
            "top_paths": dict(top_paths),
            "top_ips": dict(top_ips),
            "total_requests": self._attack_total_requests,
            "protocol_versions": protocol_versions,
        }

    def _check_attack_end(self, stats: dict) -> Optional[dict]:
        rps = stats["rps"]
        total = stats.get("total_requests", 0)
        error_rate = stats.get("error_rate", 0)
        elapsed = time.monotonic() - self._attack_start

        # Minimum 15s before allowing resolve to prevent rapid open/close flapping
        if elapsed < 15:
            return {"type": "l7_flood_update", "rps": rps, "peak_rps": self._attack_peak_rps, "stats": stats}

        # Resolve when traffic has clearly calmed down. Check multiple conditions:
        # 1. RPS dropped to low absolute level (under 50 RPS)
        # 2. OR error rate normalized AND RPS dropped significantly from peak
        # 3. OR very few requests in the window (traffic stopped)
        should_resolve = False
        if total < 10:
            should_resolve = True
        elif rps < 50:
            should_resolve = True
        elif rps < self._attack_peak_rps * 0.1 and error_rate < 30:
            should_resolve = True
        elif self._baseline_rps > 5 and rps < self._baseline_rps * 2 and error_rate < 30:
            should_resolve = True

        if should_resolve:
            self._below_count = getattr(self, '_below_count', 0) + 1
            if self._below_count >= 3:
                self._attack_active = False
                self._below_count = 0
                # Reset baseline so it relearns from clean traffic
                self._baseline_rps = max(rps, 1.0)
                self._baseline_samples = 1
                summary = self.get_attack_summary()
                # The closing window is usually empty or quiet, so it cannot
                # describe the attack; keep the type found while it was running.
                subtype = (_classify_l7_subtype(stats) if total >= 50
                           else getattr(self, "_attack_subtype", "") or _classify_l7_subtype(stats))
                return {
                    "type": "l7_flood_end",
                    "duration_seconds": round(elapsed, 1),
                    "peak_rps": round(self._attack_peak_rps, 1),
                    "attack_subtype": subtype,
                    "stats": stats,
                    "attack_summary": summary,
                }
            return {"type": "l7_flood_update", "rps": rps, "peak_rps": self._attack_peak_rps, "stats": stats}

        self._below_count = 0
        return {"type": "l7_flood_update", "rps": rps, "peak_rps": self._attack_peak_rps, "stats": stats}


# ---------------------------------------------------------------------------
# Attack Classifier
# ---------------------------------------------------------------------------

def classify_attack(tcp_pct: float, udp_pct: float, icmp_pct: float,
                    syn_ratio: float = 0.0, dns_detected: bool = False,
                    top_ports: list = None, tcp_flags: dict = None,
                    other_pct: float = 0.0,
                    fragment_pct: float = 0.0) -> str:
    # Fragment flood: overwhelmingly fragmented traffic is its own family.
    # Use 60% threshold — small sample sizes produce noisy fragment ratios,
    # and legitimate MTU issues can cause 50%+ fragmentation briefly.
    if fragment_pct > 60:
        return "fragment_flood"
    # DNS flood: require DNS to dominate UDP traffic. A handful of DNS queries
    # during a generic UDP flood should not reclassify the entire attack.
    # dns_detected is bool(analyser.dns_queries) — check the count, not just presence.
    if dns_detected and udp_pct > 50:
        return "dns_flood"
    # Multi-vector first: a 50/50 UDP + ICMP (or UDP + SYN) flood used to be
    # caught by the "UDP over 45%" rule below and reported as a plain UDP flood.
    # Both protocols must be strongly elevated (>35% each); normal internet
    # traffic (~65% TCP / ~30% UDP) does not qualify.
    _top2 = sorted([tcp_pct, udp_pct, icmp_pct], reverse=True)
    if _top2[0] > 35 and _top2[1] > 35:
        return "multi_vector"
    if udp_pct > 45:
        return "udp_flood"
    if tcp_pct > 45 and syn_ratio > 0.5:
        return "syn_flood"
    if icmp_pct > 30:
        return "icmp_flood"
    # Multi-vector: both protocols must be strongly elevated (>35% each).
    # Normal internet traffic (~65% TCP / ~30% UDP) should NOT trigger this.
    # True multi-vector attacks have roughly balanced protocol splits (e.g. 45/45).
    sorted_pcts = sorted([tcp_pct, udp_pct, icmp_pct], reverse=True)
    if sorted_pcts[0] > 35 and sorted_pcts[1] > 35:
        return "multi_vector"
    # GRE/ESP/IPIP/other protocol floods
    if other_pct > 30:
        return "protocol_flood"
    # Last resort: pick dominant protocol.
    if udp_pct >= tcp_pct and udp_pct >= icmp_pct and udp_pct > 5:
        return "udp_flood"
    if tcp_pct >= udp_pct and tcp_pct >= icmp_pct and tcp_pct > 5:
        if syn_ratio >= 0.3:
            return "syn_flood"
        return "tcp_flood"
    if icmp_pct > 5:
        return "icmp_flood"
    # Try harder: classify by whichever protocol is non-zero
    if tcp_pct > 0 or udp_pct > 0 or icmp_pct > 0 or other_pct > 0:
        dominant = max(
            ("tcp_flood", tcp_pct), ("udp_flood", udp_pct),
            ("icmp_flood", icmp_pct), ("protocol_flood", other_pct),
            key=lambda x: x[1],
        )
        return dominant[0]
    return "unknown"


def classify_subtype(family: str, top_ports: list = None,
                     tcp_flags: dict = None, avg_pkt_len: int = 0,
                     src_ports: list = None, fragment_pct: float = 0.0) -> str:
    """Derive attack subtype from port/flag/size evidence."""
    ports = top_ports or []
    top_port = 0
    if ports:
        entry = ports[0]
        top_port = entry.get("port", 0) if isinstance(entry, dict) else int(entry)

    # Source ports for amplification detection (reflectors respond FROM known ports)
    _src_ports = src_ports or []
    top_src_port = 0
    if _src_ports:
        entry = _src_ports[0]
        top_src_port = entry.get("port", 0) if isinstance(entry, dict) else int(entry)

    # ── Unknown/empty family: still try to classify from available evidence ──
    if not family or family == "unknown":
        if tcp_flags:
            tcp_sub = classify_tcp_subtype(tcp_flags)
            if tcp_sub:
                return tcp_sub
        if top_port or top_src_port:
            # Check for amplification by source port
            _amp_ports = {53: "dns_amplification", 123: "ntp_amplification",
                          1900: "ssdp_amplification", 11211: "memcached_amplification",
                          389: "cldap_amplification", 19: "chargen_amplification",
                          161: "snmp_amplification", 3702: "wsd_amplification",
                          5353: "mdns_amplification", 1194: "openvpn_amplification",
                          3283: "apple_remote_amplification"}
            if top_src_port in _amp_ports:
                return _amp_ports[top_src_port]
            if not _src_ports and top_port in _amp_ports:
                return _amp_ports[top_port]
            if top_port == 53:
                return "dns_query_flood"
        return ""

    # ── UDP subtypes ──
    if family == "udp_flood":
        # Fragment flood: high percentage of IP fragments indicates fragmentation attack
        if fragment_pct > 30:
            return "udp_fragment_flood"
        # QUIC flood: UDP port 443 is HTTP/3 over QUIC. Only classify as QUIC
        # if packet sizes are small (Initial packets are ~1200 bytes, but flood
        # packets are often smaller). Large packets on port 443 are more likely
        # generic UDP reflection, not QUIC-specific.
        if top_port == 443 and avg_pkt_len > 0 and avg_pkt_len < 1300:
            return "quic_flood"
        _amp_ports = {53: "dns_amplification", 123: "ntp_amplification",
                      1900: "ssdp_amplification", 11211: "memcached_amplification",
                      389: "cldap_amplification", 19: "chargen_amplification",
                      161: "snmp_amplification", 3702: "wsd_amplification",
                      5353: "mdns_amplification", 1194: "openvpn_amplification",
                      3283: "apple_remote_amplification"}
        # Amplification is defined by the reflector's SOURCE port. Traffic TO
        # port 53 is a query flood against a DNS server, not amplification.
        if top_src_port in _amp_ports:
            return _amp_ports[top_src_port]
        if not _src_ports and top_port in _amp_ports:
            # No source-port data (some flow exports): fall back to the
            # destination port, except small packets to 53, which are queries.
            if top_port == 53 and 0 < avg_pkt_len <= 512:
                return "dns_query_flood"
            return _amp_ports[top_port]
        if top_port == 53:
            return "dns_query_flood"
        if avg_pkt_len > 0 and avg_pkt_len < 100:
            return "small_packet_flood"
        if avg_pkt_len > 1200:
            return "amplification_generic"
        return "volumetric"

    # ── TCP subtypes (beyond SYN flood) ──
    if family == "syn_flood":
        # Distinguish SYN vs SYN-ACK flood using flags
        if tcp_flags:
            total = sum(tcp_flags.values())
            if total > 0:
                syn_r = tcp_flags.get("SYN", 0) / total
                ack_r = tcp_flags.get("ACK", 0) / total
                if syn_r > 0.3 and ack_r > 0.3:
                    return "syn_ack_flood"
        return "syn_flood"

    # ── TCP flood (non-SYN dominant TCP) ──
    if family == "tcp_flood":
        if tcp_flags:
            return classify_tcp_subtype(tcp_flags) or "tcp_generic"
        return "tcp_generic"

    # ── Multi-vector: identify dominant component ──
    if family == "multi_vector":
        if tcp_flags:
            tcp_sub = classify_tcp_subtype(tcp_flags)
            if tcp_sub:
                return "multi_" + tcp_sub
        # Check for amplification component via source ports
        _amp_ports = {53: "dns_amplification", 123: "ntp_amplification",
                      1900: "ssdp_amplification"}
        if top_src_port in _amp_ports:
            return "multi_" + _amp_ports[top_src_port]
        if not _src_ports and top_port in _amp_ports:
            return "multi_" + _amp_ports[top_port]
        return "multi_mixed"

    # ── DNS subtypes ──
    if family == "dns_flood":
        if top_port == 53 and avg_pkt_len > 512:
            return "dns_amplification"
        if top_src_port == 53 and avg_pkt_len > 512:
            return "dns_amplification"
        return "dns_query_flood"

    # ── ICMP subtypes ──
    if family == "icmp_flood":
        if avg_pkt_len > 1000:
            return "ping_of_death"
        return "ping_flood"

    # ── Protocol flood (GRE/ESP/IPIP) ──
    if family == "protocol_flood":
        # Without deep protocol inspection, classify by common protocol floods
        if tcp_flags:
            return classify_tcp_subtype(tcp_flags) or "gre_flood"
        return "gre_flood"

    # ── Fragment flood ──
    if family == "fragment_flood":
        return "ip_fragment_flood"

    return ""


def classify_tcp_subtype(tcp_flags: dict) -> str:
    """Classify TCP attack subtype from flag distribution.
    Only called when tcp_pct is dominant but SYN ratio is below flood threshold."""
    if not tcp_flags:
        return ""
    total = sum(tcp_flags.values())
    if total == 0:
        return ""
    syn_r = tcp_flags.get("SYN", 0) / total
    ack_r = tcp_flags.get("ACK", 0) / total
    rst_r = tcp_flags.get("RST", 0) / total
    fin_r = tcp_flags.get("FIN", 0) / total
    psh_r = tcp_flags.get("PSH", 0) / total
    urg_r = tcp_flags.get("URG", 0) / total

    # XMAS flood: FIN+PSH+URG all elevated
    if fin_r > 0.15 and psh_r > 0.15 and urg_r > 0.15:
        return "xmas_flood"
    # NULL flood: all flag ratios near zero but packets exist
    if total > 0 and syn_r < 0.05 and ack_r < 0.05 and rst_r < 0.05 and fin_r < 0.05 and psh_r < 0.05:
        return "null_flood"
    # SYN-ACK flood: both SYN and ACK high
    if syn_r > 0.3 and ack_r > 0.3:
        return "syn_ack_flood"
    if rst_r > 0.3:
        return "rst_flood"
    if fin_r > 0.3:
        return "fin_flood"
    if ack_r > 0.45 and syn_r < 0.15:
        return "ack_flood"
    if psh_r > 0.25 and ack_r > 0.2:
        return "psh_ack_flood"
    # Fallback: if flags have data, return tcp_generic
    return "tcp_generic"


def enrich_from_ioc(ioc_hits: list, family: str, subtype: str) -> tuple:
    """Enrich family/subtype/tool from IOC pattern matches.
    Returns (family, subtype, attack_tool, confidence_boost)."""
    if not ioc_hits:
        return family, subtype, None, 0

    # Count occurrences of each IOC pattern
    hit_counts = {}
    for hit in ioc_hits:
        hit_counts[hit] = hit_counts.get(hit, 0) + 1

    # Get the most frequent IOC hit
    top_hit = max(hit_counts, key=hit_counts.get)
    top_count = hit_counts[top_hit]

    # Parse "Name:family" format
    parts = top_hit.split(":", 1)
    ioc_name = parts[0].strip().lower()
    ioc_family = parts[1].strip() if len(parts) > 1 else ""

    attack_tool = None
    confidence_boost = min(top_count, 30)  # Up to +30 confidence from IOC matches

    # Map IOC names to tools and subtypes
    tool_map = {
        "mirai": ("mirai_botnet", "Mirai"),
        "gafgyt": ("gafgyt_botnet", "Gafgyt"),
        "bashlite": ("gafgyt_botnet", "Bashlite"),
        "mozi": ("mozi_botnet", "Mozi"),
        "xorddos": ("xorddos_botnet", "XorDDoS"),
        "muhstik": ("muhstik_botnet", "Muhstik"),
        "tsunami": ("tsunami_botnet", "Tsunami/Kaiten"),
        "kaiten": ("tsunami_botnet", "Kaiten"),
        "hajime": ("hajime_botnet", "Hajime"),
        "meris": ("meris_botnet", "Meris"),
        "mantis": ("mantis_botnet", "Mantis"),
        "fodcha": ("fodcha_botnet", "Fodcha"),
        "loic": ("loic", "LOIC"),
        "hoic": ("hoic", "HOIC"),
        "mhddos": ("mhddos", "MHDDoS"),
        "slowloris": ("slowloris", "Slowloris"),
        "goldeneye": ("goldeneye", "GoldenEye"),
        "hulk": ("hulk", "HULK"),
        "xerxes": ("xerxes", "Xerxes"),
        "hping": ("hping", "hping"),
        "rudy": ("rudy", "R.U.D.Y."),
        "ntp monlist": ("ntp_amplification", None),
        "ssdp": ("ssdp_amplification", None),
        "memcached": ("memcached_amplification", None),
        "cldap": ("cldap_amplification", None),
        "chargen": ("chargen_amplification", None),
        "dns amplification": ("dns_amplification", None),
        "stresser": ("booter_service", None),
        "booter": ("booter_service", None),
    }

    for keyword, (mapped_subtype, tool) in tool_map.items():
        if keyword in ioc_name:
            if not subtype or subtype in ("volumetric", "syn_flood", "ping_flood", "tcp_generic"):
                subtype = mapped_subtype
            attack_tool = tool
            break

    # If IOC specified a family and ours is generic, prefer the IOC's
    if ioc_family and ioc_family != "unknown" and family in ("unknown", ""):
        family = ioc_family

    return family, subtype, attack_tool, confidence_boost


# ---------------------------------------------------------------------------
# Health Check Server
# ---------------------------------------------------------------------------

class HealthCheckHandler:
    """Minimal HTTP health endpoint on localhost."""

    def __init__(self, agent, port: int = 9100):
        self._agent = agent
        self._port = port
        self._server = None

    def start(self) -> None:
        from http.server import HTTPServer, BaseHTTPRequestHandler

        agent_ref = self._agent

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = json.dumps({
                    "status": "ok",
                    "version": VERSION,
                    "uptime_seconds": round(time.monotonic() - agent_ref._start_mono, 1),
                    "interface": agent_ref.monitor.interface,
                    "current_pps": round(agent_ref.monitor.pps, 1),
                    "current_bps": round(agent_ref.monitor.bps, 1),
                    "baseline_ready": agent_ref.baseline.baseline_ready,
                    "attack_active": agent_ref.attacking,
                    "incident_uuid": agent_ref.incident_uuid or None,
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                # Suppress default stderr logging
                pass

        try:
            self._server = HTTPServer(("127.0.0.1", self._port), _Handler)
            logger.info("Health check listening on 127.0.0.1:%d", self._port)
            self._server.serve_forever()
        except OSError as exc:
            logger.warning("Health check server failed to start on port %d: %s",
                           self._port, exc)


# ---------------------------------------------------------------------------
# Service Port Detection Engine
# ---------------------------------------------------------------------------

class ServicePortDetector:
    """Port-aware traffic classification and on-node blocking.

    Sets up iptables accounting chains to split inbound traffic into
    service-port and non-service-port streams. Detects threshold crossings
    on non-service traffic, identifies offending source IPs, and deploys
    surgical firewall blocks.
    """

    CHAIN_ACCOUNT = "FT_SP_ACCOUNT"
    CHAIN_BLOCK   = "FT_SP_BLOCK"

    def __init__(self):
        self._lock = threading.RLock()
        self.enabled = False
        self.ports: list = []           # [{"protocol":"tcp","port_value":"80,443"}]
        self.sensitivity = "standard"
        self.pps_threshold = 100
        self.response_mode = "full"     # monitor, onnode, pipeline, full
        self.block_cooldown = 300       # seconds
        self.block_scope = "non_service"
        self._rules_installed = False
        self._block_rules: dict = {}    # {source_ip: expires_at_monotonic}
        self._prev_service_pkts = 0
        self._prev_non_service_pkts = 0
        self._prev_service_bytes = 0
        self._prev_non_service_bytes = 0
        self._last_read: float = 0.0
        self.service_pps = 0
        self.service_bps = 0
        self.non_service_pps = 0
        self.non_service_bps = 0
        self.blocked_pps = 0
        self._prev_blocked_pkts = 0
        self._attacking = False
        self._sp_below_count = 0  # hysteresis: require N ticks below threshold
        self._attack_sources: list = []
        self._config_version = ""
        self.ip_safelist: set = set()
        self._safelist_networks: list = []  # parsed ipaddress.ip_network objects for CIDR entries
        self._auto_safelist: set = set()  # auto-detected: localhost, own IPs
        self.min_block_pps = 10  # minimum PPS from a source before blocking

    def detect_local_ips(self) -> None:
        """Detect local IPs and add to auto-safelist. Called on startup and refreshed periodically."""
        import subprocess
        safe = {"127.0.0.1", "127.0.0.53"}  # always protect localhost
        try:
            r = subprocess.run(
                ["ip", "-4", "addr", "show"],
                capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("inet "):
                        # "inet 192.168.1.5/24 brd ..."
                        addr_cidr = line.split()[1]
                        ip = addr_cidr.split("/")[0]
                        safe.add(ip)
                        # /24 neighbours only on private networks. On a public
                        # address the /24 is other customers of the same host
                        # (Linode, OVH, Hetzner), and an attacker renting a VPS
                        # next door must still be blockable.
                        parts = ip.split(".")
                        try:
                            import ipaddress as _ipa
                            _private = _ipa.ip_address(ip).is_private
                        except ValueError:
                            _private = False
                        if len(parts) == 4 and _private:
                            prefix = ".".join(parts[:3]) + "."
                            for i in range(256):
                                safe.add(prefix + str(i))
            # Always protect the default gateway(s)
            r = subprocess.run(["ip", "-4", "route", "show", "default"],
                               capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                bits = line.split()
                if "via" in bits:
                    safe.add(bits[bits.index("via") + 1])
        except Exception as e:
            logger.debug("Auto-safelist IP detection: %s", e)
        self._auto_safelist = safe
        if safe:
            logger.info("Auto-safelist: %d local IPs/subnet IPs protected",
                        len(safe))

    def is_safelisted(self, ip: str) -> bool:
        """Check if an IP is on the safelist (supports both exact IPs and CIDR ranges)."""
        if ip in self.ip_safelist or ip in self._auto_safelist:
            return True
        if self._safelist_networks:
            import ipaddress as _ipa
            try:
                addr = _ipa.ip_address(ip)
                return any(addr in net for net in self._safelist_networks)
            except (ValueError, TypeError):
                pass
        return False

    def configure(self, sp_cfg: dict) -> None:
        """Apply config from server. Rebuilds accounting rules if ports changed."""
        with self._lock:
            if not sp_cfg or not sp_cfg.get("enabled"):
                if self.enabled:
                    self.cleanup()
                    self.enabled = False
                return

            new_version = self._cfg_hash(sp_cfg)
            was_enabled = self.enabled

            self.enabled = True
            self.ports = sp_cfg.get("ports", [])
            self.sensitivity = sp_cfg.get("sensitivity", "standard")
            self.pps_threshold = max(1, int(sp_cfg.get("pps_threshold", 100)))
            self.response_mode = sp_cfg.get("response_mode", "full")
            self.block_cooldown = max(60, int(sp_cfg.get("block_cooldown", 300)))
            self.block_scope = sp_cfg.get("block_scope", "non_service")
            raw_safelist = sp_cfg.get("ip_safelist", [])
            self.ip_safelist = set()
            self._safelist_networks = []
            import ipaddress as _ipa
            for entry in raw_safelist:
                if "/" in entry:
                    try:
                        self._safelist_networks.append(_ipa.ip_network(entry, strict=False))
                    except (ValueError, TypeError):
                        self.ip_safelist.add(entry)
                else:
                    self.ip_safelist.add(entry)

            if new_version != self._config_version:
                logger.info("Service ports config changed, rebuilding accounting rules")
                self._teardown_accounting()
                self._setup_accounting()
                self._config_version = new_version
            elif not self._rules_installed:
                self._setup_accounting()
                self._config_version = new_version

    def _cfg_hash(self, cfg: dict) -> str:
        """Hash the port config to detect changes."""
        import hashlib
        raw = json.dumps(cfg.get("ports", []), sort_keys=True)
        return hashlib.md5(raw.encode()).hexdigest()

    def _build_port_match(self) -> list:
        """Build iptables multiport match args from port entries.
        Returns list of (protocol, ports_csv) tuples.
        Splits into multiple rules if > 15 port entries (iptables multiport limit)."""
        tcp_ports = []
        udp_ports = []
        for entry in self.ports:
            proto = entry.get("protocol", "both")
            val = str(entry.get("port_value", "")).strip()
            if not val:
                continue
            # iptables multiport uses colon for ranges (e.g. 31801:31803), not hyphens
            val = val.replace("-", ":")
            if proto in ("tcp", "both"):
                tcp_ports.extend(p.strip() for p in val.split(",") if p.strip())
            if proto in ("udp", "both"):
                udp_ports.extend(p.strip() for p in val.split(",") if p.strip())

        result = []
        # iptables multiport allows max 15 port entries per rule.
        # A port range (e.g. 8080:8090) counts as 2 entries, not 1.
        for proto, ports in [("tcp", tcp_ports), ("udp", udp_ports)]:
            chunk = []
            weight = 0
            for p in ports:
                w = 2 if ":" in p else 1
                if weight + w > 15 and chunk:
                    result.append((proto, ",".join(chunk)))
                    chunk = []
                    weight = 0
                chunk.append(p)
                weight += w
            if chunk:
                result.append((proto, ",".join(chunk)))
        return result

    def _run_ipt(self, args: list, check: bool = False) -> bool:
        """Run an iptables command. Returns True on success."""
        import subprocess
        cmd = ["iptables"] + args
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if check and r.returncode != 0:
                return False
            return r.returncode == 0
        except Exception as e:
            logger.debug("iptables %s failed: %s", " ".join(args), e)
            return False

    def _input_has_jump(self, chain: str) -> bool:
        """Check if INPUT already has a jump to the given chain."""
        import subprocess
        try:
            r = subprocess.run(
                ["iptables", "-L", "INPUT", "-n"],
                capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                for line in r.stdout.strip().split("\n"):
                    if chain in line:
                        return True
        except Exception:
            pass
        return False

    def _setup_accounting(self) -> None:
        """Install iptables accounting chains for traffic splitting."""
        if not self.ports:
            logger.warning("Service ports: no ports configured, skipping setup")
            return

        # Clean up any stale rules first to prevent duplicate jumps
        self.cleanup_stale()

        # Create chains
        self._run_ipt(["-N", self.CHAIN_ACCOUNT])
        self._run_ipt(["-N", self.CHAIN_BLOCK])

        # Flush any existing rules
        self._run_ipt(["-F", self.CHAIN_ACCOUNT])
        self._run_ipt(["-F", self.CHAIN_BLOCK])

        # Insert jumps only if not already present (prevents duplicates on restart)
        if not self._input_has_jump(self.CHAIN_BLOCK):
            self._run_ipt(["-I", "INPUT", "1", "-j", self.CHAIN_BLOCK])
        if not self._input_has_jump(self.CHAIN_ACCOUNT):
            self._run_ipt(["-I", "INPUT", "2", "-j", self.CHAIN_ACCOUNT])

        # Accounting rules: match service ports (just count, no action)
        port_matches = self._build_port_match()
        if not port_matches:
            logger.error("Service ports: no valid port matches built, aborting setup")
            # Remove the jumps we just added to avoid empty chains catching all traffic
            self._run_ipt(["-D", "INPUT", "-j", self.CHAIN_BLOCK])
            self._run_ipt(["-D", "INPUT", "-j", self.CHAIN_ACCOUNT])
            self._run_ipt(["-F", self.CHAIN_ACCOUNT])
            self._run_ipt(["-X", self.CHAIN_ACCOUNT])
            self._run_ipt(["-F", self.CHAIN_BLOCK])
            self._run_ipt(["-X", self.CHAIN_BLOCK])
            return

        # Batch all accounting rules into a single iptables-restore call
        # instead of spawning one subprocess per rule
        restore_lines = ["*filter"]
        for proto, ports in port_matches:
            restore_lines.append(
                f"-A {self.CHAIN_ACCOUNT} -p {proto} -m multiport"
                f" --dports {ports} -m comment --comment ft_sp_service"
                f" -j RETURN"
            )
        # Non-service traffic counter: everything that didn't match above
        restore_lines.append(
            f"-A {self.CHAIN_ACCOUNT} -m comment"
            f" --comment ft_sp_non_service -j RETURN"
        )
        restore_lines.append("COMMIT\n")

        import subprocess
        try:
            r = subprocess.run(
                ["iptables-restore", "--noflush"],
                input="\n".join(restore_lines),
                capture_output=True, text=True, timeout=15)
            if r.returncode != 0:
                logger.error("Service ports: iptables-restore failed: %s",
                             r.stderr.strip())
                # Fallback: try individual rule installation
                rules_ok = True
                for proto, ports in port_matches:
                    if not self._run_ipt([
                        "-A", self.CHAIN_ACCOUNT,
                        "-p", proto, "-m", "multiport", "--dports", ports,
                        "-m", "comment", "--comment", "ft_sp_service",
                        "-j", "RETURN",
                    ]):
                        rules_ok = False
                if not rules_ok:
                    logger.error("Service ports: rule install failed, rolling back")
                    self._run_ipt(["-D", "INPUT", "-j", self.CHAIN_BLOCK])
                    self._run_ipt(["-D", "INPUT", "-j", self.CHAIN_ACCOUNT])
                    self._run_ipt(["-F", self.CHAIN_ACCOUNT])
                    self._run_ipt(["-X", self.CHAIN_ACCOUNT])
                    self._run_ipt(["-F", self.CHAIN_BLOCK])
                    self._run_ipt(["-X", self.CHAIN_BLOCK])
                    return
                self._run_ipt([
                    "-A", self.CHAIN_ACCOUNT,
                    "-m", "comment", "--comment", "ft_sp_non_service",
                    "-j", "RETURN",
                ])
        except FileNotFoundError:
            logger.warning("iptables-restore not found, falling back to per-rule install")
            for proto, ports in port_matches:
                self._run_ipt([
                    "-A", self.CHAIN_ACCOUNT,
                    "-p", proto, "-m", "multiport", "--dports", ports,
                    "-m", "comment", "--comment", "ft_sp_service",
                    "-j", "RETURN",
                ])
            self._run_ipt([
                "-A", self.CHAIN_ACCOUNT,
                "-m", "comment", "--comment", "ft_sp_non_service",
                "-j", "RETURN",
            ])
        except subprocess.TimeoutExpired:
            logger.error("Service ports: iptables-restore timed out, rolling back")
            self._run_ipt(["-D", "INPUT", "-j", self.CHAIN_BLOCK])
            self._run_ipt(["-D", "INPUT", "-j", self.CHAIN_ACCOUNT])
            self._run_ipt(["-F", self.CHAIN_ACCOUNT])
            self._run_ipt(["-X", self.CHAIN_ACCOUNT])
            self._run_ipt(["-F", self.CHAIN_BLOCK])
            self._run_ipt(["-X", self.CHAIN_BLOCK])
            return

        self._rules_installed = True
        self._reset_counters()
        logger.info("Service port accounting installed: %d port entries",
                     len(self.ports))

    def _teardown_accounting(self) -> None:
        """Remove accounting chains from INPUT."""
        if not self._rules_installed:
            return
        # Remove ALL jump rules from INPUT (loop to catch duplicates from past bugs)
        for chain in [self.CHAIN_BLOCK, self.CHAIN_ACCOUNT]:
            for _ in range(5):  # Remove up to 5 duplicates
                if not self._run_ipt(["-D", "INPUT", "-j", chain]):
                    break
        # Flush and delete chains
        self._run_ipt(["-F", self.CHAIN_ACCOUNT])
        self._run_ipt(["-X", self.CHAIN_ACCOUNT])
        self._run_ipt(["-F", self.CHAIN_BLOCK])
        self._run_ipt(["-X", self.CHAIN_BLOCK])
        self._rules_installed = False
        logger.info("Service port accounting removed")

    def _reset_counters(self) -> None:
        """Reset baseline counters after rule setup."""
        self._prev_service_pkts = 0
        self._prev_non_service_pkts = 0
        self._prev_service_bytes = 0
        self._prev_non_service_bytes = 0
        self._prev_blocked_pkts = 0
        self._last_read = time.monotonic()
        # Zero the iptables counters
        self._run_ipt(["-Z", self.CHAIN_ACCOUNT])
        self._run_ipt(["-Z", self.CHAIN_BLOCK])

    def read_counters(self) -> bool:
        """Read iptables packet/byte counters for service vs non-service traffic.
        Returns True if counters were read successfully."""
        with self._lock:
            if not self._rules_installed:
                return False

            import subprocess
            now = time.monotonic()
            dt = now - self._last_read
            if dt < 5.0:
                return False
            self._last_read = now

            try:
                result = subprocess.run(
                    ["iptables", "-L", self.CHAIN_ACCOUNT, "-nvx"],
                    capture_output=True, text=True, timeout=5)
                if result.returncode != 0:
                    return False

                lines = result.stdout.strip().split("\n")
                service_pkts = 0
                service_bytes = 0
                non_service_pkts = 0
                non_service_bytes = 0

                for line in lines:
                    if "ft_sp_service" in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            service_pkts += int(parts[0])
                            service_bytes += int(parts[1])
                    elif "ft_sp_non_service" in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            non_service_pkts += int(parts[0])
                            non_service_bytes += int(parts[1])

                # Calculate rates
                self.service_pps = max(0, round((service_pkts - self._prev_service_pkts) / dt))
                self.service_bps = max(0, round((service_bytes - self._prev_service_bytes) * 8 / dt))
                self.non_service_pps = max(0, round((non_service_pkts - self._prev_non_service_pkts) / dt))
                self.non_service_bps = max(0, round((non_service_bytes - self._prev_non_service_bytes) * 8 / dt))

                self._prev_service_pkts = service_pkts
                self._prev_non_service_pkts = non_service_pkts
                self._prev_service_bytes = service_bytes
                self._prev_non_service_bytes = non_service_bytes

                # Read blocked counter
                try:
                    br = subprocess.run(
                        ["iptables", "-L", self.CHAIN_BLOCK, "-nvx"],
                        capture_output=True, text=True, timeout=5)
                    if br.returncode == 0:
                        blocked_total = 0
                        for bline in br.stdout.strip().split("\n"):
                            if "ft_sp_block" in bline:
                                bparts = bline.split()
                                if len(bparts) >= 1:
                                    blocked_total += int(bparts[0])
                        self.blocked_pps = max(0, round((blocked_total - self._prev_blocked_pkts) / dt))
                        self._prev_blocked_pkts = blocked_total
                except Exception:
                    pass

                return True

            except Exception as e:
                logger.debug("Service port counter read failed: %s", e)
                return False

    def check_threshold(self) -> bool:
        """Check if non-service traffic exceeds the threshold.
        Returns True if threshold is crossed."""
        return self.non_service_pps > self.pps_threshold

    def identify_sources(self) -> list:
        """Identify top source IPs responsible for non-service traffic.
        Uses conntrack or ss to find active connections to non-service ports."""
        import subprocess

        # Build a set of service ports for filtering + combined safelist
        with self._lock:
            ports_snapshot = list(self.ports)
            safelist_snapshot = self.ip_safelist | self._auto_safelist

        service_ports = set()
        for entry in ports_snapshot:
            val = str(entry.get("port_value", ""))
            for part in val.split(","):
                part = part.strip()
                if "-" in part:
                    try:
                        lo, hi = part.split("-", 1)
                        for p in range(int(lo), int(hi) + 1):
                            service_ports.add(p)
                    except ValueError:
                        pass
                elif part.isdigit():
                    service_ports.add(int(part))

        sources: dict = {}  # {ip: {"pps": approx_count, "ports": set()}}

        # Try conntrack first (most accurate for active connections)
        # Use short timeouts to avoid blocking the main detection loop
        try:
            r = subprocess.run(
                ["conntrack", "-L", "-o", "extended", "--src-nat"],
                capture_output=True, text=True, timeout=3)
            if r.returncode != 0:
                # Fallback: try without --src-nat
                r = subprocess.run(
                    ["conntrack", "-L", "-o", "extended"],
                    capture_output=True, text=True, timeout=3)

            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    # Parse: tcp 6 ... src=1.2.3.4 dst=5.6.7.8 sport=12345 dport=22
                    dport_match = re.search(r'dport=(\d+)', line)
                    src_match = re.search(r'src=(\d+\.\d+\.\d+\.\d+)', line)
                    if dport_match and src_match:
                        dport = int(dport_match.group(1))
                        src_ip = src_match.group(1)
                        if dport not in service_ports:
                            if src_ip not in sources:
                                sources[src_ip] = {"pps": 0, "ports": set()}
                            sources[src_ip]["pps"] += 1
                            sources[src_ip]["ports"].add(dport)
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.debug("conntrack source identification failed: %s", e)

        # Fallback to ss if conntrack gave nothing
        if not sources:
            try:
                r = subprocess.run(
                    ["ss", "-ntu", "state", "established"],
                    capture_output=True, text=True, timeout=3)
                if r.returncode == 0:
                    for line in r.stdout.splitlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 5:
                            local_addr = parts[3]
                            peer_addr = parts[4]
                            # Parse local port
                            lport_str = local_addr.rsplit(":", 1)[-1]
                            if lport_str.isdigit():
                                lport = int(lport_str)
                                if lport not in service_ports:
                                    peer_ip = peer_addr.rsplit(":", 1)[0]
                                    if peer_ip not in sources:
                                        sources[peer_ip] = {"pps": 0, "ports": set()}
                                    sources[peer_ip]["pps"] += 1
                                    sources[peer_ip]["ports"].add(lport)
            except Exception as e:
                logger.debug("ss source identification failed: %s", e)

        # Remove safelisted IPs before ranking
        for safe_ip in safelist_snapshot:
            sources.pop(safe_ip, None)
        # Also remove IPs matching CIDR safelist entries
        if self._safelist_networks:
            import ipaddress as _ipa
            for src_ip in list(sources.keys()):
                try:
                    addr = _ipa.ip_address(src_ip)
                    if any(addr in net for net in self._safelist_networks):
                        sources.pop(src_ip, None)
                except (ValueError, TypeError):
                    pass

        # Sort by connection count descending, take top 50
        top = sorted(sources.items(), key=lambda x: x[1]["pps"], reverse=True)[:50]

        result = []
        for ip, data in top:
            result.append({
                "ip": ip,
                "pps": data["pps"],
                "ports": sorted(data["ports"])[:20],
            })
        self._attack_sources = result
        return result

    MAX_ACTIVE_BLOCKS = 200  # Safety cap: never exceed this many active blocks

    def deploy_blocks(self, sources: list) -> list:
        """Deploy on-node iptables blocks against offending source IPs.
        Returns list of source dicts that were actually blocked."""
        with self._lock:
            if self.response_mode == "pipeline":
                return []

            blocked = []
            now = time.monotonic()
            expires = now + self.block_cooldown

            # Safety cap: don't add blocks if we're already at the limit
            remaining_capacity = max(0, self.MAX_ACTIVE_BLOCKS - len(self._block_rules))
            if remaining_capacity == 0:
                logger.warning("Service port blocks at capacity (%d), skipping new blocks",
                               self.MAX_ACTIVE_BLOCKS)
                return []

            for src in sources[:min(50, remaining_capacity)]:
                ip = src.get("ip", "")
                if not ip or ip in self._block_rules:
                    continue
                # Never block safelisted or local IPs
                if self.is_safelisted(ip):
                    logger.info("Service port block skipped (safelisted): %s", ip)
                    continue
                # Require minimum PPS before blocking (don't block 1-2 PPS noise)
                src_pps = src.get("pps", 0)
                if src_pps < self.min_block_pps:
                    logger.debug("Service port block skipped (pps=%d < min %d): %s",
                                 src_pps, self.min_block_pps, ip)
                    continue

                if self.block_scope == "non_service":
                    # Block only non-service ports: drop packets from this IP
                    # that don't match service ports
                    port_matches = self._build_port_match()
                    # First, allow service port traffic from this IP
                    for proto, ports in port_matches:
                        self._run_ipt([
                            "-I", self.CHAIN_BLOCK, "1",
                            "-s", ip, "-p", proto,
                            "-m", "multiport", "--dports", ports,
                            "-m", "comment", "--comment", f"ft_sp_block_allow_{ip}",
                            "-j", "RETURN",
                        ])
                    # Then drop everything else from this IP
                    self._run_ipt([
                        "-A", self.CHAIN_BLOCK,
                        "-s", ip,
                        "-m", "comment", "--comment", f"ft_sp_block_{ip}",
                        "-j", "DROP",
                    ])
                else:
                    # Full IP block
                    self._run_ipt([
                        "-A", self.CHAIN_BLOCK,
                        "-s", ip,
                        "-m", "comment", "--comment", f"ft_sp_block_{ip}",
                        "-j", "DROP",
                    ])

                self._block_rules[ip] = expires
                blocked.append(src)
                logger.info("Service port block: %s (scope=%s, cooldown=%ds)",
                            ip, self.block_scope, self.block_cooldown)

            return blocked

    def expire_blocks(self) -> int:
        """Remove expired block rules. Returns number removed."""
        with self._lock:
            import subprocess
            now = time.monotonic()
            expired = set()
            for ip, exp_time in list(self._block_rules.items()):
                if now >= exp_time:
                    expired.add(ip)

            if not expired:
                return 0

            # Single iptables call to list all rules, then batch-delete
            try:
                r = subprocess.run(
                    ["iptables", "-L", self.CHAIN_BLOCK, "-n", "--line-numbers"],
                    capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    to_delete = []
                    for line in r.stdout.strip().split("\n"):
                        for ip in expired:
                            # Use exact comment match to avoid substring collisions
                            # (e.g. 1.2.3.4 matching 1.2.3.40)
                            if (f"ft_sp_block_{ip} " in line
                                    or f"ft_sp_block_allow_{ip} " in line
                                    or line.endswith(f"ft_sp_block_{ip}")
                                    or line.endswith(f"ft_sp_block_allow_{ip}")):
                                num = line.split()[0]
                                if num.isdigit():
                                    to_delete.append(int(num))
                                break
                    # Delete in reverse order so line numbers don't shift
                    for num in sorted(to_delete, reverse=True):
                        self._run_ipt(["-D", self.CHAIN_BLOCK, str(num)])
            except Exception as e:
                logger.debug("Block expiry rule cleanup: %s", e)

            for ip in expired:
                del self._block_rules[ip]
                logger.info("Service port block expired: %s", ip)

            return len(expired)

    def cleanup(self) -> None:
        """Remove all accounting and block rules. Called on shutdown/disable."""
        with self._lock:
            if self._rules_installed:
                self._teardown_accounting()
            self._block_rules.clear()
            self._attacking = False
            logger.info("Service port detector cleaned up")

    def cleanup_stale(self) -> None:
        """Check for and remove stale rules from previous runs."""
        import subprocess
        try:
            r = subprocess.run(
                ["iptables", "-L", "INPUT", "-n", "--line-numbers"],
                capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                lines = r.stdout.strip().split("\n")
                for line in reversed(lines):
                    if self.CHAIN_ACCOUNT in line or self.CHAIN_BLOCK in line:
                        num = line.split()[0]
                        if num.isdigit():
                            self._run_ipt(["-D", "INPUT", num])
                            logger.info("Removed stale INPUT jump to %s (rule #%s)",
                                        self.CHAIN_ACCOUNT if self.CHAIN_ACCOUNT in line else self.CHAIN_BLOCK, num)
            # Try to flush and remove stale chains
            for chain in [self.CHAIN_ACCOUNT, self.CHAIN_BLOCK]:
                self._run_ipt(["-F", chain])
                self._run_ipt(["-X", chain])
        except Exception as e:
            logger.debug("Stale rule cleanup: %s", e)


# ---------------------------------------------------------------------------
# Agones SDK Sidecar Client
# ---------------------------------------------------------------------------

class AgonesSidecar:
    """Communicates with the Agones SDK sidecar REST API running in the same pod.
    Used to label GameServer resources when attacks are detected/resolved."""

    LABEL_PREFIX = "flowtriq.com/"

    def __init__(self, port: int = 59358):
        self.base = f"http://localhost:{port}"

    def set_label(self, key: str, value: str) -> bool:
        url = f"{self.base}/metadata/label"
        body = json.dumps({"key": f"{self.LABEL_PREFIX}{key}", "value": value})
        try:
            req = urllib.request.Request(
                url, data=body.encode(), method="PUT",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status == 200
        except Exception as exc:
            logger.warning("Agones sidecar label %s=%s failed: %s", key, value, exc)
            return False

    def delete_label(self, key: str) -> bool:
        url = f"{self.base}/metadata/label"
        body = json.dumps({"key": f"{self.LABEL_PREFIX}{key}"})
        try:
            req = urllib.request.Request(
                url, data=body.encode(), method="DELETE",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status == 200
        except Exception as exc:
            logger.warning("Agones sidecar delete label %s: %s", key, exc)
            return False

    def mark_under_attack(self, family: str, peak_pps: float) -> None:
        self.set_label("under-attack", "true")
        self.set_label("attack-family", family)
        self.set_label("attack-pps", str(int(peak_pps)))

    def clear_attack(self) -> None:
        self.set_label("under-attack", "false")
        self.delete_label("attack-family")
        self.delete_label("attack-pps")


# ---------------------------------------------------------------------------
# Agent Core
# ---------------------------------------------------------------------------

class Agent:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.shutdown = threading.Event()
        self.api = APIClient(cfg)
        self.monitor = PPSMonitor(cfg.get("interface", "auto"))
        self.baseline = BaselineManager(
            window=cfg.get("baseline_window", 300))
        self._baseline_path = '/var/lib/ftagent/baseline.json'
        self.baseline.restore_state(self._baseline_path)
        self.analyser = TrafficAnalyser()
        self.ioc_matcher = IOCMatcher()
        self.ip_blocklist: set = set()  # threat intel IPs from server or local config

        # Load local IOC patterns and blocklist if configured (for air-gapped deployments)
        if cfg.get("ioc_patterns"):
            self.ioc_matcher.load(cfg["ioc_patterns"])
        if cfg.get("ip_blocklist") and isinstance(cfg["ip_blocklist"], list):
            self.ip_blocklist = {e["indicator"] for e in cfg["ip_blocklist"]
                                 if isinstance(e, dict) and e.get("indicator")}

        # GRE deduplication (Feature 1)
        self.gre_decap = GREDecapsulator(
            max_depth=cfg.get("gre_max_depth", 3))
        gre_mode = cfg.get("gre_mode", "auto")
        if gre_mode == "enabled":
            self.gre_decap.enabled = True
            logger.info("GRE deduplication: enabled (forced via config)")
        elif gre_mode == "auto":
            # Auto-detect: check if monitored interface is a GRE tunnel
            if detect_gre_interface(self.monitor.interface):
                self.gre_decap.enabled = True
                logger.info("GRE deduplication: auto-enabled (interface %s is a GRE tunnel)",
                            self.monitor.interface)
            else:
                logger.debug("GRE deduplication: auto — interface %s is not GRE, disabled",
                             self.monitor.interface)
        else:
            logger.debug("GRE deduplication: disabled via config")

        # Hypervisor mode — per-VM tracking (Feature 2)
        self.hypervisor_mode = bool(cfg.get("hypervisor_mode", False))
        self.vm_labels: dict = cfg.get("vm_labels", {})
        if self.hypervisor_mode:
            if cfg.get("pcap_mode", "tcpdump") == "tcpdump":
                logger.warning("Hypervisor mode requires pcap_mode='scapy' for per-VM tracking. "
                               "Switching pcap_mode to 'scapy'. Set pcap_mode='scapy' in config to silence this.")
                cfg["pcap_mode"] = "scapy"
            logger.info("Hypervisor mode enabled — per-VM inner IP tracking active")

        self.pcap = PcapCapture(
            cfg, self.monitor.interface, self.analyser, self.ioc_matcher,
            gre_decap=self.gre_decap, hypervisor_mode=self.hypervisor_mode)

        # Lazy PCAP: defer capture until an attack is detected
        self._pcap_lazy = bool(cfg.get("pcap_lazy", False))
        if self._pcap_lazy and self.pcap.enabled:
            self.pcap.enabled = False
            logger.info("Lazy PCAP mode: capture will start on attack detection")

        # Flow collector (sFlow/NetFlow/IPFIX)
        self.flow: Optional[FlowCollector] = None
        if cfg.get("flow_enabled"):
            self.flow = FlowCollector(cfg)

        # L7 monitoring (configured via server config)
        self.l7: Optional[L7Monitor] = None
        self.l7_enabled = False
        self.l7_thread_running = False
        self.l7_incident_uuid = ""
        self.l7_last_metric_push: float = 0.0

        # Service Port Detection
        self.sp_detector = ServicePortDetector()
        self.sp_detector.detect_local_ips()
        self._sp_last_metrics_push: float = 0.0
        self._sp_metrics_interval = 5  # push split metrics every 5s

        # Agones GameServer sidecar integration
        self.agones: AgonesSidecar | None = None
        if cfg.get("agones_sidecar"):
            self.agones = AgonesSidecar(port=cfg.get("agones_sidecar_port", 59358))
            logger.info("Agones sidecar integration enabled (port %d)",
                        cfg.get("agones_sidecar_port", 59358))
            # Verify sidecar is reachable
            if not self.agones.set_label("agent-ready", "true"):
                logger.warning("Agones sidecar not reachable at localhost:%d — labels will fail until sidecar is running",
                               cfg.get("agones_sidecar_port", 59358))

        self.attacking = False
        self.attack_start: float = 0.0
        self.incident_uuid: str = ""
        self.peak_pps: float = 0.0
        self.peak_bps: float = 0.0
        self.below_count: int = 0
        self._above_count: int = 0  # sustained confirmation counter
        self._last_attack_end: float = 0.0
        self._attack_cooldown: float = 120.0  # suppress re-detection for N seconds after attack ends
        self._attack_holddown: int = 10     # consecutive below-threshold ticks before resolving
        self._confirm_ticks: int = 5        # consecutive above-threshold ticks before opening incident
        self.preferred_firewall: str = cfg.get("preferred_firewall", "iptables")
        self.velocity_curve: collections.deque = collections.deque(maxlen=2000)
        self.last_update: float = 0.0
        self.server_threshold: float | None = None

        # Velocity detection (opt-in via config)
        self._velocity_detection = bool(cfg.get("velocity_detection", False))
        self._prev_tick_pps: float = 0.0

        # Classification voting / locking
        self._classification_votes: dict = {}  # {"tcp_flood": 3, "udp_flood": 1}
        self._classification_locked: str = ""  # locked family once confident

        # Metrics batching: buffer locally, POST every N seconds
        self._metrics_interval = 5  # seconds between API POSTs
        self._metrics_buffer: list = []
        self._metrics_queue: queue.Queue = queue.Queue(maxsize=100)
        self._last_metrics_push: float = 0.0
        self._start_mono: float = time.monotonic()

        # Startup grace period: suppress attack detection for the first 90 seconds
        # so the baseline has time to warm up. Without this, normal traffic spikes
        # during startup (cache warming, log rotation, backup flush) can trigger
        # false positives that erode user trust in the first few minutes.
        self._STARTUP_GRACE_SECONDS = 90

        # Zero-traffic warning: fire once after 5+ minutes of zero PPS
        self._tick_count: int = 0
        self._zero_traffic_warned: bool = False

        # Command deduplication: track executed command IDs
        self._executed_command_ids: set = set()
        self._executed_command_order: collections.deque = collections.deque(maxlen=500)

        # Track active nft mitigation comments so we can clean up on resolve
        self._active_nft_mitigations: set = set()

    @property
    def threshold(self) -> float:
        if self.server_threshold is not None:
            return self.server_threshold
        return self.baseline.threshold

    def _proto_breakdown(self) -> dict:
        """Protocol breakdown from the best available source:
        1. Scapy packet inspection (ground truth — sees drops)
        2. Flow collector data (upstream router visibility)
        3. /proc/net/snmp (kernel counters only)"""
        # When the attack is visible in flow data but not on this host's own
        # interface (transit/monitoring nodes), the flow records describe it and
        # the local packets do not.
        if (self.flow and self.flow.aggregator.flow_count > 0
                and self.flow.aggregator.pps > max(self.monitor.pps * 2, 1)):
            return {
                "tcp": self.flow.aggregator.tcp_pct,
                "udp": self.flow.aggregator.udp_pct,
                "icmp": self.flow.aggregator.icmp_pct,
                "other": 0,
            }
        scapy_proto = self.analyser.protocol_breakdown()
        if sum(v for k, v in scapy_proto.items() if k != "fragments") > 0:
            return scapy_proto
        # tcpdump mode before the incident capture has fed the analyser:
        # the ring tailer's rolling window is real packet data.
        if self.pcap.pcap_mode == "tcpdump" and self.pcap.enabled:
            _w = self.pcap.tailer.window(5)
            _tot = _w["tcp"] + _w["udp"] + _w["icmp"] + _w["other"]
            if _tot > 20:
                return {
                    "tcp": round(_w["tcp"] / _tot * 100, 1),
                    "udp": round(_w["udp"] / _tot * 100, 1),
                    "icmp": round(_w["icmp"] / _tot * 100, 1),
                    "other": round(_w["other"] / _tot * 100, 1),
                }
        # Flow collector has per-protocol breakdowns from flow records
        if self.flow and self.flow.aggregator.flow_count > 0:
            return {
                "tcp": self.flow.aggregator.tcp_pct,
                "udp": self.flow.aggregator.udp_pct,
                "icmp": self.flow.aggregator.icmp_pct,
                "other": 0,
            }
        return {
            "tcp": self.monitor.tcp_pct,
            "udp": self.monitor.udp_pct,
            "icmp": self.monitor.icmp_pct,
            "other": 0,
        }

    def _get_available_interfaces(self) -> list:
        """Read /proc/net/dev and return a list of non-virtual interfaces with traffic info."""
        skip = {"lo", "docker0"}
        skip_prefix = ("br-", "veth", "virbr", "dummy", "tun", "tap", "flannel", "cni", "cali")
        result = []
        try:
            with open("/proc/net/dev") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) != 2:
                        continue
                    name = parts[0].strip()
                    if name in skip or name.startswith(skip_prefix):
                        continue
                    fields = parts[1].split()
                    rx_bytes = int(fields[0]) if len(fields) >= 1 else 0
                    tx_bytes = int(fields[8]) if len(fields) >= 9 else 0
                    result.append({
                        "name": name,
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                        "has_traffic": rx_bytes > 0 or tx_bytes > 0,
                    })
        except (OSError, ValueError):
            pass
        # Sort by rx_bytes descending so the most active interface is first
        result.sort(key=lambda i: i["rx_bytes"], reverse=True)
        return result

    def run(self) -> None:
        logger.info("Flowtriq Agent %s starting on %s",
                    VERSION, self.monitor.interface)

        # Check for updates on startup
        check_for_updates()

        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        threads = [
            threading.Thread(target=self._heartbeat_loop, daemon=True,
                             name="heartbeat"),
            threading.Thread(target=self._config_loop, daemon=True,
                             name="config"),
            threading.Thread(target=self._command_poll_loop, daemon=True,
                             name="command-poll"),
            threading.Thread(target=self._metrics_sender_loop, daemon=True,
                             name="metrics-sender"),
        ]

        # PCAP sniffer thread (tracked for watchdog restart)
        self._sniffer_thread = None
        if self.pcap.enabled:
            self._sniffer_thread = threading.Thread(
                target=self.pcap.background_ring, args=(self.shutdown,),
                daemon=True, name="pcap-ring")
            threads.append(self._sniffer_thread)

        # Health check HTTP server
        health_port = self.cfg.get("health_port", 9100)
        if health_port:
            health = HealthCheckHandler(self, port=health_port)
            threads.append(threading.Thread(
                target=health.start, daemon=True, name="health-check"))

        # Flow collector thread (sFlow/NetFlow/IPFIX)
        if self.flow:
            threads.append(threading.Thread(
                target=self.flow.start, args=(self.shutdown,),
                daemon=True, name="flow-collector"))

        # Auto-update thread
        if self.cfg.get("auto_update", False):
            threads.append(threading.Thread(
                target=self._auto_update_loop, daemon=True,
                name="auto-update"))

        for t in threads:
            t.start()

        # Clean up stale firewall rules from previous runs BEFORE first config fetch
        self.sp_detector.cleanup_stale()
        try:
            import subprocess
            subprocess.run(
                ["nft", "delete", "table", "inet", "flowtriq_xdp"],
                capture_output=True, timeout=5)
        except Exception:
            pass

        # Register atexit handler as backup cleanup for iptables/nft rules.
        # Runs on normal exit and unhandled exceptions (not SIGKILL/OOM).
        import atexit
        def _atexit_cleanup():
            try:
                self.sp_detector.cleanup_stale()
            except Exception:
                pass
            try:
                subprocess.run(
                    ["nft", "delete", "table", "inet", "flowtriq_xdp"],
                    capture_output=True, timeout=5)
            except Exception:
                pass
        atexit.register(_atexit_cleanup)

        self._fetch_config()

        # Detect and report GRE tunnels on startup (Features 1 & 3)
        threading.Thread(
            target=self._report_gre_tunnels, daemon=True,
            name="gre-tunnel-detect").start()

        # Start L7 thread if enabled by server config
        if self.l7 and self.l7_enabled and not self.l7_thread_running:
            self.l7_thread_running = True
            l7t = threading.Thread(target=self._l7_loop, daemon=True, name="l7-monitor")
            l7t.start()

        logger.info("Entering main monitoring loop")
        last_watchdog = time.monotonic()
        while not self.shutdown.is_set():
            loop_start = time.monotonic()
            try:
                self._tick()
            except Exception as exc:
                logger.error("Tick error: %s", exc)

            # Watchdog: check sniffer thread health every 60s
            if (self._sniffer_thread is not None
                    and loop_start - last_watchdog >= 60):
                last_watchdog = loop_start
                if not self._sniffer_thread.is_alive():
                    logger.warning(
                        "Sniffer thread died, restarting...")
                    self._sniffer_thread = threading.Thread(
                        target=self.pcap.background_ring,
                        args=(self.shutdown,),
                        daemon=True, name="pcap-ring")
                    self._sniffer_thread.start()

            # Periodic pcap cleanup every 60 seconds
            if (self.pcap.enabled
                    and loop_start - self.pcap._last_cleanup >= 60):
                self.pcap._last_cleanup = loop_start
                self.pcap.cleanup_pcaps()

            elapsed = time.monotonic() - loop_start
            sleep_for = max(0, 1.0 - elapsed)
            self.shutdown.wait(sleep_for)

        logger.info("Agent shutting down")

    def _save_dashboard_overrides(self, overrides: dict) -> None:
        """Write dashboard-managed values back to config.json so the user can
        see which settings are being controlled by the dashboard vs local."""
        config_path = self.cfg.get("_config_path", CONFIG_PATH)
        try:
            with open(config_path) as f:
                on_disk = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return
        changed = False
        # Update effective values in the main config body
        for key, val in overrides.items():
            if on_disk.get(key) != val:
                on_disk[key] = val
                changed = True
        # Write the _dashboard section so user can see what the server pushed
        prev = on_disk.get("_dashboard", {})
        if prev != overrides:
            on_disk["_dashboard"] = overrides if overrides else {}
            changed = True
        if changed:
            try:
                save_config(config_path, on_disk)
            except OSError as e:
                logger.debug("Could not write dashboard overrides to %s: %s",
                             config_path, e)

    def _signal_handler(self, signum, frame) -> None:
        logger.info("Received signal %d, shutting down...", signum)
        # Clean up service port firewall rules before exit
        try:
            if self.sp_detector.enabled:
                self.sp_detector.cleanup()
        except Exception as e:
            logger.error("Service port cleanup failed during shutdown: %s", e)
        # Clean up nftables XDP rules if any were deployed
        try:
            import subprocess
            subprocess.run(
                ["nft", "delete", "table", "inet", "flowtriq_xdp"],
                capture_output=True, timeout=5)
        except Exception:
            pass
        try:
            self.baseline.save_state(self._baseline_path)
        except Exception as e:
            logger.debug("Baseline save on shutdown: %s", e)
        self.shutdown.set()

    def _tick(self) -> None:
        if not self.monitor.read():
            return

        self._tick_count += 1
        pps = self.monitor.pps
        bps = self.monitor.bps

        # Zero-traffic warning: if agent has been running 5+ minutes with no
        # traffic and baseline never converged, the interface is likely wrong.
        if (self._tick_count >= 300 and not self.baseline.baseline_ready
                and pps == 0 and not self._zero_traffic_warned):
            active_ifaces = [i["name"] for i in self._get_available_interfaces()
                             if i["has_traffic"]]
            logger.warning(
                "Zero traffic detected on interface %s for 5+ minutes. "
                "This usually means the wrong network interface is configured. "
                "Available interfaces with traffic: %s",
                self.monitor.interface,
                ", ".join(active_ifaces) if active_ifaces else "(none)")
            self._zero_traffic_warned = True

        # Snapshot config values to avoid race with config thread mid-tick
        _holddown = self._attack_holddown
        _cooldown = self._attack_cooldown

        # GRE deduplication: subtract encapsulation overhead from BPS (Feature 1).
        # PPS doesn't change (one outer packet = one inner packet).
        # BPS is deflated by the GRE overhead ratio observed in the last window.
        # This makes reported bandwidth match the actual inner traffic volume.
        if self.gre_decap.enabled:
            overhead = self.gre_decap.overhead_ratio
            if overhead > 0:
                bps = bps * (1.0 - overhead)
            self.gre_decap.reset_window()

        # Merge flow collector data when active — flow data provides richer
        # protocol breakdown and source IP visibility from upstream routers.
        # Use flow PPS/BPS if higher than local /proc/net/dev (flow sees
        # traffic before it reaches the kernel, e.g. upstream aggregation).
        if self.flow and self.flow.aggregator.read(dt=1.0):
            flow_pps = self.flow.aggregator.pps
            flow_bps = self.flow.aggregator.bps
            if flow_pps > pps:
                pps = flow_pps
                bps = flow_bps

        # Don't pollute baseline with attack traffic — it would inflate the
        # threshold and make future detection less sensitive.
        # Skip when: attacking, in confirmation window, OR current PPS exceeds
        # threshold. The threshold check catches the first tick of a spike
        # (before _above_count is incremented) that would otherwise leak into
        # the baseline and cause threshold creep.
        _abs_floor = self.server_threshold or 10000
        _in_confirmation = getattr(self, '_above_count', 0) > 0
        _exceeds_threshold = pps > self.threshold
        if not self.attacking and not _in_confirmation and not _exceeds_threshold and (self.baseline.baseline_ready or pps < _abs_floor):
            self.baseline.add(pps, bps)

        # Buffer metrics locally, flush every _metrics_interval seconds.
        # Detection still runs every 1s tick — only the API POST is batched.
        # Use flow protocol breakdown when flow data is richer than /proc/net/snmp
        tcp_pct = self.monitor.tcp_pct
        udp_pct = self.monitor.udp_pct
        icmp_pct = self.monitor.icmp_pct
        if self.flow and self.flow.aggregator.flow_count > 0:
            tcp_pct = self.flow.aggregator.tcp_pct
            udp_pct = self.flow.aggregator.udp_pct
            icmp_pct = self.flow.aggregator.icmp_pct
        self._metrics_buffer.append({
            "pps": round(pps, 1),
            "bps": round(bps, 1),
            "tcp_pct": tcp_pct,
            "udp_pct": udp_pct,
            "icmp_pct": icmp_pct,
            "conn_count": self.monitor.conn_count,
            "threshold": round(self.threshold, 1),
        })
        now = time.monotonic()
        if now - self._last_metrics_push >= self._metrics_interval:
            self._last_metrics_push = now
            self._flush_metrics()
            # Per-VM stats push (Feature 2) — only in hypervisor mode
            if self.hypervisor_mode and self.analyser.inner_dst_ips:
                self._flush_vm_stats()

        # ── Service Port Detection ──────────────────────────────────
        if self.sp_detector.enabled:
            self.sp_detector.read_counters()
            self.sp_detector.expire_blocks()

            # Push split metrics periodically
            if now - self._sp_last_metrics_push >= self._sp_metrics_interval:
                self._sp_last_metrics_push = now
                self._flush_sp_metrics()

            # Check non-service threshold
            if not self.sp_detector._attacking and self.sp_detector.check_threshold():
                self.sp_detector._attacking = True
                logger.warning("SERVICE PORT THRESHOLD CROSSED — non-service PPS=%d threshold=%d",
                               self.sp_detector.non_service_pps, self.sp_detector.pps_threshold)

                # Identify offending sources
                sources = self.sp_detector.identify_sources()

                # Deploy on-node blocks (if response mode includes on-node)
                blocked_sources = []
                if self.sp_detector.response_mode in ("onnode", "full"):
                    blocked_sources = self.sp_detector.deploy_blocks(sources)
                blocks_deployed = len(blocked_sources)

                # Open pipeline incident (if response mode includes pipeline)
                if self.sp_detector.response_mode in ("pipeline", "full") and not self.attacking:
                    self._begin_sp_attack(sources, blocks_deployed)

                # Report blocks AFTER incident opens so we have the UUID
                if blocked_sources:
                    self._report_sp_blocks(blocked_sources)

            elif self.sp_detector._attacking and not self.sp_detector.check_threshold():
                # Require 5 consecutive ticks below threshold (hysteresis)
                self.sp_detector._sp_below_count += 1
                if self.sp_detector._sp_below_count >= 5:
                    self.sp_detector._attacking = False
                    self.sp_detector._sp_below_count = 0
                    logger.info("Service port non-service traffic returned to normal (PPS=%d)",
                                self.sp_detector.non_service_pps)
            elif self.sp_detector._attacking:
                # Still above threshold, reset below counter
                self.sp_detector._sp_below_count = 0

        if not self.attacking:
            # Two detection paths:
            # 1. Baseline-driven: PPS exceeds the dynamic threshold (p99 * 3)
            # 2. Absolute floor: if baseline isn't ready yet and PPS exceeds
            #    a hard floor (10K), treat it as an attack immediately.
            #    This catches attacks on brand-new nodes before enough
            #    samples exist for a meaningful baseline.
            _absolute_floor = self.server_threshold or 10000
            # Lower threshold when 30%+ of source IPs are known-bad (threat intel)
            _effective_threshold = self.threshold
            if self.analyser.blocklist_ratio() > 0.3:
                _effective_threshold = self.threshold * 0.7
            _trigger = pps > _effective_threshold
            if not self.baseline.baseline_ready and pps >= _absolute_floor:
                _trigger = True
            # Warmup safety backstop: during the extended warmup period the 5x
            # multiplier can push the dynamic threshold well above the absolute
            # floor (e.g. p99=20K -> threshold=100K, but floor is 10K).  Keep
            # the absolute floor active as a hard ceiling so obvious attacks
            # that exceed it are never missed just because warmup inflated the
            # dynamic threshold.  The 3x normal multiplier on the floor (30K
            # for the default 10K) still provides headroom above normal traffic.
            if not _trigger and self.baseline.warmup_active:
                _warmup_ceiling = _absolute_floor * 3
                if pps >= _warmup_ceiling:
                    _trigger = True
            # BPS-based trigger: catch amplification attacks that are low PPS but
            # high bandwidth (e.g. NTP monlist at 2K PPS but 20 Gbps).
            if not _trigger and self.baseline.bps_threshold > 0:
                if bps > self.baseline.bps_threshold:
                    _trigger = True
            # During warmup, use a high absolute BPS floor (1 Gbps) to catch
            # massive amplification attacks before baseline converges.
            if not _trigger and not self.baseline.baseline_ready:
                if bps > 1_000_000_000:  # 1 Gbps
                    _trigger = True

            # Velocity detection (opt-in): trigger on extreme rate-of-change even
            # if absolute threshold isn't crossed. Catches ramp-up phases of attacks.
            # Disabled by default -- can produce false positives on bursty workloads.
            if not _trigger and self._velocity_detection and self.baseline.baseline_ready:
                _delta = pps - self._prev_tick_pps
                if _delta > self.baseline.avg_pps * 5 and pps > self.baseline.avg_pps * 2:
                    _trigger = True
                    logger.info("Velocity trigger: delta=%.0f (%.0fx avg), pps=%.0f",
                                _delta, _delta / max(self.baseline.avg_pps, 1), pps)

            # Startup grace period: don't trigger during the first 90 seconds
            # so the baseline can warm up. This prevents false positives from
            # normal startup spikes (cache warming, log rotation, etc.).
            # Exception: truly massive floods (>5x absolute floor) still trigger
            # immediately because those are unambiguously attacks.
            if _trigger and not self.baseline.baseline_ready:
                uptime = time.monotonic() - self._start_mono
                if uptime < self._STARTUP_GRACE_SECONDS and pps < _absolute_floor * 5:
                    _trigger = False

            # Post-attack cooldown: suppress re-detection for N seconds after
            # the last attack ended.  Prevents rapid-fire micro-burst incidents
            # (e.g. 10s open → 10s close → 10s open) that cause alert fatigue.
            # Exception: truly massive spikes (>5x floor) bypass the cooldown
            # because those are unambiguously real attacks.
            # A flood that keeps going through the cooldown is a new wave, not a
            # flap: after 10 consecutive seconds above threshold it opens anyway,
            # so an attacker switching vectors right after an incident closes is
            # still caught.
            if _trigger and self._last_attack_end > 0:
                _cd_elapsed = time.monotonic() - self._last_attack_end
                if _cd_elapsed < _cooldown and pps < _absolute_floor * 5:
                    self._cooldown_above = getattr(self, "_cooldown_above", 0) + 1
                    if self._cooldown_above < 10:
                        _trigger = False
                else:
                    self._cooldown_above = 0
            elif not _trigger:
                self._cooldown_above = 0

            # Sustained-attack confirmation: require N consecutive ticks above
            # threshold before opening an incident (default 3, configurable via
            # confirm_ticks). VoIP registration storms, CDN cache refills, game
            # downloads produce brief spikes that aren't attacks.
            # Exception: massive floods (>5x floor) trigger immediately.
            if _trigger:
                self._above_count = getattr(self, '_above_count', 0) + 1
                # The further above threshold, the less confirmation it needs:
                # a brief spike just over the line waits the full confirm_ticks,
                # a flood at twice the threshold opens after 2 ticks, at four
                # times after 1. Anything over 5x the floor opens immediately.
                _ratio = pps / max(_effective_threshold, 1)
                _needed = self._confirm_ticks
                if _ratio >= 4:
                    _needed = 1
                elif _ratio >= 2:
                    _needed = min(_needed, 2)
                if self._above_count < _needed and pps < _absolute_floor * 5:
                    _trigger = False  # wait for sustained confirmation
            else:
                self._above_count = 0

            if _trigger:
                # Flush buffered metrics immediately so the dashboard sees the spike
                self._flush_metrics()
                self._last_metrics_push = now
                self._begin_attack()
        else:
            if pps > self.peak_pps:
                self.peak_pps = pps
            if bps > self.peak_bps:
                self.peak_bps = bps

            if pps < self.threshold:
                self.below_count += 1
            else:
                self.below_count = 0
                self._above_count = 0  # reset confirmation counter on recovery

            if self.below_count >= _holddown:
                # Flush metrics immediately so dashboard sees the resolution
                self._flush_metrics()
                self._last_metrics_push = now
                self._end_attack()
            elif time.monotonic() - self.last_update >= 5:
                self._update_attack()

        self._prev_tick_pps = pps

    def _flush_metrics(self) -> None:
        """Aggregate buffered metrics and send a single API POST."""
        buf = self._metrics_buffer
        if not buf:
            return
        n = len(buf)
        # Send the latest snapshot with peak values from the buffer window
        agg = {
            "pps":       round(max(m["pps"] for m in buf), 1),
            "bps":       round(max(m["bps"] for m in buf), 1),
            "tcp_pct":   buf[-1]["tcp_pct"],
            "udp_pct":   buf[-1]["udp_pct"],
            "icmp_pct":  buf[-1]["icmp_pct"],
            "conn_count": buf[-1]["conn_count"],
            "threshold": buf[-1]["threshold"],
            "avg_pps":   round(sum(m["pps"] for m in buf) / n, 1),
            "samples":   n,
        }
        self._metrics_buffer = []
        try:
            self._metrics_queue.put_nowait(agg)
        except queue.Full:
            logger.debug("Metrics queue full, dropping current batch")

    def _metrics_sender_loop(self) -> None:
        """Background thread: drains metrics queue and POSTs to API."""
        while not self.shutdown.is_set():
            try:
                agg = self._metrics_queue.get(timeout=2)
            except queue.Empty:
                continue
            try:
                self.api.send_metrics(agg)
            except Exception as e:
                logger.debug("Metrics POST failed: %s", e)

    def _flush_vm_stats(self) -> None:
        """Send per-VM inner IP stats to the backend (Feature 2)."""
        vm_stats = self.analyser.per_vm_breakdown(self.vm_labels)
        if not vm_stats:
            return
        self.api._post("/agent/vm-stats", {
            "vms": vm_stats,
            "gre_dedup_active": self.gre_decap.enabled,
        }, timeout=5)

    def _begin_attack(self) -> None:
        self.attacking = True
        self.attack_start = time.time()

        # Lazy PCAP: start capture now that an attack is detected
        if self._pcap_lazy and not self.pcap.enabled:
            self.pcap.enabled = True
            logger.info("Lazy PCAP: starting capture for attack")
            # Start the ring buffer thread if it wasn't running (lazy mode skipped it)
            if self._sniffer_thread is None or not self._sniffer_thread.is_alive():
                self._sniffer_thread = threading.Thread(
                    target=self.pcap.background_ring, args=(self.shutdown,),
                    daemon=True, name="pcap-ring")
                self._sniffer_thread.start()

        self.peak_pps = self.monitor.pps
        self.peak_bps = self.monitor.bps
        self._live_snapshot = None
        self._attack_via_flow = bool(self.flow is not None
                                     and self.flow.aggregator.pps > max(self.monitor.pps * 2, 1))
        if self._attack_via_flow:
            logger.info("Attack is visible in flow data (flow %.0f pps vs %.0f pps on %s); "
                        "flow records will describe it", self.flow.aggregator.pps,
                        self.monitor.pps, self.monitor.interface)
        if self.flow and self.flow.aggregator.pps > self.peak_pps:
            self.peak_pps = self.flow.aggregator.pps
            self.peak_bps = self.flow.aggregator.bps
        self.below_count = 0
        self._classification_votes = {}
        self._classification_locked = ""
        self.velocity_curve.clear()
        self.analyser.reset()
        self.last_update = time.monotonic()
        if self.pcap.pcap_mode == "tcpdump":
            # The first update feeds the analyser; detection itself only reads a
            # small window so the incident opens without delay on a busy host.
            self.pcap.tailer.reset()
            self._last_ring_feed = time.monotonic() - 5

        # Flush buffered metrics immediately so dashboard sees the spike
        self._flush_metrics()

        # Estimate protocol breakdown + SYN ratio from ring buffer for accurate
        # initial classification.  /proc/net/snmp misses dropped flood packets,
        # so we inspect the actual captured packets from scapy's ring buffer.
        _syn_est = 0.0
        _ring_tcp = _ring_udp = _ring_icmp = 0
        if SCAPY_AVAILABLE and self.pcap.ring_buffer:
            with self.pcap._ring_lock:
                _ring_snapshot = list(self.pcap.ring_buffer)
            _syn_c = _ack_c = 0
            for _rpkt in _ring_snapshot:
                if _rpkt.haslayer(TCP):
                    _ring_tcp += 1
                    _f = _rpkt[TCP].flags
                    if _f & 0x02: _syn_c += 1
                    if _f & 0x10: _ack_c += 1
                elif _rpkt.haslayer(UDP):
                    _ring_udp += 1
                elif _rpkt.haslayer(ICMP):
                    _ring_icmp += 1
            if _syn_c + _ack_c > 0:
                _syn_est = _syn_c / (_syn_c + _ack_c)

        # tcpdump mode: classify from the last few seconds the ring tailer saw.
        # Those seconds are the confirmation ticks, so they are attack traffic.
        _ring_total = _ring_tcp + _ring_udp + _ring_icmp
        _tcpdump_src_ips: dict[str, int] = {}
        _tcpdump_dports: dict = {}
        _ring_other = 0
        if self.pcap.pcap_mode == "tcpdump" and _ring_total == 0:
            try:
                _w = self.pcap.tailer.window(max(3, self._confirm_ticks), max_packets=5000)
            except Exception as _e:
                logger.debug("ring tailer at detection: %s", _e)
                _w = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0, "syn": 0, "ack": 0, "src": {}, "dport": {}}
            _ring_tcp, _ring_udp, _ring_icmp, _ring_other = _w["tcp"], _w["udp"], _w["icmp"], _w["other"]
            _syn_c, _ack_c = _w["syn"], _w["ack"]
            if _syn_c + _ack_c > 0:
                _syn_est = _syn_c / (_syn_c + _ack_c)
            _tcpdump_src_ips = _w["src"]
            _tcpdump_dports = _w["dport"]

        # Use ring buffer protocol data if available, fall back to SNMP
        _ring_total = _ring_tcp + _ring_udp + _ring_icmp + _ring_other
        _init_other = 0.0
        if _ring_total > 10:
            _init_tcp = round(_ring_tcp / _ring_total * 100, 1)
            _init_udp = round(_ring_udp / _ring_total * 100, 1)
            _init_icmp = round(_ring_icmp / _ring_total * 100, 1)
            _init_other = round(_ring_other / _ring_total * 100, 1)
        elif self.flow and self.flow.aggregator.flow_count > 0:
            _init_tcp = self.flow.aggregator.tcp_pct
            _init_udp = self.flow.aggregator.udp_pct
            _init_icmp = self.flow.aggregator.icmp_pct
        else:
            _init_tcp = self.monitor.tcp_pct
            _init_udp = self.monitor.udp_pct
            _init_icmp = self.monitor.icmp_pct

        family = classify_attack(_init_tcp, _init_udp, _init_icmp,
                                 syn_ratio=_syn_est,
                                 dns_detected=sum(self.analyser.dns_queries.values()) >= 10,
                                 top_ports=self.analyser.top_dst_ports(),
                                 tcp_flags=dict(self.analyser.tcp_flags),
                                 other_pct=_init_other,
                                 fragment_pct=self.analyser.fragment_pct())
        # Enrich classification with IOC threat intel
        family, _init_subtype, _init_tool, _ = enrich_from_ioc(
            self.analyser.ioc_hits, family, "")
        started_at = datetime.now(timezone.utc).isoformat()

        # Per-VM: identify which inner IP is being attacked (Feature 2)
        target_vm_ip = ""
        if self.hypervisor_mode and self.gre_decap.enabled:
            target_vm_ip = self.analyser.top_attacked_vm()
            if target_vm_ip:
                vm_label = self.vm_labels.get(target_vm_ip, "")
                label_str = f" ({vm_label})" if vm_label else ""
                logger.warning("ATTACK DETECTED — PPS=%.0f threshold=%.0f family=%s target_vm=%s%s",
                               self.peak_pps, self.threshold, family, target_vm_ip, label_str)
            else:
                logger.warning("ATTACK DETECTED — PPS=%.0f threshold=%.0f family=%s",
                               self.peak_pps, self.threshold, family)
        else:
            logger.warning("ATTACK DETECTED — PPS=%.0f threshold=%.0f family=%s",
                           self.peak_pps, self.threshold, family)

        # Alert-first: open incident before starting PCAP capture
        inc_data = {
            "peak_pps": round(self.peak_pps, 1),
            "peak_bps": round(self.peak_bps, 1),
            "started_at": started_at,
            "attack_family": family,
            "attack_subtype": _init_subtype or None,
            "baseline_pps": round(self.baseline.avg_pps, 1),
            "duration": 0,
            # GRE / hypervisor metadata (Features 1 & 2)
            "gre_dedup_active": self.gre_decap.enabled,
        }
        if _init_tool:
            inc_data["attack_tool"] = _init_tool
        if target_vm_ip:
            inc_data["inner_ip"] = target_vm_ip
            label = self.vm_labels.get(target_vm_ip, "")
            if label:
                inc_data["inner_ip_label"] = label
        if self.hypervisor_mode and self.analyser.inner_dst_ips:
            inc_data["vm_breakdown"] = self.analyser.per_vm_breakdown(self.vm_labels)
        # Include source IPs for immediate visibility: prefer flow collector,
        # fall back to tcpdump ring extraction for PPS-only mode
        if self.flow and self.flow.aggregator.src_ip_count > 0:
            inc_data["top_src_ips"] = [
                {"ip": ip, "count": pkts}
                for ip, pkts in self.flow.aggregator.top_src_ips(20)
            ]
            inc_data["top_dst_ports"] = [
                {"port": port, "count": pkts}
                for port, pkts in self.flow.aggregator.top_dst_ports(20)
            ]
            inc_data["source_ip_count"] = self.flow.aggregator.src_ip_count
        elif _tcpdump_src_ips:
            _sorted_td = sorted(_tcpdump_src_ips.items(), key=lambda x: x[1], reverse=True)[:20]
            inc_data["top_src_ips"] = [{"ip": ip, "count": c} for ip, c in _sorted_td]
            inc_data["source_ip_count"] = len(_tcpdump_src_ips)
            if _tcpdump_dports:
                _sorted_dp = sorted(_tcpdump_dports.items(), key=lambda x: x[1], reverse=True)[:20]
                inc_data["top_dst_ports"] = [{"port": p, "count": c} for p, c in _sorted_dp]
            inc_data["protocol_breakdown"] = {"tcp": _init_tcp, "udp": _init_udp,
                                              "icmp": _init_icmp, "other": _init_other}
        try:
            result = self.api.open_incident(inc_data)
        except Exception as exc:
            logger.error("Failed to open incident: %s — rolling back attack state", exc)
            self.attacking = False
            return

        if result and "uuid" in result:
            self.incident_uuid = result["uuid"]
            logger.info("Incident opened: %s", self.incident_uuid)
            # Apply auto-mitigation commands returned with the incident response
            # so firewall rules take effect immediately without waiting for next poll
            if "pending_commands" in result and result["pending_commands"]:
                logger.info("Applying %d auto-mitigation command(s) from incident response",
                            len(result["pending_commands"]))
                for cmd in result["pending_commands"]:
                    self._execute_command(cmd)
                    cmd_id = cmd.get("id", 0)
                    if cmd_id:
                        if len(self._executed_command_order) == self._executed_command_order.maxlen:
                            evicted = self._executed_command_order[0]
                            self._executed_command_ids.discard(evicted)
                        self._executed_command_ids.add(cmd_id)
                        self._executed_command_order.append(cmd_id)
        else:
            self.incident_uuid = str(uuid.uuid4())
            logger.warning("Using local incident UUID: %s", self.incident_uuid)

        if self.pcap.enabled:
            self.pcap.start_capture(
                incident_uuid=self.incident_uuid,
                api_client=self.api)

        self.velocity_curve.append({
            "t": 0,
            "pps": round(self.peak_pps, 1),
        })

        # Label Agones GameServer as under attack
        if self.agones:
            threading.Thread(
                target=self.agones.mark_under_attack,
                args=(family, self.peak_pps), daemon=True).start()

        # Immediately fetch config to pick up any mitigation commands
        # queued by the server in response to the incident we just opened
        threading.Thread(target=self._fetch_config, daemon=True,
                         name="attack-config-fetch").start()

    # ── Service Port helpers ─────────────────────────────────────────

    def _flush_sp_metrics(self) -> None:
        """Push split traffic metrics to the API."""
        if not self.sp_detector.enabled:
            return
        try:
            self.api._post("/agent/sp/metrics", {
                "service_pps": self.sp_detector.service_pps,
                "service_bps": self.sp_detector.service_bps,
                "non_service_pps": self.sp_detector.non_service_pps,
                "non_service_bps": self.sp_detector.non_service_bps,
                "blocked_pps": self.sp_detector.blocked_pps,
                "active_blocks": len(self.sp_detector._block_rules),
            }, timeout=5)
        except Exception as e:
            logger.debug("SP metrics push failed: %s", e)

    def _report_sp_blocks(self, sources: list) -> None:
        """Report deployed on-node blocks to the API."""
        blocks = []
        for src in sources:
            blocks.append({
                "source_ip": src["ip"],
                "block_scope": self.sp_detector.block_scope,
                "src_pps": src.get("pps", 0),
                "dst_ports": src.get("ports", []),
                "cooldown": self.sp_detector.block_cooldown,
            })
        try:
            self.api._post("/agent/sp/blocks", {
                "incident_uuid": self.incident_uuid if self.attacking else None,
                "blocks": blocks,
            }, timeout=10)
        except Exception as e:
            logger.debug("SP blocks report failed: %s", e)

    def _begin_sp_attack(self, sources: list, blocks_deployed: int) -> None:
        """Open an incident triggered by non-service port threshold crossing.
        Flows through the standard incident pipeline."""
        self.attacking = True
        self.attack_start = time.time()
        # Use the higher of aggregate PPS or non-service PPS as peak
        # (non-service PPS is from iptables counters which may be more accurate)
        self.peak_pps = max(self.monitor.pps, self.sp_detector.non_service_pps)
        self.peak_bps = max(self.monitor.bps, self.sp_detector.non_service_bps)
        self.below_count = 0
        self.velocity_curve.clear()
        self.analyser.reset()
        self._classification_votes = {}
        self._classification_locked = ""
        self.last_update = time.monotonic()

        # Determine zone: check if regular volumetric threshold is also crossed
        regular_trigger = self.monitor.pps > self.threshold
        sp_zone = "both" if regular_trigger else "non_service"

        family = "udp_flood"  # most non-service port attacks are UDP
        proto = self._proto_breakdown()
        family = classify_attack(proto["tcp"], proto["udp"], proto["icmp"],
                                 syn_ratio=self.analyser.syn_ratio(),
                                 dns_detected=sum(self.analyser.dns_queries.values()) >= 10,
                                 top_ports=self.analyser.top_dst_ports(),
                                 tcp_flags=dict(self.analyser.tcp_flags),
                                 other_pct=proto.get("other", 0.0),
                                 fragment_pct=self.analyser.fragment_pct())

        started_at = datetime.now(timezone.utc).isoformat()

        logger.warning("SP INCIDENT OPENING — zone=%s non_service_pps=%d service_pps=%d blocks=%d",
                        sp_zone, self.sp_detector.non_service_pps,
                        self.sp_detector.service_pps, blocks_deployed)

        # Build source IP list for incident
        sp_top_sources = [
            {"ip": s["ip"], "pps": s.get("pps", 0), "ports": s.get("ports", [])}
            for s in sources[:50]
        ]

        inc_data = {
            "peak_pps": round(self.peak_pps, 1),
            "peak_bps": round(self.peak_bps, 1),
            "started_at": started_at,
            "attack_family": family,
            "baseline_pps": round(self.baseline.avg_pps, 1),
            "duration": 0,
            "gre_dedup_active": self.gre_decap.enabled,
            # Service port zone metadata
            "sp_zone": sp_zone,
            "sp_service_pps": self.sp_detector.service_pps,
            "sp_non_service_pps": self.sp_detector.non_service_pps,
            "sp_top_sources": sp_top_sources,
            "sp_blocks_deployed": blocks_deployed,
            # Include source IPs in standard format too
            "top_src_ips": [{"ip": s["ip"], "count": s.get("pps", 0)} for s in sources[:20]],
            "source_ip_count": len(sources),
        }

        result = self.api.open_incident(inc_data)

        if result and "uuid" in result:
            self.incident_uuid = result["uuid"]
            logger.info("SP incident opened: %s", self.incident_uuid)
            if "pending_commands" in result and result["pending_commands"]:
                logger.info("Applying %d auto-mitigation command(s)",
                            len(result["pending_commands"]))
                for cmd in result["pending_commands"]:
                    self._execute_command(cmd)
                    cmd_id = cmd.get("id", 0)
                    if cmd_id:
                        if len(self._executed_command_order) == self._executed_command_order.maxlen:
                            evicted = self._executed_command_order[0]
                            self._executed_command_ids.discard(evicted)
                        self._executed_command_ids.add(cmd_id)
                        self._executed_command_order.append(cmd_id)
        else:
            self.incident_uuid = str(uuid.uuid4())
            logger.warning("SP using local incident UUID: %s", self.incident_uuid)

        if self.pcap.enabled:
            self.pcap.start_capture(
                incident_uuid=self.incident_uuid,
                api_client=self.api)

        self.velocity_curve.append({"t": 0, "pps": round(self.peak_pps, 1)})

        threading.Thread(target=self._fetch_config, daemon=True,
                         name="sp-attack-config-fetch").start()

    # ── Standard attack lifecycle ─────────────────────────────────

    def _feed_ring_sample(self) -> None:
        """tcpdump mode: add a sample of the packets written since the last
        call to the analyser, weighted to the packet count the kernel saw."""
        if self.pcap.pcap_mode != "tcpdump" or not self.pcap.enabled:
            return
        now = time.monotonic()
        last = getattr(self, "_last_ring_feed", 0.0) or (now - 5)
        self._last_ring_feed = now
        try:
            self.pcap.tailer.feed_analyser(self.monitor.pps * max(1.0, now - last))
        except Exception as exc:
            logger.debug("ring sample feed failed: %s", exc)

    def _update_attack(self) -> None:
        if not self.incident_uuid:
            logger.warning("Skipping attack update — no incident UUID")
            return
        self.last_update = time.monotonic()
        elapsed = time.time() - self.attack_start
        self.velocity_curve.append({
            "t": round(elapsed, 1),
            "pps": round(self.monitor.pps, 1),
        })

        # Only sample while the flood is still running, so the decay seconds
        # after it stops do not dilute the attack's statistics.
        if self.monitor.pps >= self.threshold:
            self._feed_ring_sample()
        proto = self._proto_breakdown()
        _frag_pct = self.analyser.fragment_pct()
        _upd_flags = dict(self.analyser.tcp_flags)
        if not any(_upd_flags.values()) and self.pcap.pcap_mode == "tcpdump" and self.pcap.enabled:
            _upd_flags = self.pcap.sample_tcp_flags_from_ring()
        # Only vote while traffic is still above threshold: once the flood stops,
        # the remaining seconds are ordinary background traffic and must not
        # decide what the attack was.
        _live_pps = self.monitor.pps
        if self.flow and self.flow.aggregator.pps > _live_pps:
            _live_pps = self.flow.aggregator.pps
        if not self._classification_locked and _live_pps < self.threshold:
            family = self._classification_votes.get("_last") or "unknown"
            _upd_subtype = None
            _upd_tool = None
        elif not self._classification_locked:
            family = classify_attack(proto["tcp"], proto["udp"], proto["icmp"],
                                     syn_ratio=self.analyser.syn_ratio(),
                                     dns_detected=sum(self.analyser.dns_queries.values()) >= 10,
                                     top_ports=self.analyser.top_dst_ports(),
                                     tcp_flags=_upd_flags,
                                     other_pct=proto.get("other", 0.0),
                                     fragment_pct=_frag_pct)
            family, _upd_subtype, _upd_tool, _ = enrich_from_ioc(
                self.analyser.ioc_hits, family, "")
            # Track consecutive votes: reset counter when family changes
            if family == self._classification_votes.get("_last"):
                self._classification_votes[family] = self._classification_votes.get(family, 0) + 1
            else:
                self._classification_votes = {"_last": family, family: 1}
            if self._classification_votes[family] >= 3:
                self._classification_locked = family
                logger.info("Classification locked: %s (3 consecutive votes)", family)
        else:
            family = self._classification_locked
            _upd_subtype = None
            _upd_tool = None

        # Merge source IP data: use whichever source (scapy, flow, or tcpdump) has more visibility
        _scapy_src_count = len(self.analyser.src_ips)
        _scapy_top_ips = self.analyser.top_src_ips()
        _scapy_top_ports = self.analyser.top_dst_ports()
        _src_count = max(_scapy_src_count, self.analyser._src_ip_hll.count())
        _top_ips = _scapy_top_ips
        _top_ports = _scapy_top_ports
        if self.flow and self.flow.aggregator.src_ip_count > _scapy_src_count:
            _src_count = self.flow.aggregator.src_ip_count
            _top_ips = [{"ip": ip, "count": pkts}
                        for ip, pkts in self.flow.aggregator.top_src_ips(20)]
        if self.flow and (len(self.flow.aggregator.top_dst_ports(20)) > len(_scapy_top_ports)
                          or (getattr(self, "_attack_via_flow", False)
                              and self.flow.aggregator.top_dst_ports(20))):
            _top_ports = [{"port": p, "count": pkts}
                          for p, pkts in self.flow.aggregator.top_dst_ports(20)]
        if (getattr(self, "_attack_via_flow", False) and self.flow
                and self.flow.aggregator.src_ip_count > 0):
            _src_count = max(self.flow.aggregator.src_ip_count, 1)
            _top_ips = [{"ip": ip, "count": pkts}
                        for ip, pkts in self.flow.aggregator.top_src_ips(20)]
        # Fallback: source IPs and ports from the ring tailer if scapy and flow have nothing
        if (not _top_ips or not _top_ports) and self.pcap.pcap_mode == "tcpdump":
            _w = self.pcap.tailer.window(10)
            if not _top_ips and _w["src"]:
                _sorted_td = sorted(_w["src"].items(), key=lambda x: x[1], reverse=True)[:20]
                _top_ips = [{"ip": ip, "count": c} for ip, c in _sorted_td]
                _src_count = max(_src_count, len(_w["src"]))
            if not _top_ports and _w["dport"]:
                _sorted_dp = sorted(_w["dport"].items(), key=lambda x: x[1], reverse=True)[:20]
                _top_ports = [{"port": p, "count": c} for p, c in _sorted_dp]

        # Remember what the attack looked like while it was live, for flow-seen
        # attacks whose flow data is gone by the time the incident resolves.
        if _live_pps >= self.threshold:
            self._live_snapshot = {"proto": proto, "top_ips": _top_ips,
                                   "top_ports": _top_ports, "src_count": _src_count}
        elif getattr(self, "_attack_via_flow", False) and getattr(self, "_live_snapshot", None):
            # Flood over, flow data drained: keep reporting what it looked like
            # instead of this host's background traffic.
            _snap = self._live_snapshot
            proto, _top_ips, _top_ports, _src_count = (
                _snap["proto"], _snap["top_ips"], _snap["top_ports"], _snap["src_count"])
        update_payload = {
            "peak_pps": round(self.peak_pps, 1),
            "peak_bps": round(self.peak_bps, 1),
            "attack_family": family,
            "attack_subtype": _upd_subtype or None,
            "protocol_breakdown": proto,
            "source_ip_count": _src_count,
            "total_packets": self.analyser.total_packets,
            "top_src_ips": _top_ips,
            "top_dst_ports": _top_ports,
            "ioc_hits": list(set(self.analyser.ioc_hits)),
            "spoofing_detected": self.analyser.spoofing_detected(),
            "botnet_detected": self.analyser.botnet_detected(),
            "fragment_count": self.analyser.fragment_count,
            "fragment_pct": _frag_pct,
        }
        if _upd_tool:
            update_payload["attack_tool"] = _upd_tool
        # Per-VM breakdown update (Feature 2)
        if self.hypervisor_mode and self.analyser.inner_dst_ips:
            top_vm = self.analyser.top_attacked_vm()
            if top_vm:
                update_payload["inner_ip"] = top_vm
                label = self.vm_labels.get(top_vm, "")
                if label:
                    update_payload["inner_ip_label"] = label
            update_payload["vm_breakdown"] = self.analyser.per_vm_breakdown(self.vm_labels)
        self.api.update_incident(self.incident_uuid, update_payload)

    def _end_attack(self) -> None:
        duration = time.time() - self.attack_start
        proto = self._proto_breakdown()
        _snap = getattr(self, "_live_snapshot", None) if getattr(self, "_attack_via_flow", False) else None
        if _snap:
            proto = _snap["proto"]
        _top_ports = self.analyser.top_dst_ports()
        _src_ports = self.analyser.top_src_ports()
        _flags = dict(self.analyser.tcp_flags)
        # In tcpdump mode, analyser never sees packets — sample flags from ring pcap
        if not any(_flags.values()) and self.pcap.pcap_mode == "tcpdump" and self.pcap.enabled:
            _flags = self.pcap.sample_tcp_flags_from_ring()
        _avg_pkt = self.analyser.avg_pkt_length()
        _frag_pct = self.analyser.fragment_pct()
        family = classify_attack(
            proto["tcp"], proto["udp"], proto["icmp"],
            syn_ratio=self.analyser.syn_ratio(),
            dns_detected=sum(self.analyser.dns_queries.values()) >= 10,
            top_ports=_top_ports,
            tcp_flags=_flags,
            other_pct=proto.get("other", 0.0),
            fragment_pct=_frag_pct,
        )
        # Derive subtype from port/flag/size evidence
        subtype = classify_subtype(family, _top_ports, _flags, _avg_pkt,
                                   src_ports=_src_ports, fragment_pct=_frag_pct)
        # For TCP-dominant traffic that isn't SYN flood, check for other TCP subtypes
        if family in ("unknown", "tcp_flood") and proto["tcp"] > 40:
            tcp_sub = classify_tcp_subtype(_flags)
            if tcp_sub:
                subtype = tcp_sub
                if family == "unknown":
                    family = "tcp_flood"
        # Enrich classification with IOC threat intel
        family, subtype, _end_tool, _ioc_conf_boost = enrich_from_ioc(
            self.analyser.ioc_hits, family, subtype)

        # Override subtype from payload signatures if we have strong evidence
        if self.analyser.payload_signatures:
            top_sig = max(self.analyser.payload_signatures.items(), key=lambda x: x[1])
            if top_sig[1] >= 5:  # at least 5 matching packets
                _sig_subtypes = {
                    'ntp_monlist': 'ntp_amplification',
                    'memcached': 'memcached_amplification',
                    'cldap': 'cldap_amplification',
                    'chargen': 'chargen_amplification',
                }
                if top_sig[0] in _sig_subtypes:
                    subtype = _sig_subtypes[top_sig[0]]
                    if family in ('udp_flood', 'unknown', 'multi_vector'):
                        family = 'udp_flood'

        # Merge source IP data: prefer flow collector if it has broader visibility
        _scapy_src_count = len(self.analyser.src_ips)
        _src_count = max(_scapy_src_count, self.analyser._src_ip_hll.count())
        _top_ips = self.analyser.top_src_ips()
        _top_ports_final = _top_ports
        if self.flow and self.flow.aggregator.src_ip_count > _src_count:
            _src_count = self.flow.aggregator.src_ip_count
            _top_ips = [{"ip": ip, "count": pkts}
                        for ip, pkts in self.flow.aggregator.top_src_ips(20)]
        if self.flow and len(self.flow.aggregator.top_dst_ports(20)) > len(_top_ports):
            _top_ports_final = [{"port": p, "count": pkts}
                                for p, pkts in self.flow.aggregator.top_dst_ports(20)]
        if _snap:
            _top_ips = _snap["top_ips"] or _top_ips
            _top_ports_final = _snap["top_ports"] or _top_ports_final
            _src_count = max(_src_count, _snap["src_count"])

        # Compute incident-level confidence score (0-100).
        # Combines multiple signals to distinguish real attacks from traffic spikes.
        # Base confidence scales with duration: micro-bursts are uncertain,
        # sustained floods are almost certainly real.
        if duration < 10:
            _conf = 15  # very short burst, likely noise
        elif duration < 30:
            _conf = 25  # borderline
        elif duration < 120:
            _conf = 35  # likely real
        else:
            _conf = 45  # sustained, high confidence base
        # PPS/threshold ratio: higher ratio = more confident
        _ratio = self.peak_pps / max(self.threshold, 1)
        _conf += min(25, int(_ratio * 5))  # up to +25 for 5x+ threshold
        # Source IP analysis
        if _src_count > 5000:
            _conf += 10  # large distributed attack
        elif _src_count > 1000:
            _conf += 5
        # Protocol homogeneity: single-protocol floods are more suspicious
        _dominant = max(proto.get("tcp", 0), proto.get("udp", 0), proto.get("icmp", 0))
        if _dominant > 80:
            _conf += 10  # single protocol dominance
        # Packet size uniformity: attack tools produce uniform sizes
        if _avg_pkt > 0 and self.analyser.pkt_length_std() < 50:
            _conf += 10
        # Duration bonus for sustained attacks
        if duration > 300:
            _conf += 10  # 5+ minutes
        elif duration > 60:
            _conf += 5
        # IOC matches boost
        _conf += min(20, _ioc_conf_boost)
        # Spoofing/botnet indicators
        if self.analyser.spoofing_detected():
            _conf += 10
        if self.analyser.botnet_detected():
            _conf += 10
        _conf = max(0, min(100, _conf))

        logger.warning("ATTACK ENDED -- duration=%.0fs peak_pps=%.0f family=%s subtype=%s confidence=%d",
                       duration, self.peak_pps, family, subtype or "none", _conf)

        if not self.incident_uuid:
            logger.error("Cannot resolve incident -- UUID is empty (open_incident likely failed)")
            # Still must run cleanup below (mitigations, PCAP, Agones, cooldown)
        else:
            _resolve_data = {
                "duration_seconds": round(duration, 1),
                "peak_pps": round(self.peak_pps, 1),
                "peak_bps": round(self.peak_bps, 1),
                "attack_family": family,
                "attack_subtype": subtype or None,
                "confidence": _conf,
                "protocol_breakdown": proto,
                "ioc_hits": list(set(self.analyser.ioc_hits)),
                "spoofing_detected": self.analyser.spoofing_detected(),
                "botnet_detected": self.analyser.botnet_detected(),
                "total_packets": self.analyser.total_packets,
                "source_ip_count": _src_count,
                "src_ip_entropy": self.analyser.src_ip_entropy(),
                "tcp_flag_breakdown": _flags,
                "dns_query_stats": self.analyser.dns_query_stats(),
                "pkt_length_histogram": self.analyser.pkt_length_histogram(),
                "ttl_distribution": self.analyser.ttl_distribution(),
                "velocity_curve": list(self.velocity_curve),
                "top_src_ips": _top_ips,
                "top_dst_ports": _top_ports_final,
                "avg_pkt_length": self.analyser.avg_pkt_length(),
                "fragment_count": self.analyser.fragment_count,
                "fragment_pct": _frag_pct,
            }
            if _end_tool:
                _resolve_data["attack_tool"] = _end_tool
            self.api.resolve_incident(self.incident_uuid, _resolve_data)

        # Remove all active nft mitigations applied during this incident.
        # This is critical: the server may also send xdp_filter_remove commands,
        # but if the API is unreachable those commands never arrive and rules
        # stack indefinitely. Clean up locally regardless of API state.
        self._cleanup_nft_mitigations()

        if self.pcap.enabled:
            pcap_path = self.pcap.stop_capture(self.incident_uuid)
            if pcap_path:
                threading.Thread(
                    target=self.api.upload_pcap,
                    args=(self.incident_uuid, pcap_path),
                    daemon=True,
                ).start()
            self.pcap.cleanup_pcaps()

        # Clear Agones GameServer attack labels
        if self.agones:
            threading.Thread(target=self.agones.clear_attack, daemon=True).start()

        # Lazy PCAP: stop capture now that the attack is resolved
        if self._pcap_lazy and self.pcap.enabled:
            self.pcap.enabled = False
            logger.info("Lazy PCAP: stopping capture, attack resolved")

        self.attacking = False
        self.incident_uuid = ""
        self._last_attack_end = time.monotonic()

    def _heartbeat_loop(self) -> None:
        _last_update_check = time.monotonic()
        while not self.shutdown.is_set():
            self.shutdown.wait(30)
            if self.shutdown.is_set():
                break
            try:
                hb = {
                    "version": VERSION,
                    "baseline_ready": self.baseline.baseline_ready,
                    "baseline_quality": self.baseline.baseline_quality,
                    "baseline_warmup_active": self.baseline.warmup_active,
                    "baseline_total_samples": self.baseline.total_samples,
                    "baseline_avg_pps": round(self.baseline.avg_pps, 1),
                    "baseline_p99_pps": round(self.baseline.p99_pps, 1),
                    "baseline_hourly_ready": self.baseline.hourly_ready,
                    "baseline_current_hour_p99": round(self.baseline.current_hour_p99, 1),
                    "circuit_breaker": self.api.circuit_breaker_state,
                    "retry_queue_size": len(self.api.retry_queue),
                    # GRE dedup status (Feature 1)
                    "gre_dedup_enabled": self.gre_decap.enabled,
                    # Hypervisor mode status (Feature 2)
                    "hypervisor_mode": self.hypervisor_mode,
                    # Hybrid mode: report whether agent has PCAP active (Feature 5)
                    "pcap_active": self.pcap.enabled,
                    "flow_active": self.flow is not None and not getattr(self.flow, '_bind_failed', False),
                    # Interface visibility for dashboard dropdown and diagnostics
                    "interface": self.monitor.interface,
                    "available_interfaces": self._get_available_interfaces(),
                    "zero_traffic_warning": (self._tick_count >= 300
                                             and not self.baseline.baseline_ready
                                             and self.monitor.pps == 0),
                }
                # Export analyser overflow metrics
                if hasattr(self, 'analyser'):
                    hb["src_ip_overflow"] = self.analyser._src_ip_overflow
                    hb["src_ip_count"] = len(self.analyser.src_ips)
                    hb["pkt_samples_count"] = len(self.analyser.pkt_lengths)
                    if self.hypervisor_mode:
                        hb["vm_count"] = len(self.analyser.inner_dst_ips)
                # Export flow collector stats
                if self.flow:
                    hb["flow_collector"] = self.flow.stats
                self.api.heartbeat(hb)
            except Exception as exc:
                logger.error("Heartbeat error: %s", exc)

            # Check for updates every 6 hours
            if time.monotonic() - _last_update_check >= 21600:
                _last_update_check = time.monotonic()
                check_for_updates()

    def _auto_update_loop(self) -> None:
        """Check PyPI for newer version; upgrade if auto_update is on.
        First check after 60 seconds (catch updates quickly), then every 6 hours."""
        first_run = True
        while not self.shutdown.is_set():
            wait_time = 60 if first_run else 21600  # 60s first, then 6 hours
            first_run = False
            self.shutdown.wait(wait_time)
            if self.shutdown.is_set():
                break
            try:
                import urllib.request
                url = "https://pypi.org/pypi/ftagent/json"
                req = urllib.request.Request(
                    url, headers={"User-Agent": f"ftagent/{VERSION}"})
                resp = urllib.request.urlopen(req, timeout=15)
                data = json.loads(resp.read())
                latest = data.get("info", {}).get("version", "")
                if not latest:
                    continue

                def _ver_tuple(v):
                    parts = []
                    for p in v.split("."):
                        try:
                            parts.append(int(p))
                        except ValueError:
                            parts.append(0)
                    return tuple(parts)

                if _ver_tuple(latest) > _ver_tuple(VERSION):
                    logger.info(
                        "Auto-update: newer version %s available (current %s), "
                        "upgrading...", latest, VERSION)
                    previous_version = VERSION
                    import subprocess
                    pip_cmd = [sys.executable, "-m", "pip", "install",
                               "--no-cache-dir", "--upgrade", "ftagent"]
                    break_system = False
                    result = subprocess.run(
                        pip_cmd, capture_output=True, text=True, timeout=120,
                    )
                    # Handle PEP 668 (externally managed Python on Debian 12+, Ubuntu 23.04+)
                    if result.returncode != 0 and "externally-managed-environment" in result.stderr:
                        pip_cmd.insert(-1, "--break-system-packages")
                        break_system = True
                        result = subprocess.run(
                            pip_cmd, capture_output=True, text=True, timeout=120,
                        )
                    if result.returncode != 0:
                        logger.warning(
                            "Auto-update: pip upgrade failed: %s",
                            result.stderr.strip()[:500])
                        continue

                    # Check if binary actually picked up the new version
                    binary_ver = _get_binary_version()
                    if binary_ver and binary_ver != latest:
                        logger.info(
                            "Auto-update: binary still v%s, force-reinstalling...",
                            binary_ver)
                        force_cmd = [sys.executable, "-m", "pip", "install",
                                     "--no-cache-dir", "--force-reinstall",
                                     "--no-deps", f"ftagent=={latest}"]
                        if break_system:
                            force_cmd.insert(-1, "--break-system-packages")
                        subprocess.run(
                            force_cmd, capture_output=True, text=True, timeout=120)

                    # Post-install integrity verification
                    verified = True

                    # Verify installed version matches PyPI's advertised latest
                    if not _verify_installed_version(latest):
                        logger.warning(
                            "Auto-update: version mismatch after install "
                            "(expected %s)", latest)
                        verified = False

                    # Verify the module imports cleanly before restarting
                    if not _verify_module_imports():
                        logger.warning(
                            "Auto-update: new version fails import check")
                        verified = False

                    # Verify the actual binary version
                    binary_ver = _get_binary_version()
                    if binary_ver and binary_ver != latest:
                        logger.warning(
                            "Auto-update: binary reports v%s, expected v%s",
                            binary_ver, latest)
                        verified = False

                    if not verified:
                        logger.warning(
                            "Auto-update: verification failed, rolling back "
                            "to v%s", previous_version)
                        if _pip_install_version(previous_version, break_system):
                            logger.info(
                                "Auto-update: rolled back to v%s",
                                previous_version)
                        else:
                            logger.error(
                                "Auto-update: rollback to v%s failed, "
                                "manual intervention required",
                                previous_version)
                        continue

                    logger.info(
                        "Auto-update: ftagent upgraded to %s (verified). "
                        "Restarting service...", latest)
                    # Auto-restart via systemd if running as service
                    try:
                        subprocess.run(
                            ["systemctl", "restart", "ftagent"],
                            capture_output=True, timeout=30,
                        )
                    except Exception as restart_exc:
                        logger.warning("Auto-update: systemctl restart failed (%s), restart ftagent manually to use v%s", restart_exc, latest)
            except Exception as exc:
                logger.warning("Auto-update check failed: %s", exc)
                # Report update failure to dashboard so operators can see it
                try:
                    self.api._post("/agent/heartbeat", {
                        "update_error": str(exc)[:200],
                        "current_version": VERSION,
                    })
                except Exception:
                    pass

    def _command_poll_loop(self) -> None:
        """Poll for pending commands (iptables rules).
        Normal: every 5 minutes. During attack: every 10 seconds for fast mitigation."""
        while not self.shutdown.is_set():
            interval = 10 if self.attacking else 300
            self.shutdown.wait(interval)
            if self.shutdown.is_set():
                break
            try:
                data = self.api.get_config()
                if data and "pending_commands" in data and data["pending_commands"]:
                    executed = 0
                    for cmd in data["pending_commands"]:
                        cmd_id = cmd.get("id", 0)
                        if cmd_id and cmd_id in self._executed_command_ids:
                            continue
                        self._execute_command(cmd)
                        if cmd_id:
                            if len(self._executed_command_order) == self._executed_command_order.maxlen:
                                evicted = self._executed_command_order[0]
                                self._executed_command_ids.discard(evicted)
                            self._executed_command_ids.add(cmd_id)
                            self._executed_command_order.append(cmd_id)
                        executed += 1
                    if executed:
                        logger.info("Command poll: processed %d commands", executed)
            except Exception as exc:
                logger.error("Command poll error: %s", exc)

    def _config_loop(self) -> None:
        while not self.shutdown.is_set():
            self.shutdown.wait(300)
            if self.shutdown.is_set():
                break
            self._fetch_config()

    def _fetch_config(self) -> None:
        try:
            data = self.api.get_config()
            if data is None:
                return
            # Handle workspace suspension (trial expired / billing inactive)
            if data.get("suspended"):
                if not getattr(self, '_suspended_logged', False):
                    logger.warning("Workspace suspended (billing inactive). "
                                   "Detection paused. Visit your dashboard to subscribe.")
                    self._suspended_logged = True
                # Disable service ports if active
                if self.sp_detector.enabled:
                    self.sp_detector.configure({"enabled": False})
                return
            self._suspended_logged = False
            # Server-triggered forced update
            force_ver = data.get("force_update")
            if force_ver and isinstance(force_ver, str):
                def _ver(v):
                    try: return tuple(int(x) for x in v.split("."))
                    except (ValueError, AttributeError): return (0,)
                if _ver(force_ver) > _ver(VERSION):
                    logger.warning("Server requests forced update to v%s (current v%s), upgrading...",
                                   force_ver, VERSION)
                    import subprocess as _sub
                    try:
                        r = _sub.run([sys.executable, "-m", "pip", "install",
                                      "--no-cache-dir", "--upgrade", f"ftagent=={force_ver}"],
                                     capture_output=True, text=True, timeout=120)
                        if r.returncode != 0 and "externally-managed" in r.stderr:
                            r = _sub.run([sys.executable, "-m", "pip", "install",
                                          "--no-cache-dir", "--upgrade", "--break-system-packages",
                                          f"ftagent=={force_ver}"],
                                         capture_output=True, text=True, timeout=120)
                        if r.returncode == 0:
                            logger.warning("Updated to v%s. Restarting...", force_ver)
                            try:
                                _sub.run(["systemctl", "restart", "ftagent"],
                                         capture_output=True, timeout=30)
                            except Exception:
                                logger.info("Update installed. Restart ftagent manually.")
                        else:
                            logger.warning("Forced update failed: %s", r.stderr[:300])
                    except Exception as e:
                        logger.warning("Forced update error: %s", e)

            if "pps_threshold" in data and data["pps_threshold"]:
                self.server_threshold = max(0.0, float(data["pps_threshold"]))
                logger.info("Server threshold: %.0f", self.server_threshold)
            elif data.get("dynamic_threshold", True):
                self.server_threshold = None
            if "ioc_patterns" in data:
                self.ioc_matcher.load(data["ioc_patterns"])
            if "pcap_enabled" in data:
                self.pcap.enabled = data["pcap_enabled"] and (SCAPY_AVAILABLE or self.pcap.pcap_mode == "tcpdump")
            # Threat intel IP blocklist from server
            if "ip_blocklist" in data and isinstance(data["ip_blocklist"], list):
                new_bl = {entry["indicator"] for entry in data["ip_blocklist"]
                          if isinstance(entry, dict) and entry.get("indicator")}
                if new_bl != self.ip_blocklist:
                    self.ip_blocklist = new_bl
                    self.analyser._blocklist = new_bl
                    logger.info("Threat intel blocklist: %d IPs loaded", len(new_bl))
            # GRE deduplication config from server (Feature 1)
            if "gre_mode" in data:
                gre_mode = data["gre_mode"]
                if gre_mode == "enabled":
                    if not self.gre_decap.enabled:
                        logger.info("GRE dedup: enabled by server config")
                    self.gre_decap.enabled = True
                elif gre_mode == "disabled":
                    if self.gre_decap.enabled:
                        logger.info("GRE dedup: disabled by server config")
                    self.gre_decap.enabled = False
                elif gre_mode == "auto":
                    self.gre_decap.enabled = detect_gre_interface(self.monitor.interface)
            if "gre_max_depth" in data:
                self.gre_decap.max_depth = int(data["gre_max_depth"])
            # Hypervisor mode config from server (Feature 2)
            if "hypervisor_mode" in data:
                was = self.hypervisor_mode
                self.hypervisor_mode = bool(data["hypervisor_mode"])
                self.pcap._hypervisor_mode = self.hypervisor_mode
                if not was and self.hypervisor_mode:
                    logger.info("Hypervisor mode: enabled by server config")
            if "vm_labels" in data and isinstance(data["vm_labels"], dict):
                self.vm_labels = data["vm_labels"]
            # Process pending commands (iptables rules from dashboard)
            # Note: _command_poll_loop also processes these, so deduplicate by command ID
            if "pending_commands" in data and data["pending_commands"]:
                for cmd in data["pending_commands"]:
                    cmd_id = cmd.get("id", 0)
                    if cmd_id and cmd_id in self._executed_command_ids:
                        continue
                    self._execute_command(cmd)
                    if cmd_id:
                        # Bounded deque auto-evicts oldest; keep set in sync
                        if len(self._executed_command_order) == self._executed_command_order.maxlen:
                            evicted = self._executed_command_order[0]
                            self._executed_command_ids.discard(evicted)
                        self._executed_command_ids.add(cmd_id)
                        self._executed_command_order.append(cmd_id)

            # Flow collector config from server (dashboard can enable/configure per node)
            # Dashboard values override local config.json; local values act as
            # fallback for anything the dashboard leaves at its default.
            # After merging, the effective config + a _dashboard section are
            # written back to config.json so the user can see what's in effect.
            flow_cfg = data.get("flow", {})
            if flow_cfg.get("enabled") and not self.flow:
                # Server enabled flow collection — start collector
                merged = dict(self.cfg)
                merged["flow_enabled"] = True
                # Dashboard overrides local config; local is fallback
                _dash_overrides = {}
                for local_key, dash_key, default in [
                    ("flow_protocol", "protocol", "auto"),
                    ("flow_port", "port", 0),
                    ("flow_sample_rate", "sample_rate", 0),
                    ("flow_source_ips", "source_ips", []),
                ]:
                    dash_val = flow_cfg.get(dash_key, default)
                    if dash_val != default:
                        # Dashboard has an explicit value — override local
                        if merged.get(local_key, default) != dash_val:
                            logger.info("Flow config: dashboard overrides %s "
                                        "(%s -> %s)", local_key,
                                        merged.get(local_key, default), dash_val)
                        merged[local_key] = dash_val
                        _dash_overrides[local_key] = dash_val
                    # else: keep whatever is in local config (fallback)
                self.flow = FlowCollector(merged)
                self.flow.aggregator.node_ip = flow_cfg.get("node_ip", "")
                threading.Thread(
                    target=self.flow.start, args=(self.shutdown,),
                    daemon=True, name="flow-collector").start()
                logger.info("Flow collector enabled: %s port %d (filtering dst_ip=%s)",
                           merged["flow_protocol"], self.flow.port, flow_cfg.get("node_ip", ""))
                # Write effective config + dashboard overrides back to config.json
                self._save_dashboard_overrides(_dash_overrides)
            elif flow_cfg.get("enabled") and self.flow:
                # Clear flow collector if bind failed so it retries next cycle
                if getattr(self.flow, '_bind_failed', False):
                    logger.warning("Flow collector bind failed, clearing for retry")
                    self.flow = None
                else:
                    # Update node IP filter (in case node IP changes)
                    self.flow.aggregator.node_ip = flow_cfg.get("node_ip", "")
            elif not flow_cfg.get("enabled") and self.flow:
                logger.info("Flow collector disabled by server config")
                self.flow = None  # thread will exit on next shutdown check

            # L7 config from server
            l7_cfg = data.get("l7", {})
            if l7_cfg.get("enabled"):
                was_enabled = self.l7_enabled
                self.l7_enabled = True
                action = l7_cfg.get("action")
                if action == "auto_detect" and not self.l7:
                    self._l7_auto_detect()
                elif l7_cfg.get("log_path"):
                    self._l7_start(l7_cfg["log_path"], l7_config=l7_cfg)
                    # Start L7 thread if not already running
                    if self.l7 and not self.l7_thread_running:
                        self.l7_thread_running = True
                        l7t = threading.Thread(
                            target=self._l7_loop, daemon=True, name="l7-monitor")
                        l7t.start()
                elif not self.l7 and not was_enabled:
                    logger.warning("L7: enabled but no log_path configured and auto-detect not requested. "
                                   "Configure a log path in dashboard Settings → L7 Detection.")
            elif self.l7:
                logger.info("L7: disabled by server config")
                # Resolve any active L7 incident before disabling
                if hasattr(self, 'l7_incident_uuid') and self.l7_incident_uuid:
                    try:
                        self.api.resolve_incident(self.l7_incident_uuid, {
                            "duration_seconds": 0, "attack_family": "http_flood",
                            "confidence": 50, "status": "resolved"
                        })
                        self._cleanup_nft_mitigations()
                        self.l7_incident_uuid = None
                    except Exception:
                        pass
                self.l7 = None
                self.l7_enabled = False

            # Velocity detection (server can override local config)
            if "velocity_detection" in data:
                self._velocity_detection = bool(data["velocity_detection"])

            # Attack holddown & cooldown (configurable per node)
            if "attack_holddown" in data:
                self._attack_holddown = max(3, int(data["attack_holddown"]))
            if "attack_cooldown" in data:
                self._attack_cooldown = max(10, float(data["attack_cooldown"]))
            if "confirm_ticks" in data:
                self._confirm_ticks = max(2, min(30, int(data["confirm_ticks"])))
            # Preferred firewall from tenant settings
            if "preferred_firewall" in data:
                self.preferred_firewall = data["preferred_firewall"]

            # Service Ports config from server
            sp_cfg = data.get("service_ports", {})
            self.sp_detector.configure(sp_cfg)
            # Refresh local IP safelist in case NICs changed
            if sp_cfg.get("enabled"):
                self.sp_detector.detect_local_ips()

            # Mirror mode config from server
            if data.get("mirror_blocked"):
                if hasattr(self, 'mirror_engine'):
                    logger.warning("Mirror mode blocked by server: %s",
                                   data.get("mirror_message", 'subscription required'))
            if "mirror_ip_limit" in data:
                ip_limit = int(data["mirror_ip_limit"])
                if ip_limit > 0:
                    if self.mirror_counter is not None:
                        self.mirror_counter._max_ips = min(ip_limit, 100000)
                    if hasattr(self, 'per_ip_baseline'):
                        self.per_ip_baseline._max_ips = min(ip_limit, 100000)
                    logger.debug("Mirror IP limit set to %d", ip_limit)
            if "mirror_ip_labels" in data and hasattr(self, 'mirror_ip_labels'):
                labels = data["mirror_ip_labels"]
                self.mirror_ip_labels = labels if isinstance(labels, dict) else {}
            # Update monitored subnets from server config
            if "mirror_subnets" in data and hasattr(self, '_monitored_networks'):
                import ipaddress
                new_nets = []
                for cidr in (data["mirror_subnets"] or []):
                    try:
                        new_nets.append(ipaddress.ip_network(cidr, strict=False))
                    except (ValueError, TypeError):
                        pass
                if new_nets != self._monitored_networks:
                    self._monitored_networks = new_nets
                    if new_nets:
                        logger.info("Mirror subnets updated: %d networks", len(new_nets))

        except Exception as exc:
            logger.error("Config fetch error: %s", exc)

    # ── GRE Tunnel Detection & Auto-Whitelisting (Feature 3) ───────────────

    def _report_gre_tunnels(self) -> None:
        """
        Detect active GRE tunnels on this node and report them to the backend.
        Backend will:
          - Auto-whitelist tunnel endpoint IPs to prevent accidental blocking
          - Store tunnel metadata for dashboard display
          - Prompt the user to review the auto-whitelist

        Called once on startup in a background thread. Safe to call if no GRE
        tunnels exist — sends empty list, backend records nothing.
        """
        tunnels = detect_gre_tunnels()
        if tunnels:
            names = [t["name"] for t in tunnels]
            remotes = [t["remote_ip"] for t in tunnels]
            logger.info("GRE tunnels detected: %s (remote endpoints: %s)",
                        ", ".join(names), ", ".join(remotes))
        else:
            logger.debug("GRE tunnel detection: no tunnels found on this node")

        # Report to backend regardless (empty list = no tunnels, backend clears stale)
        try:
            result = self.api._post("/agent/gre-tunnels", {
                "tunnels": tunnels,
                "gre_dedup_active": self.gre_decap.enabled,
            }, timeout=10, retries=2)
            if result and result.get("whitelisted"):
                logger.info("Backend auto-whitelisted GRE endpoint(s): %s",
                            ", ".join(result["whitelisted"]))
        except Exception as exc:
            logger.debug("GRE tunnel report failed (non-critical): %s", exc)

    # ── L7 Methods ─────────────────────────────────────────────────────────

    def _l7_auto_detect(self) -> None:
        logger.info("L7: running web server auto-detection...")
        result = detect_web_server()
        self.api._post("/agent/l7/detect", {
            "web_server": result["web_server"],
            "server_version": result.get("server_version"),
            "detected_paths": result["detected_paths"],
        }, retries=2)
        if result["web_server"]:
            logger.info("L7: detected %s, paths: %s",
                        result["web_server"], result["detected_paths"])
        else:
            logger.info("L7: no web server detected")

    def _l7_start(self, log_path: str, l7_config: dict = None) -> None:
        if self.l7 and self.l7.log_path == log_path:
            # Update thresholds on existing monitor without restarting
            if l7_config and self.l7:
                cfg = l7_config
                if cfg.get("rps_threshold"):
                    self.l7._rps_threshold_override = cfg["rps_threshold"]
                if cfg.get("error_rate_threshold"):
                    self.l7._error_rate_threshold = cfg["error_rate_threshold"]
                sens = cfg.get("sensitivity", "medium")
                self.l7._sensitivity_multiplier = {"low": 8, "medium": 5, "high": 3}.get(sens, 5)
                self.l7._min_rps = {"low": 250, "medium": 150, "high": 75}.get(sens, 150)
            return
        self._l7_log_path = log_path
        logger.info("L7: starting access log monitoring on %s", log_path)
        self.l7 = L7Monitor(log_path, self.api, l7_config=l7_config)
        if not self.l7.open():
            logger.warning("L7: %s not available yet, will retry on next cycle", log_path)
            self.l7 = None
            # Don't report failure -- file may appear after log rotation
        else:
            # Tell server we're actively monitoring this path
            self.api._post("/agent/l7/detect", {
                "web_server": "detected",
                "detected_paths": [log_path],
                "active_log_path": log_path,
            }, retries=1)

    def _l7_loop(self) -> None:
        logger.info("L7: monitoring thread started")
        _l7_retry_count = 0
        while not self.shutdown.is_set():
            self.shutdown.wait(1)
            if self.shutdown.is_set():
                break
            if not self.l7:
                # File wasn't available (log rotation). Retry every 30s.
                _l7_retry_count += 1
                if _l7_retry_count % 30 == 0:  # every 30s (30 * 1s)
                    cfg = {"log_path": getattr(self, '_l7_log_path', None)}
                    if cfg["log_path"]:
                        self._l7_start(cfg["log_path"])
                        if self.l7:
                            _l7_retry_count = 0
                continue
            try:
                stats = self.l7.tick()
                if not stats:
                    continue
                now = time.monotonic()
                if now - self.l7_last_metric_push >= 10:
                    self.l7_last_metric_push = now
                    self.api._post("/agent/l7/metrics", stats, retries=1)
                attack_info = self.l7.check_attack(stats)
                if not attack_info:
                    continue
                # When L3/L4 attack is active, still report L7 but flag as correlated
                # so the dashboard can show the full picture of multi-vector attacks.
                if attack_info["type"] == "l7_flood" and self.attacking:
                    logger.info("L7: detected during active L3/L4 attack — reporting as correlated")
                    attack_info["correlated_l3l4"] = True
                if attack_info["type"] == "l7_flood":
                    self._l7_begin_attack(attack_info)
                elif attack_info["type"] == "l7_flood_end":
                    self._l7_end_attack(attack_info)
                elif attack_info["type"] == "l7_flood_update":
                    self._l7_update_attack(attack_info)
            except Exception as exc:
                logger.error("L7 tick error: %s", exc)

    def _l7_begin_attack(self, info: dict) -> None:
        rps = info["rps"]
        baseline_rps = info.get("baseline_rps", 0)
        subtype = info.get("attack_subtype", "l7_flood")
        logger.warning("L7 ATTACK DETECTED — type=%s RPS=%.0f baseline=%.0f reasons=%s",
                       subtype, rps, baseline_rps, info["reasons"])
        self.l7_peak_rps = rps
        self.l7_baseline_rps = baseline_rps
        self.l7_velocity_curve = collections.deque([{"t": 0, "rps": round(rps, 1)}], maxlen=2000)
        self.l7_attack_start = time.time()
        stats = info.get("stats", {})
        payload = {
            "peak_pps": 0,
            "peak_bps": 0,
            "rps": round(rps),
            "baseline_rps": round(baseline_rps, 1),
            "started_at": datetime.now(timezone.utc).isoformat(),
            "attack_family": "http_flood",
            "attack_subtype": subtype,
        }
        if info.get("correlated_l3l4"):
            payload["correlated_l3l4"] = True
        result = self.api.open_incident(payload)
        if result and "uuid" in result:
            self.l7_incident_uuid = result["uuid"]
        else:
            self.l7_incident_uuid = str(uuid.uuid4())

        # Trigger PCAP capture for L7 attacks too
        if self.pcap.enabled:
            self.pcap.start_capture(
                incident_uuid=self.l7_incident_uuid,
                api_client=self.api)

        # Use real protocol data from scapy/SNMP instead of hardcoding
        real_proto = self._proto_breakdown()
        self.api.update_incident(self.l7_incident_uuid, {
            "attack_family": "http_flood",
            "attack_subtype": subtype,
            "rps": round(rps),
            "baseline_rps": round(baseline_rps, 1),
            "source_ip_count": stats.get("unique_ips", 0),
            "top_src_ips": [{"ip": ip, "count": cnt}
                           for ip, cnt in list(stats.get("top_ips", {}).items())[:50]],
            "top_dst_ports": stats.get("top_paths", {}),
            "protocol_breakdown": real_proto,
            # New L7-specific fields
            "l7_error_rate": stats.get("error_rate", 0),
            "l7_status_codes": stats.get("status_codes", {}),
            "l7_top_user_agents": stats.get("top_user_agents", {}),
            "l7_threat_patterns": stats.get("threat_patterns", {}),
            "l7_protocol_versions": stats.get("protocol_versions", {}),
        })

    def _l7_update_attack(self, info: dict) -> None:
        if not self.l7_incident_uuid:
            return
        rps = info.get("rps", 0)
        if rps > getattr(self, 'l7_peak_rps', 0):
            self.l7_peak_rps = rps
        stats = info.get("stats", {})
        subtype = _classify_l7_subtype(stats) if stats else "l7_flood"

        # Track RPS velocity curve
        elapsed = time.time() - getattr(self, 'l7_attack_start', time.time())
        if not hasattr(self, 'l7_velocity_curve') or not isinstance(self.l7_velocity_curve, collections.deque):
            self.l7_velocity_curve = collections.deque(maxlen=2000)
        self.l7_velocity_curve.append({"t": round(elapsed, 1), "rps": round(rps, 1)})

        bot_pct = stats.get("bot_request_pct", 0)
        # Use accumulated attack-wide data for IPs, paths, UAs, status codes
        # so dashboard shows running totals, not just the last 10-second window
        accum = self.l7.get_attack_summary() if self.l7 else {}
        accum_ips = accum.get("top_ips", stats.get("top_ips", {}))
        accum_paths = accum.get("top_paths", stats.get("top_paths", {}))
        accum_total = accum.get("total_requests", stats.get("total_requests", 0))

        self.api.update_incident(self.l7_incident_uuid, {
            "attack_family": "http_flood",
            "attack_subtype": subtype,
            "rps": round(rps),
            "baseline_rps": round(getattr(self, 'l7_baseline_rps', 0), 1),
            "source_ip_count": len(accum_ips),
            "total_packets": accum_total,
            "top_src_ips": [{"ip": ip, "count": cnt}
                           for ip, cnt in list(accum_ips.items())[:50]],
            "top_dst_ports": accum_paths,
            "protocol_breakdown": self._proto_breakdown(),
            "botnet_detected": bot_pct > 70,
            "l7_error_rate": stats.get("error_rate", 0),
            "l7_status_codes": accum.get("status_codes", stats.get("status_codes", {})),
            "l7_top_user_agents": accum.get("top_user_agents", stats.get("top_user_agents", {})),
            "l7_threat_patterns": accum.get("threat_patterns", stats.get("threat_patterns", {})),
            "l7_protocol_versions": accum.get("protocol_versions", stats.get("protocol_versions", {})),
        })

    def _l7_end_attack(self, info: dict) -> None:
        if not self.l7_incident_uuid:
            return
        duration = info.get("duration_seconds", 0)
        peak_rps = getattr(self, 'l7_peak_rps', info.get("peak_rps", 0))
        baseline_rps = getattr(self, 'l7_baseline_rps', 0)
        subtype = info.get("attack_subtype", "l7_flood")
        logger.warning("L7 ATTACK ENDED — type=%s duration=%.0fs peak_rps=%.0f",
                       subtype, duration, peak_rps)

        # Stop PCAP capture
        try:
            if self.pcap.capturing:
                pcap_path = self.pcap.stop_capture(self.l7_incident_uuid)
                if pcap_path:
                    threading.Thread(
                        target=self.api.upload_pcap,
                        args=(self.l7_incident_uuid, pcap_path),
                        daemon=True,
                    ).start()
                self.pcap.cleanup_pcaps()
        except Exception as exc:
            logger.error("L7: PCAP stop error: %s", exc)

        stats = info.get("stats", {})
        summary = info.get("attack_summary", {})
        bot_pct = stats.get("bot_request_pct", summary.get("bot_request_pct", 0))

        # Finalize velocity curve
        velocity = getattr(self, 'l7_velocity_curve', collections.deque(maxlen=2000))
        velocity.append({"t": round(duration, 1), "rps": round(info.get("rps", 0), 1)})

        self.api.resolve_incident(self.l7_incident_uuid, {
            "duration_seconds": duration,
            "peak_pps": 0,
            "peak_bps": 0,
            "peak_rps": round(peak_rps),
            "baseline_rps": round(baseline_rps, 1),
            "attack_family": "http_flood",
            "attack_subtype": subtype,
            "protocol_breakdown": self._proto_breakdown(),
            "source_ip_count": len(summary.get("top_ips", stats.get("top_ips", {}))),
            "total_packets": summary.get("total_requests", stats.get("total_requests", 0)),
            "botnet_detected": bot_pct > 70,
            "velocity_curve": list(velocity),
            # Use accumulated attack-wide data (summary), not last-window (stats)
            "top_src_ips": [{"ip": ip, "count": cnt}
                           for ip, cnt in list(summary.get("top_ips", stats.get("top_ips", {})).items())[:50]],
            "top_dst_ports": summary.get("top_paths", stats.get("top_paths", {})),
            # Full attack-wide L7 enrichment
            "l7_error_rate": summary.get("error_rate", stats.get("error_rate", 0)),
            "l7_status_codes": summary.get("status_codes", stats.get("status_codes", {})),
            "l7_top_user_agents": summary.get("top_user_agents", stats.get("top_user_agents", {})),
            "l7_targeted_paths": summary.get("top_paths", stats.get("top_paths", {})),
            "l7_threat_patterns": summary.get("threat_patterns", stats.get("threat_patterns", {})),
            "l7_protocol_versions": summary.get("protocol_versions", stats.get("protocol_versions", {})),
        })
        self._cleanup_nft_mitigations()
        self.l7_incident_uuid = ""
        self.l7_peak_rps = 0

    def _execute_command(self, cmd: dict) -> None:
        """Execute a pending command (iptables/sysctl/xdp) from the dashboard."""
        cmd_id = cmd.get("id", 0)
        cmd_type = cmd.get("command_type", "iptables")
        cmd_text = cmd.get("command_text", "")
        title = cmd.get("title", "")

        if not cmd_text:
            return

        logger.info("Executing %s command #%d: %s", cmd_type, cmd_id, title)

        # XDP/eBPF commands: JSON-based spec, handled separately
        if cmd_type == "xdp":
            result = self._execute_xdp_command(cmd_id, cmd_text, title)
            return

        allowed_prefixes = (
            "iptables ", "ip6tables ", "ipset ", "sysctl ",
            "nft ", "ufw ", "firewall-cmd ", "tc ", "ip route ",
            "fail2ban-client ", "nginx ", "apache2ctl ",
            "rm -f /etc/nginx/conf.d/ft_",
            "rm -f /etc/apache2/conf-enabled/ft_",
            "for cc in ",
            "echo ",          # L7 nginx/apache config generation
            "xdp-filter ",    # XDP filter attach/drop/port
        )
        errors = []
        applied = 0

        for line in cmd_text.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            # Safety: only allow iptables/ipset/sysctl commands
            if not any(line.startswith(p) for p in allowed_prefixes):
                errors.append(f"Blocked unsafe command: {line}")
                logger.warning("Blocked unsafe command: %s", line)
                continue
            # Block shell metacharacters that enable injection.
            # Exception: 'shell' type commands (L7 nginx/apache rules) are
            # template-generated with sanitized fields and need shell features.
            # They still must pass the prefix allowlist above.
            _is_shell_type = (cmd_type == "shell")
            if not _is_shell_type and (';' in line or '`' in line or '$' in line or '|' in line or '>' in line or '<' in line):
                errors.append(f"Blocked command with shell injection chars: {line}")
                logger.warning("Blocked shell injection in command: %s", line)
                continue
            # Shell type: still block backtick subshells (never legitimate)
            if _is_shell_type and '`' in line:
                errors.append(f"Blocked backtick subshell in shell command: {line}")
                logger.warning("Blocked backtick in shell command: %s", line)
                continue
            # Block destructive commands that could lock out the server
            _tokens = line.split()
            _destructive_tokens = {"-F", "-X", "--flush", "--delete-chain"}
            _destructive_policy = [("-P", "INPUT", "DROP"), ("-P", "INPUT", "REJECT")]
            if any(t in _destructive_tokens for t in _tokens):
                errors.append(f"Blocked destructive firewall command: {line}")
                logger.warning("Blocked destructive command: %s", line)
                continue
            if any(all(p in _tokens for p in combo) for combo in _destructive_policy):
                errors.append(f"Blocked destructive firewall command: {line}")
                logger.warning("Blocked destructive command: %s", line)
                continue
            # Sysctl whitelist: only allow known-safe kernel parameters
            if line.startswith("sysctl "):
                _safe_sysctl = {
                    "net.ipv4.tcp_syncookies", "net.ipv4.tcp_max_syn_backlog",
                    "net.ipv4.tcp_synack_retries", "net.ipv4.tcp_syn_retries",
                    "net.ipv4.icmp_echo_ignore_broadcasts",
                    "net.ipv4.icmp_ignore_bogus_error_responses",
                    "net.ipv4.conf.all.log_martians",
                    "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_time",
                    "net.core.somaxconn", "net.core.netdev_max_backlog",
                    "net.netfilter.nf_conntrack_udp_timeout",
                    "net.netfilter.nf_conntrack_udp_timeout_stream",
                }
                # Extract exact sysctl key: "sysctl -w key=value" or "sysctl key=value"
                _sysctl_parts = line.split()
                _sysctl_key = None
                for _sp in _sysctl_parts[1:]:
                    if _sp.startswith("-"):
                        continue
                    _sysctl_key = _sp.split("=")[0]
                    break
                if _sysctl_key not in _safe_sysctl:
                    errors.append(f"Blocked unsafe sysctl: {line}")
                    logger.warning("Blocked non-whitelisted sysctl: %s", line)
                    continue
            # Block null routes to private/reserved IPs
            if "blackhole" in line and line.startswith("ip route "):
                import ipaddress as _ipa
                _parts = line.split()
                for _p in _parts:
                    try:
                        _addr = _ipa.ip_address(_p.split("/")[0])
                        if _addr.is_private or _addr.is_loopback or _addr.is_reserved:
                            errors.append(f"Blocked blackhole route to private/reserved IP: {line}")
                            logger.warning("Blocked blackhole to private IP: %s", line)
                            break
                    except ValueError:
                        continue
                else:
                    pass  # no private IP found, allow
                if any("Blocked blackhole" in e for e in errors[-1:]):
                    continue
            # Auto-create nft table/chain if the command adds a rule
            if line.startswith("nft add rule "):
                parts = line.split()
                # nft add rule <family> <table> <chain> ...
                if len(parts) >= 6:
                    nft_family, nft_tbl, nft_chn = parts[3], parts[4], parts[5]
                    # Map chain name to hook type (input->input, output->output, forward->forward)
                    hook = nft_chn if nft_chn in ("input", "output", "forward") else "input"
                    import subprocess as _sp
                    _sp.run(["nft", "add", "table", nft_family, nft_tbl],
                            capture_output=True, timeout=5)
                    _sp.run(["nft", "add", "chain", nft_family, nft_tbl, nft_chn,
                             f"{{ type filter hook {hook} priority 0 ; policy accept ; }}"],
                            capture_output=True, timeout=5)
                    # Prevent rule stacking: if the rule has a comment, remove
                    # existing rules with that comment before adding the new one
                    _comment_match = re.search(r'comment\s+"([^"]+)"', line)
                    if _comment_match:
                        _cmt = _comment_match.group(1)
                        _sp.run(
                            f"for h in $(nft -a list chain {nft_family} {nft_tbl} {nft_chn} 2>/dev/null "
                            f"| grep '\"{_cmt}\"' | grep -oP 'handle \\K\\d+'); do "
                            f"nft delete rule {nft_family} {nft_tbl} {nft_chn} handle $h; done 2>/dev/null || true",
                            shell=True, capture_output=True, timeout=10,
                        )
                        self._active_nft_mitigations.add(_cmt)
            try:
                import subprocess
                if _is_shell_type:
                    # Shell-type commands (L7 nginx/apache) need shell=True
                    # for pipes, redirects, and subshells
                    result = subprocess.run(
                        line, shell=True, capture_output=True, text=True,
                        timeout=30,
                    )
                else:
                    result = subprocess.run(
                        shlex.split(line), capture_output=True, text=True,
                        timeout=30,
                    )
                if result.returncode == 0:
                    applied += 1
                    logger.info("Applied: %s", line)
                else:
                    err = result.stderr.strip() or f"exit code {result.returncode}"
                    errors.append(f"{line}: {err}")
                    logger.warning("Command failed: %s — %s", line, err)
            except Exception as exc:
                errors.append(f"{line}: {exc}")
                logger.error("Command error: %s — %s", line, exc)

        # Report back to server
        status = "applied" if not errors else ("failed" if not applied else "applied")
        error_msg = "; ".join(errors) if errors else None
        self.api._post("/agent/commands/ack", {
            "command_id": cmd_id,
            "status": status,
            "error": error_msg,
        }, retries=2)

    def _execute_xdp_command(self, cmd_id: int, spec_json: str, title: str) -> None:
        """Execute an XDP/eBPF filter command.

        XDP filters provide kernel-bypass packet filtering at line rate,
        orders of magnitude faster than iptables for high-PPS attacks.

        Supports two modes:
        1. nftables-based (fallback): uses nft for filtering when XDP tools unavailable
        2. XDP-native: uses ip link + BPF programs when xdp-loader/bpftool available

        Spec format (JSON):
        {
            "type": "xdp_filter" | "xdp_filter_remove",
            "target": "192.0.2.1",
            "proto": "udp" | "tcp" | "icmp" | "any",
            "dport": 53,           // optional
            "action": "drop" | "pass",
            "rate_pps": 10000      // optional, packets per second
        }
        """
        import json as _json
        import subprocess

        errors = []
        applied = 0

        try:
            spec = _json.loads(spec_json)
        except Exception as exc:
            self.api._post("/agent/commands/ack", {
                "command_id": cmd_id,
                "status": "failed",
                "error": f"Invalid XDP spec JSON: {exc}",
            }, retries=2)
            return

        spec_type = spec.get("type", "")
        target = spec.get("target", "")
        proto = spec.get("proto", "any")
        dport = spec.get("dport")
        action = spec.get("action", "drop")
        rate_pps = spec.get("rate_pps")

        if not target:
            self.api._post("/agent/commands/ack", {
                "command_id": cmd_id,
                "status": "failed",
                "error": "XDP spec missing target IP",
            }, retries=2)
            return

        # Sanitize target IP (prevent injection)
        import re
        if not re.match(r'^[\da-fA-F.:]+$', target):
            self.api._post("/agent/commands/ack", {
                "command_id": cmd_id,
                "status": "failed",
                "error": f"Invalid target IP: {target}",
            }, retries=2)
            return

        # Use nftables for high-performance filtering (widely available, fast path in kernel)
        # XDP-native would require precompiled BPF programs; nft is the practical approach
        nft_table = "flowtriq_xdp"
        nft_chain = "filter"
        nft_comment = f"flowtriq_xdp_{target.replace('.', '_').replace(':', '_')}"

        if spec_type == "xdp_filter_remove":
            # Remove all nft rules matching this target
            cmds = [
                f"nft delete rule inet {nft_table} {nft_chain} comment \"{nft_comment}\" 2>/dev/null || true",
            ]
            # Also try removing by handle (more reliable)
            cmds.append(
                f"for h in $(nft -a list chain inet {nft_table} {nft_chain} 2>/dev/null "
                f"| grep '\"{nft_comment}\"' | grep -oP 'handle \\K\\d+'); do "
                f"nft delete rule inet {nft_table} {nft_chain} handle $h; done 2>/dev/null || true"
            )
        elif spec_type == "xdp_filter":
            # Create table (idempotent — OK to suppress "already exists")
            tbl_r = subprocess.run(
                f"nft add table inet {nft_table}",
                shell=True, capture_output=True, text=True, timeout=15,
            )
            if tbl_r.returncode != 0 and "File exists" not in (tbl_r.stderr or ""):
                self.api._post("/agent/commands/ack", {
                    "command_id": cmd_id,
                    "status": "failed",
                    "error": f"Failed to create nft table: {tbl_r.stderr.strip()}",
                }, retries=2)
                return

            # Create chain — must verify it actually exists
            chain_cmd = (
                f"nft add chain inet {nft_table} {nft_chain} "
                f"{{ type filter hook input priority -300\\; policy accept\\; }}"
            )
            chain_r = subprocess.run(
                chain_cmd, shell=True, capture_output=True, text=True, timeout=15,
            )
            if chain_r.returncode != 0 and "File exists" not in (chain_r.stderr or ""):
                # Verify chain doesn't already exist from a previous run
                verify_r = subprocess.run(
                    f"nft list chain inet {nft_table} {nft_chain}",
                    shell=True, capture_output=True, text=True, timeout=10,
                )
                if verify_r.returncode != 0:
                    self.api._post("/agent/commands/ack", {
                        "command_id": cmd_id,
                        "status": "failed",
                        "error": f"Failed to create nft chain: {chain_r.stderr.strip()}",
                    }, retries=2)
                    return

            applied += 1  # table + chain created successfully

            # Build the match expression
            match_parts = [f"ip saddr {target}"]
            if proto in ("tcp", "udp"):
                match_parts.append(f"meta l4proto {proto}")
                if dport:
                    match_parts.append(f"th dport {int(dport)}")
            elif proto == "icmp":
                match_parts.append("meta l4proto icmp")

            match_expr = " ".join(match_parts)

            # Remove any existing rules with the same comment first to prevent
            # stacking (duplicate rules accumulate if commands are re-sent due
            # to API failures, dedup window eviction, or retries).
            cmds = [
                f"for h in $(nft -a list chain inet {nft_table} {nft_chain} 2>/dev/null "
                f"| grep '\"{nft_comment}\"' | grep -oP 'handle \\K\\d+'); do "
                f"nft delete rule inet {nft_table} {nft_chain} handle $h; done 2>/dev/null || true"
            ]

            if rate_pps and int(rate_pps) > 0:
                # Rate-limit mode: allow up to rate_pps, drop excess
                cmds.append(
                    f"nft add rule inet {nft_table} {nft_chain} "
                    f"{match_expr} limit rate over {max(1, int(rate_pps))}/second "
                    f"drop comment \"{nft_comment}\""
                )
            else:
                # Full drop mode
                nft_action = "drop" if action == "drop" else "accept"
                cmds.append(
                    f"nft add rule inet {nft_table} {nft_chain} "
                    f"{match_expr} {nft_action} comment \"{nft_comment}\""
                )
        else:
            self.api._post("/agent/commands/ack", {
                "command_id": cmd_id,
                "status": "failed",
                "error": f"Unknown XDP spec type: {spec_type}",
            }, retries=2)
            return

        # Execute nft commands
        for c in cmds:
            try:
                result = subprocess.run(
                    c, shell=True, capture_output=True, text=True, timeout=15,
                )
                if result.returncode == 0:
                    applied += 1
                    logger.info("XDP/nft applied: %s", c)
                else:
                    err = result.stderr.strip() or f"exit code {result.returncode}"
                    errors.append(f"{c}: {err}")
                    logger.warning("XDP/nft failed: %s — %s", c, err)
            except Exception as exc:
                errors.append(f"{c}: {exc}")
                logger.error("XDP/nft error: %s — %s", c, exc)

        # Track active mitigations for cleanup on incident resolve
        if spec_type == "xdp_filter" and applied:
            self._active_nft_mitigations.add(nft_comment)
        elif spec_type == "xdp_filter_remove":
            self._active_nft_mitigations.discard(nft_comment)

        status = "applied" if not errors else ("failed" if not applied else "applied")
        error_msg = "; ".join(errors) if errors else None
        logger.info("XDP command #%d: %s (%d applied, %d errors)", cmd_id, status, applied, len(errors))
        self.api._post("/agent/commands/ack", {
            "command_id": cmd_id,
            "status": status,
            "error": error_msg,
        }, retries=2)

    def _cleanup_nft_mitigations(self) -> None:
        """Remove all nft mitigation rules applied during the current incident.

        Called on incident resolve to ensure rules don't persist after the
        attack ends.  This is the local safety net — even if the API is
        unreachable and the server never sends xdp_filter_remove commands,
        rules are cleaned up."""
        if not self._active_nft_mitigations:
            return

        import subprocess
        nft_table = "flowtriq_xdp"
        nft_chain = "filter"
        removed = 0

        for comment in list(self._active_nft_mitigations):
            try:
                result = subprocess.run(
                    f"for h in $(nft -a list chain inet {nft_table} {nft_chain} 2>/dev/null "
                    f"| grep '\"{comment}\"' | grep -oP 'handle \\K\\d+'); do "
                    f"nft delete rule inet {nft_table} {nft_chain} handle $h; done 2>/dev/null || true",
                    shell=True, capture_output=True, text=True, timeout=15,
                )
                removed += 1
                logger.info("Mitigation cleanup: removed rules for %s", comment)
            except Exception as exc:
                logger.error("Mitigation cleanup failed for %s: %s", comment, exc)

        self._active_nft_mitigations.clear()
        if removed:
            logger.info("Mitigation cleanup: removed %d rule group(s) on incident resolve", removed)


# ---------------------------------------------------------------------------
# Mirror Agent (SPAN/TAP per-IP detection)
# ---------------------------------------------------------------------------

class MirrorAgent(Agent):
    """DDoS detection agent for SPAN/mirror port monitoring.

    Instead of monitoring a single server's own traffic (Agent mode), this
    captures mirrored traffic from an entire network segment and runs
    independent baseline + threshold detection per destination IP.

    Architecture:
      - MirrorCaptureEngine (AF_PACKET or tcpdump) feeds PerIPCounter
      - PerIPBaselineManager tracks baselines per destination IP
      - Multiple concurrent incidents (one per attacked IP)
      - Reuses parent Agent's API client, heartbeat, config, and command execution
    """

    def __init__(self, cfg: dict):
        # Initialize parent — sets up API, baseline (aggregate), analyser, pcap, etc.
        super().__init__(cfg)

        # Mirror-specific config
        self.mirror_interface = cfg.get("mirror_interface", "")
        self.mirror_ip_labels: dict = cfg.get("mirror_ip_labels", {})
        mirror_subnets = cfg.get("mirror_subnets", [])

        # Parse monitored subnets for IP filtering (both SPAN and flow-only modes)
        import ipaddress
        self._monitored_networks: list = []
        for cidr in mirror_subnets:
            try:
                self._monitored_networks.append(ipaddress.ip_network(cidr, strict=False))
            except (ValueError, TypeError):
                logger.warning("Invalid mirror subnet ignored: %s", cidr)
        if self._monitored_networks:
            logger.info("Mirror subnet filter active: %d networks (%s)",
                        len(self._monitored_networks),
                        ", ".join(str(n) for n in self._monitored_networks[:5]))

        # Flow-only mode: no SPAN interface, per-IP detection driven entirely
        # by the flow collector (NetFlow/sFlow/IPFIX from upstream routers).
        self._flow_only = not self.mirror_interface

        if self._flow_only:
            if not self.flow:
                logger.error("mirror_mode=True but neither mirror_interface nor "
                             "flow collector configured. Set mirror_interface to "
                             "the NIC connected to your SPAN port, or enable flow "
                             "collection from your router.")
                raise SystemExit(1)
            logger.info("Mirror mode (flow-only): per-IP detection via flow collector")
            self.mirror_counter = None
            self.mirror_engine = None
        else:
            gre_strip = self.gre_decap.enabled
            from ftagent.mirror_engine import PerIPCounter, MirrorCaptureEngine
            self.mirror_counter = PerIPCounter()
            self.mirror_engine = MirrorCaptureEngine(
                interface=self.mirror_interface,
                counter=self.mirror_counter,
                mode=cfg.get("mirror_capture_mode", "af_packet"),
                subnets=mirror_subnets if mirror_subnets else None,
                gre_strip=gre_strip,
            )
        self.per_ip_baseline = PerIPBaselineManager(
            window=cfg.get("baseline_window", 300))

        # Active attacks: dict[dst_ip -> IPAttackState]
        self.active_attacks: dict[str, dict] = {}
        # Per-IP confirmation counters: require 2 consecutive above-threshold
        # ticks before triggering an attack (mirrors the 3-tick window in agent mode)
        self._ip_confirm_counts: dict[str, int] = {}
        # Per-IP PCAP processes (BPF-filtered per attacked IP)
        self._ip_pcap_procs: dict[str, subprocess.Popen] = {}

        # Enable per-dst-IP tracking on flow collector if available
        if self.flow:
            self.flow.aggregator._per_dst_ip_mode = True
            self.flow.aggregator._node_ip = ""  # unrestricted

        # Override: disable the parent's single-IP PPSMonitor-based detection
        # (mirror mode doesn't monitor /proc/net/dev for its own traffic)
        self.attacking = False

        # Latest snapshot for aggregate metrics
        self._last_snapshot: dict = {}
        self._last_aggregate_pps: float = 0.0
        self._last_aggregate_bps: float = 0.0

    def run(self) -> None:
        if self._flow_only:
            logger.info("Flowtriq Mirror Agent %s starting in flow-only mode",
                         VERSION)
        else:
            logger.info("Flowtriq Mirror Agent %s starting on SPAN interface %s",
                         VERSION, self.mirror_interface)

        check_for_updates()

        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        threads = [
            threading.Thread(target=self._heartbeat_loop, daemon=True,
                             name="heartbeat"),
            threading.Thread(target=self._config_loop, daemon=True,
                             name="config"),
            threading.Thread(target=self._command_poll_loop, daemon=True,
                             name="command-poll"),
            threading.Thread(target=self._metrics_sender_loop, daemon=True,
                             name="metrics-sender"),
        ]

        # Mirror capture engine thread (skip in flow-only mode)
        if self.mirror_engine:
            threads.append(threading.Thread(
                target=self.mirror_engine.start, args=(self.shutdown,),
                daemon=True, name="mirror-capture"))

        # Health check
        health_port = self.cfg.get("health_port", 9100)
        if health_port:
            health = HealthCheckHandler(self, port=health_port)
            threads.append(threading.Thread(
                target=health.start, daemon=True, name="health-check"))

        # Flow collector (can supplement mirror capture with flow data)
        if self.flow:
            threads.append(threading.Thread(
                target=self.flow.start, args=(self.shutdown,),
                daemon=True, name="flow-collector"))

        # Auto-update
        if self.cfg.get("auto_update", False):
            threads.append(threading.Thread(
                target=self._auto_update_loop, daemon=True,
                name="auto-update"))

        for t in threads:
            t.start()

        self._fetch_config()

        logger.info("Entering mirror monitoring loop")
        while not self.shutdown.is_set():
            loop_start = time.monotonic()
            try:
                self._tick()
            except Exception as exc:
                logger.error("Mirror tick error: %s", exc)

            elapsed = time.monotonic() - loop_start
            sleep_for = max(0, 1.0 - elapsed)
            self.shutdown.wait(sleep_for)

        # Graceful shutdown: resolve any open incidents
        for ip in list(self.active_attacks.keys()):
            try:
                self._end_ip_attack(ip)
            except Exception:
                pass

        logger.info("Mirror Agent shutting down")

    def _tick(self) -> None:
        # 1. Snapshot per-IP counters from mirror capture engine
        ip_snapshots = self.mirror_counter.snapshot_and_reset() if self.mirror_counter else {}

        # Merge flow collector per-IP data when available.
        # Flow data from upstream routers is authoritative (sees all traffic),
        # so it always overrides mirror capture data for the same IP.
        # Mirror capture supplements flow with IPs the router doesn't report.
        if self.flow and self.flow.aggregator.read(dt=1.0):
            flow_per_ip = self.flow.aggregator.per_dst_ip_data
            if flow_per_ip:
                from ftagent.mirror_engine import IPSnapshot, IPStats
                for dst_ip, fdata in flow_per_ip.items():
                    stats = IPStats()
                    stats.packets = fdata["packets"]
                    stats.octets = fdata["octets"]
                    stats.tcp_packets = fdata.get("tcp", 0)
                    stats.udp_packets = fdata.get("udp", 0)
                    stats.icmp_packets = fdata.get("icmp", 0)
                    stats.src_ips = fdata.get("src_ips", {})
                    stats.dst_ports = fdata.get("dst_ports", {})
                    stats.tcp_flags = fdata.get("tcp_flags", {
                        "SYN": 0, "ACK": 0, "RST": 0, "FIN": 0, "PSH": 0, "URG": 0})
                    ip_snapshots[dst_ip] = IPSnapshot(dst_ip, stats)

        # Filter to monitored subnets (if configured)
        if self._monitored_networks and ip_snapshots:
            import ipaddress
            filtered = {}
            for ip, snap in ip_snapshots.items():
                try:
                    addr = ipaddress.ip_address(ip)
                    if any(addr in net for net in self._monitored_networks):
                        filtered[ip] = snap
                except (ValueError, TypeError):
                    pass
            ip_snapshots = filtered

        self._last_snapshot = ip_snapshots

        if not ip_snapshots:
            return

        # 2. Compute aggregate PPS/BPS for node-level metrics
        total_pps = sum(s.pps for s in ip_snapshots.values())
        total_bps = sum(s.bps for s in ip_snapshots.values())
        self._last_aggregate_pps = total_pps
        self._last_aggregate_bps = total_bps

        # Also update parent's aggregate baseline for overall node monitoring
        if not self.active_attacks:
            self.baseline.add(total_pps)

        # 3. Feed each non-attacking IP into per-IP baselines
        for ip, snap in ip_snapshots.items():
            if ip not in self.active_attacks:
                _abs_floor = self.server_threshold or 10000
                bl = self.per_ip_baseline._baselines.get(ip)
                if bl is None or bl.baseline_ready or snap.pps < _abs_floor:
                    self.per_ip_baseline.add(ip, snap.pps, snap.bps)

        # 4. Per-IP detection (with confirmation window)
        for ip, snap in ip_snapshots.items():
            if ip not in self.active_attacks:
                if self.per_ip_baseline.check(ip, snap.pps, snap.bps):
                    bl_info = self.per_ip_baseline.get_baseline(ip)
                    # Require baseline-ready before confirmation, unless massive spike
                    if bl_info["ready"] or snap.pps >= 50000:
                        self._ip_confirm_counts[ip] = self._ip_confirm_counts.get(ip, 0) + 1
                        if self._ip_confirm_counts[ip] >= 3:
                            self._begin_ip_attack(ip, snap)
                            self._ip_confirm_counts.pop(ip, None)
                    # else: baseline not ready and PPS < 50K, let baseline build
                else:
                    self._ip_confirm_counts.pop(ip, None)
            else:
                # Update existing attack
                state = self.active_attacks[ip]
                if snap.pps > state["peak_pps"]:
                    state["peak_pps"] = snap.pps
                if snap.bps > state["peak_bps"]:
                    state["peak_bps"] = snap.bps

                threshold = self.per_ip_baseline.get_threshold(ip)
                if threshold <= 0:
                    threshold = self.server_threshold or 10000

                if snap.pps < threshold:
                    state["below_count"] += 1
                else:
                    state["below_count"] = 0

                if state["below_count"] >= 10:
                    self._end_ip_attack(ip)
                elif time.monotonic() - state["last_update"] >= 5:
                    self._update_ip_attack(ip, snap)

        # Check for attacks that have had no traffic at all this window
        for ip in list(self.active_attacks.keys()):
            if ip not in ip_snapshots:
                state = self.active_attacks[ip]
                state["below_count"] += 1
                if state["below_count"] >= 10:
                    self._end_ip_attack(ip)

        # Prune stale confirmation counters for IPs no longer in snapshots
        if self._ip_confirm_counts:
            stale = [ip for ip in self._ip_confirm_counts if ip not in ip_snapshots]
            for ip in stale:
                del self._ip_confirm_counts[ip]

        # 5. Buffer aggregate metrics — single pass over snapshots
        total_tcp = total_udp = total_icmp = total_pkts = 0
        for s in ip_snapshots.values():
            p = s.packets
            total_tcp += s.tcp_pct * p
            total_udp += s.udp_pct * p
            total_icmp += s.icmp_pct * p
            total_pkts += p
        tcp_pct = round(total_tcp / total_pkts, 1) if total_pkts > 0 else 0
        udp_pct = round(total_udp / total_pkts, 1) if total_pkts > 0 else 0
        icmp_pct = round(total_icmp / total_pkts, 1) if total_pkts > 0 else 0

        self._metrics_buffer.append({
            "pps": round(total_pps, 1),
            "bps": round(total_bps, 1),
            "tcp_pct": tcp_pct,
            "udp_pct": udp_pct,
            "icmp_pct": icmp_pct,
            "conn_count": 0,
            "threshold": round(self.baseline.threshold, 1),
        })

        now = time.monotonic()
        if now - self._last_metrics_push >= self._metrics_interval:
            self._last_metrics_push = now
            self._flush_metrics()
            # Push per-IP stats for top IPs (reuse vm-stats endpoint)
            self._flush_mirror_ip_stats(ip_snapshots)

    def _begin_ip_attack(self, ip: str, snap) -> None:
        """Open a new incident for a specific destination IP."""
        from ftagent.mirror_engine import IPSnapshot

        # Lazy PCAP: start capture when first attack is detected
        if self._pcap_lazy and not self.pcap.enabled:
            self.pcap.enabled = True
            logger.info("Lazy PCAP: starting capture for mirror attack on %s", ip)
            # Start the ring buffer thread if it wasn't running (lazy mode skipped it)
            if self._sniffer_thread is None or not self._sniffer_thread.is_alive():
                self._sniffer_thread = threading.Thread(
                    target=self.pcap.background_ring, args=(self.shutdown,),
                    daemon=True, name="pcap-ring")
                self._sniffer_thread.start()

        baseline = self.per_ip_baseline.get_baseline(ip)
        label = self.mirror_ip_labels.get(ip, "")
        label_str = f" ({label})" if label else ""

        logger.warning("MIRROR ATTACK DETECTED on %s%s -- PPS=%.0f threshold=%.0f",
                       ip, label_str, snap.pps, baseline.get("threshold", 0))

        # Classify from snapshot protocol data
        _snap_flags = snap.tcp_flags or {}
        _snap_flag_total = sum(_snap_flags.values()) if _snap_flags else 0
        _snap_syn_ratio = (_snap_flags.get("SYN", 0) / _snap_flag_total) if _snap_flag_total > 0 else 0.0
        _snap_top_ports = [{"port": p, "count": c} for p, c in snap.top_dst_ports] if snap.top_dst_ports else []
        _snap_frag_pct = getattr(snap, 'fragment_pct', 0.0)
        family = classify_attack(snap.tcp_pct, snap.udp_pct, snap.icmp_pct,
                                 syn_ratio=_snap_syn_ratio,
                                 top_ports=_snap_top_ports,
                                 tcp_flags=_snap_flags,
                                 fragment_pct=_snap_frag_pct)

        started_at = datetime.now(timezone.utc).isoformat()

        inc_data = {
            "peak_pps": round(snap.pps, 1),
            "peak_bps": round(snap.bps, 1),
            "started_at": started_at,
            "attack_family": family,
            "baseline_pps": round(baseline.get("avg_pps", 0), 1),
            "duration": 0,
            "inner_ip": ip,
            "mirror_mode": True,
            "source_ip_count": snap.src_ip_count,
            "fragment_pct": _snap_frag_pct,
        }
        if label:
            inc_data["inner_ip_label"] = label
        if snap.top_src_ips:
            inc_data["top_src_ips"] = [
                {"ip": sip, "count": cnt} for sip, cnt in snap.top_src_ips
            ]
        if snap.top_dst_ports:
            inc_data["top_dst_ports"] = [
                {"port": p, "count": cnt} for p, cnt in snap.top_dst_ports
            ]

        result = self.api.open_incident(inc_data)
        incident_uuid = ""
        if result and "uuid" in result:
            incident_uuid = result["uuid"]
            logger.info("Mirror incident opened for %s: %s", ip, incident_uuid)
            if "pending_commands" in result and result["pending_commands"]:
                for cmd in result["pending_commands"]:
                    self._execute_command(cmd)
                    cmd_id = cmd.get("id", 0)
                    if cmd_id:
                        if len(self._executed_command_order) == self._executed_command_order.maxlen:
                            evicted = self._executed_command_order[0]
                            self._executed_command_ids.discard(evicted)
                        self._executed_command_ids.add(cmd_id)
                        self._executed_command_order.append(cmd_id)
        else:
            incident_uuid = str(uuid.uuid4())
            logger.warning("Using local mirror incident UUID for %s: %s",
                           ip, incident_uuid)

        self.active_attacks[ip] = {
            "incident_uuid": incident_uuid,
            "attack_start": time.time(),
            "peak_pps": snap.pps,
            "peak_bps": snap.bps,
            "below_count": 0,
            "last_update": time.monotonic(),
            "velocity_curve": collections.deque([{"t": 0, "pps": round(snap.pps, 1)}], maxlen=2000),
            "family": family,
        }

        # Start BPF-filtered PCAP for this IP
        self._start_ip_pcap(ip, incident_uuid)

        # Fetch config for mitigation commands
        threading.Thread(target=self._fetch_config, daemon=True,
                         name=f"attack-config-{ip}").start()

    def _update_ip_attack(self, ip: str, snap) -> None:
        """Send periodic update for an ongoing per-IP attack."""
        state = self.active_attacks.get(ip)
        if not state or not state["incident_uuid"]:
            return

        state["last_update"] = time.monotonic()
        elapsed = time.time() - state["attack_start"]
        state["velocity_curve"].append({
            "t": round(elapsed, 1),
            "pps": round(snap.pps, 1),
        })

        _snap_flags = snap.tcp_flags or {}
        _snap_flag_total = sum(_snap_flags.values()) if _snap_flags else 0
        _snap_syn_ratio = (_snap_flags.get("SYN", 0) / _snap_flag_total) if _snap_flag_total > 0 else 0.0
        _snap_top_ports = [{"port": p, "count": c} for p, c in snap.top_dst_ports] if snap.top_dst_ports else []
        _snap_frag_pct = getattr(snap, 'fragment_pct', 0.0)
        family = classify_attack(snap.tcp_pct, snap.udp_pct, snap.icmp_pct,
                                 syn_ratio=_snap_syn_ratio,
                                 top_ports=_snap_top_ports,
                                 tcp_flags=_snap_flags,
                                 fragment_pct=_snap_frag_pct)

        update_payload = {
            "peak_pps": round(state["peak_pps"], 1),
            "peak_bps": round(state["peak_bps"], 1),
            "attack_family": family,
            "protocol_breakdown": {
                "tcp": snap.tcp_pct,
                "udp": snap.udp_pct,
                "icmp": snap.icmp_pct,
                "fragments": _snap_frag_pct,
            },
            "source_ip_count": snap.src_ip_count,
            "top_src_ips": [
                {"ip": sip, "count": cnt} for sip, cnt in snap.top_src_ips
            ],
            "top_dst_ports": [
                {"port": p, "count": cnt} for p, cnt in snap.top_dst_ports
            ],
            "inner_ip": ip,
            "mirror_mode": True,
            "tcp_flag_breakdown": snap.tcp_flags,
            "fragment_pct": _snap_frag_pct,
        }
        label = self.mirror_ip_labels.get(ip, "")
        if label:
            update_payload["inner_ip_label"] = label

        self.api.update_incident(state["incident_uuid"], update_payload)

    def _end_ip_attack(self, ip: str) -> None:
        """Resolve an incident for a specific destination IP."""
        state = self.active_attacks.get(ip)
        if not state:
            return

        duration = time.time() - state["attack_start"]
        family = state.get("family", "unknown")

        # Get last known snapshot for subtype classification
        last_snap = self._last_snapshot.get(ip)
        tcp_flags = last_snap.tcp_flags if last_snap else {}
        avg_pkt = last_snap.avg_pkt_size if last_snap else 0
        _snap_frag_pct = getattr(last_snap, 'fragment_pct', 0.0) if last_snap else 0.0
        top_ports = []
        if last_snap and last_snap.top_dst_ports:
            top_ports = [{"port": p, "count": c} for p, c in last_snap.top_dst_ports]

        subtype = classify_subtype(family, top_ports, tcp_flags, avg_pkt,
                                   fragment_pct=_snap_frag_pct)

        label = self.mirror_ip_labels.get(ip, "")
        label_str = f" ({label})" if label else ""
        logger.warning("MIRROR ATTACK ENDED on %s%s -- duration=%.0fs peak_pps=%.0f family=%s subtype=%s",
                       ip, label_str, duration, state["peak_pps"], family, subtype or "none")

        if state["incident_uuid"]:
            resolve_data = {
                "duration_seconds": round(duration, 1),
                "peak_pps": round(state["peak_pps"], 1),
                "peak_bps": round(state["peak_bps"], 1),
                "attack_family": family,
                "attack_subtype": subtype or None,
                "inner_ip": ip,
                "mirror_mode": True,
                "velocity_curve": list(state["velocity_curve"]),
            }
            if last_snap:
                resolve_data["protocol_breakdown"] = {
                    "tcp": last_snap.tcp_pct,
                    "udp": last_snap.udp_pct,
                    "icmp": last_snap.icmp_pct,
                    "fragments": _snap_frag_pct,
                }
                resolve_data["source_ip_count"] = last_snap.src_ip_count
                resolve_data["top_src_ips"] = [
                    {"ip": sip, "count": cnt} for sip, cnt in last_snap.top_src_ips
                ]
                resolve_data["top_dst_ports"] = top_ports
                resolve_data["tcp_flag_breakdown"] = tcp_flags
                resolve_data["avg_pkt_length"] = avg_pkt
                resolve_data["fragment_pct"] = _snap_frag_pct

            self.api.resolve_incident(state["incident_uuid"], resolve_data)

        self._cleanup_nft_mitigations()

        # Stop per-IP PCAP
        self._stop_ip_pcap(ip, state.get("incident_uuid", ""))

        del self.active_attacks[ip]

        # Lazy PCAP: stop capture when all mirror attacks are resolved
        if self._pcap_lazy and self.pcap.enabled and len(self.active_attacks) == 0:
            self.pcap.enabled = False
            logger.info("Lazy PCAP: stopping capture, all mirror attacks resolved")

    _MAX_IP_PCAP_PROCS = 10  # prevent subprocess explosion during wide DDoS

    def _start_ip_pcap(self, ip: str, incident_uuid: str) -> None:
        """Start a BPF-filtered tcpdump capture for a specific attacked IP."""
        import subprocess
        if not self.pcap.enabled or not self.mirror_interface:
            return
        if len(self._ip_pcap_procs) >= self._MAX_IP_PCAP_PROCS:
            logger.warning("Mirror PCAP cap reached (%d), skipping %s",
                           self._MAX_IP_PCAP_PROCS, ip)
            return
        pcap_dir = self.pcap.pcap_dir
        os.makedirs(pcap_dir, exist_ok=True)
        pcap_path = os.path.join(pcap_dir, f"mirror_{incident_uuid}.pcap")

        try:
            cmd = [
                "tcpdump", "-i", self.mirror_interface,
                "-nn", "-w", pcap_path,
                "-s", str(self.pcap.snaplen or 0),
                "-c", str(self.pcap.max_capture),
                f"dst host {ip}",
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            self._ip_pcap_procs[ip] = proc
            logger.info("Mirror PCAP started for %s (pid=%d, file=%s)",
                        ip, proc.pid, pcap_path)
        except Exception as e:
            logger.warning("Could not start mirror PCAP for %s: %s", ip, e)

    def _stop_ip_pcap(self, ip: str, incident_uuid: str) -> None:
        """Stop per-IP PCAP capture and upload."""
        import subprocess
        proc = self._ip_pcap_procs.pop(ip, None)
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

        if incident_uuid:
            pcap_path = os.path.join(self.pcap.pcap_dir,
                                     f"mirror_{incident_uuid}.pcap")
            if os.path.exists(pcap_path) and os.path.getsize(pcap_path) > 24:
                threading.Thread(
                    target=self.api.upload_pcap,
                    args=(incident_uuid, pcap_path),
                    daemon=True,
                ).start()

    def _flush_mirror_ip_stats(self, ip_snapshots: dict) -> None:
        """Push per-IP stats to backend (top N IPs + all attacking IPs)."""
        if not ip_snapshots:
            return

        # Build list: always include attacking IPs, then fill with top by PPS
        ip_stats = []
        attacking_ips = set(self.active_attacks.keys())

        # First: all attacking IPs
        for ip in attacking_ips:
            snap = ip_snapshots.get(ip)
            if snap:
                bl = self.per_ip_baseline.get_baseline(ip)
                ip_stats.append({
                    "ip": ip,
                    "label": self.mirror_ip_labels.get(ip, ""),
                    "pps": round(snap.pps, 1),
                    "bps": round(snap.bps, 1),
                    "tcp_pct": snap.tcp_pct,
                    "udp_pct": snap.udp_pct,
                    "icmp_pct": snap.icmp_pct,
                    "baseline_pps": bl.get("avg_pps", 0),
                    "threshold_pps": bl.get("threshold", 0),
                    "status": "attack",
                    "src_ip_count": snap.src_ip_count,
                })

        # Then: top IPs by PPS (exclude already-added attacking IPs)
        remaining = sorted(
            [(ip, s) for ip, s in ip_snapshots.items() if ip not in attacking_ips],
            key=lambda x: x[1].pps, reverse=True,
        )[:100]

        for ip, snap in remaining:
            bl = self.per_ip_baseline.get_baseline(ip)
            threshold = bl.get("threshold", 0)
            status = "normal"
            if threshold > 0 and snap.pps > threshold * 0.7:
                status = "elevated"
            ip_stats.append({
                "ip": ip,
                "label": self.mirror_ip_labels.get(ip, ""),
                "pps": round(snap.pps, 1),
                "bps": round(snap.bps, 1),
                "tcp_pct": snap.tcp_pct,
                "udp_pct": snap.udp_pct,
                "icmp_pct": snap.icmp_pct,
                "baseline_pps": bl.get("avg_pps", 0),
                "threshold_pps": bl.get("threshold", 0),
                "status": status,
                "src_ip_count": snap.src_ip_count,
            })

        mirror_payload = {
            "ips": ip_stats,
            "total_pps": round(self._last_aggregate_pps, 1),
            "total_bps": round(self._last_aggregate_bps, 1),
            "tracked_ip_count": len(ip_snapshots),
            "active_attacks": len(self.active_attacks),
        }
        if self.mirror_engine:
            mirror_payload["mirror_engine"] = self.mirror_engine.stats
        threading.Thread(
            target=lambda: self.api._post("/agent/mirror-metrics", mirror_payload, timeout=10),
            daemon=True, name="mirror-metrics-push",
        ).start()

    def _heartbeat_loop(self) -> None:
        """Override heartbeat to include mirror-specific stats."""
        _last_update_check = time.monotonic()
        while not self.shutdown.is_set():
            self.shutdown.wait(30)
            if self.shutdown.is_set():
                break
            try:
                hb = {
                    "version": VERSION,
                    "baseline_ready": self.baseline.baseline_ready,
                    "baseline_quality": self.baseline.baseline_quality,
                    "baseline_warmup_active": self.baseline.warmup_active,
                    "baseline_total_samples": self.baseline.total_samples,
                    "baseline_avg_pps": round(self.baseline.avg_pps, 1),
                    "baseline_p99_pps": round(self.baseline.p99_pps, 1),
                    "baseline_hourly_ready": self.baseline.hourly_ready,
                    "baseline_current_hour_p99": round(self.baseline.current_hour_p99, 1),
                    "circuit_breaker": self.api.circuit_breaker_state,
                    "retry_queue_size": len(self.api.retry_queue),
                    "gre_dedup_enabled": self.gre_decap.enabled,
                    "hypervisor_mode": False,
                    "pcap_active": self.pcap.enabled,
                    "flow_active": self.flow is not None and not getattr(self.flow, '_bind_failed', False),
                    # Mirror-specific
                    "mirror_mode": True,
                    "mirror_flow_only": self._flow_only,
                    "mirror_interface": self.mirror_interface or None,
                    "mirror_tracked_ips": self.per_ip_baseline.ip_count,
                    "mirror_active_attacks": len(self.active_attacks),
                    "mirror_engine": self.mirror_engine.stats if self.mirror_engine else None,
                }
                if self.flow:
                    hb["flow_collector"] = self.flow.stats
                self.api.heartbeat(hb)
            except Exception as exc:
                logger.error("Heartbeat error: %s", exc)

            if time.monotonic() - _last_update_check >= 21600:
                _last_update_check = time.monotonic()
                check_for_updates()


# ---------------------------------------------------------------------------
# CLI: Setup Wizard
# ---------------------------------------------------------------------------

def setup_wizard(config_path: str) -> None:
    print("\n  Flowtriq Agent Setup Wizard\n")
    cfg = dict(DEFAULT_CONFIG)

    cfg["api_key"] = input("  API Key: ").strip()
    node = ""
    while not node:
        node = input("  Node UUID (from your Flowtriq dashboard): ").strip()
        if not node:
            print("  Node UUID is required. Copy it from your Flowtriq dashboard → Nodes.")
    cfg["node_uuid"] = node
    base = input(f"  API Base URL [{cfg['api_base']}]: ").strip()
    if base:
        cfg["api_base"] = base
    # Discover available network interfaces
    available_ifaces = []
    try:
        if PSUTIL_AVAILABLE:
            available_ifaces = sorted(psutil.net_if_addrs().keys())
        else:
            available_ifaces = sorted(os.listdir('/sys/class/net/'))
    except (OSError, FileNotFoundError):
        pass

    if available_ifaces:
        print("\n  Available interfaces:")
        for i, name in enumerate(available_ifaces, 1):
            label = " (loopback)" if name == "lo" else ""
            print(f"    {i}) {name}{label}")
        print()

    while True:
        iface = input(f"  Network interface [{cfg['interface']}]: ").strip()
        if not iface:
            break  # keep default ("auto")

        # Allow picking by number
        if iface.isdigit() and available_ifaces:
            idx = int(iface) - 1
            if 0 <= idx < len(available_ifaces):
                iface = available_ifaces[idx]
            else:
                print(f"  Invalid selection. Pick 1-{len(available_ifaces)} or type the interface name.")
                continue

        # Validate the interface exists (if we have a list)
        if available_ifaces and iface != "auto" and iface not in available_ifaces:
            print(f"  Warning: '{iface}' was not found in the available interfaces.")
            confirm = input("  Use it anyway? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                continue

        # Warn about loopback
        if iface == "lo":
            print("  Warning: 'lo' is the loopback interface. It only sees traffic to/from localhost.")
            confirm = input("  Are you sure? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                continue

        cfg["interface"] = iface
        break

    pcap = input("  Enable PCAP capture? [Y/n]: ").strip().lower()
    cfg["pcap_enabled"] = pcap != "n"

    if cfg["pcap_enabled"]:
        print("\n  PCAP capture mode:")
        print("    1. scapy   - Real-time per-packet analysis (default)")
        print("                 Best for most servers. Higher CPU at very high PPS (50K+).")
        print("    2. tcpdump - Native kernel-speed capture, near-zero CPU")
        print("                 Best for high-traffic servers or nodes that regularly see 10K+ PPS.")
        pcap_choice = input("  Choose [1/2, default=1]: ").strip()
        if pcap_choice == "2":
            cfg["pcap_mode"] = "tcpdump"
            print("  Using tcpdump mode. The agent will auto-install tcpdump if needed.")
        else:
            cfg["pcap_mode"] = "scapy"

    # Mirror/SPAN mode
    print("\n  Monitoring Mode:")
    print("    1. Agent mode (default) - Monitor this server's own traffic")
    print("    2. Mirror/SPAN mode    - Monitor mirrored traffic from a switch/router")
    print("                             Detects attacks on any IP in the monitored segment")
    mode_choice = input("  Choose [1/2, default=1]: ").strip()
    if mode_choice == "2":
        cfg["mirror_mode"] = True
        mirror_iface = input("  Mirror interface (NIC connected to SPAN port): ").strip()
        if mirror_iface:
            cfg["mirror_interface"] = mirror_iface
        else:
            print("  Warning: mirror_interface is required for mirror mode.")
        subnets_input = input("  Monitored subnets (comma-separated CIDRs, blank=all): ").strip()
        if subnets_input:
            cfg["mirror_subnets"] = [s.strip() for s in subnets_input.split(",") if s.strip()]
        capture_mode = input("  Capture mode [af_packet/tcpdump, default=af_packet]: ").strip().lower()
        if capture_mode == "tcpdump":
            cfg["mirror_capture_mode"] = "tcpdump"
        else:
            cfg["mirror_capture_mode"] = "af_packet"
        print("  Mirror mode configured. Per-IP DDoS detection will be active.")

    # GRE interface check
    print("\n  GRE Tunnel Setup:")
    tunnels = detect_gre_tunnels()
    if tunnels:
        names = [t["name"] for t in tunnels]
        print(f"  Detected GRE tunnel(s): {', '.join(names)}")
        print("  GRE deduplication prevents stats inflation from encapsulation overhead.")
        gre = input("  Enable GRE deduplication? [Y/n]: ").strip().lower()
        cfg["gre_mode"] = "disabled" if gre == "n" else "enabled"
        hyp = input("  Enable hypervisor mode (per-VM traffic breakdown)? [y/N]: ").strip().lower()
        cfg["hypervisor_mode"] = hyp in ("y", "yes")
    else:
        detected = detect_gre_interface(cfg.get("interface", "auto"))
        if detected:
            print(f"  Interface {cfg['interface']} appears to be a GRE tunnel.")
            gre = input("  Enable GRE deduplication? [Y/n]: ").strip().lower()
            cfg["gre_mode"] = "disabled" if gre == "n" else "enabled"
        else:
            cfg["gre_mode"] = "auto"  # auto-detect at runtime

    save_config(config_path, cfg)
    print(f"\n  Config written to {config_path}")
    print(f"  Node UUID: {cfg['node_uuid']}")

    # Auto-install systemd service so the agent survives reboots / SSH disconnects
    if os.geteuid() == 0 and _has_systemd():
        print()
        install_service(quiet=False)
        print()
    else:
        print("\n  To run as a service:")
        print("    sudo ftagent --install-service\n")


# ---------------------------------------------------------------------------
# CLI: Install systemd service
# ---------------------------------------------------------------------------

SYSTEMD_UNIT = """\
[Unit]
Description=Flowtriq DDoS Detection Agent
Documentation=https://flowtriq.com/docs?section=agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
ExecStart={python_path} -m ftagent
Restart=on-failure
RestartSec=10s

# Run as root for raw packet capture
User=root
Group=root

# State and log directories
RuntimeDirectory=ftagent
StateDirectory=ftagent
LogsDirectory=ftagent

# Hardening
PrivateTmp=true
NoNewPrivileges=false
ProtectHome=read-only
ProtectSystem=strict
ReadWritePaths=/var/lib/ftagent /var/log /etc/ftagent /usr/local /tmp
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SETUID CAP_SETGID

# Output
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ftagent
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""


def _has_systemd() -> bool:
    """Return True if systemctl is available on this system."""
    return os.path.isfile("/run/systemd/system") or shutil.which("systemctl") is not None


def install_service(quiet: bool = False) -> bool:
    """Install, enable, and start the ftagent systemd service.

    Returns True if the service was installed and started successfully.
    """
    if not _has_systemd():
        if not quiet:
            print("  systemd not available, skipping service install.")
        return False

    python_path = shutil.which("python3") or sys.executable
    unit = SYSTEMD_UNIT.format(python_path=python_path)
    svc_path = "/etc/systemd/system/ftagent.service"
    try:
        with open(svc_path, "w") as f:
            f.write(unit)
        if not quiet:
            print(f"  Service file written to {svc_path}")
        os.system("systemctl daemon-reload")
        os.system("systemctl enable --now ftagent >/dev/null 2>&1")
        if not quiet:
            print("  Service enabled and started.")
        return True
    except PermissionError:
        if not quiet:
            print("  Error: must run as root to install service.")
        return False


_LEGACY_EXEC_RE = re.compile(r"^ExecStart=.*?/ftagent/agent\.py\s*$", re.M)


def _repair_legacy_service_unit() -> None:
    """Old installers wrote ExecStart=python3 /path/to/dist-packages/ftagent/agent.py.
    That path changes or disappears on upgrade, and the service then fails on
    every start (one install restarted 446,000 times without anyone noticing).
    Rewrite only that line to the module form, which survives upgrades."""
    svc_path = "/etc/systemd/system/ftagent.service"
    try:
        if os.geteuid() != 0 or not os.path.isfile(svc_path):
            return
        with open(svc_path) as f:
            unit = f.read()
        if not _LEGACY_EXEC_RE.search(unit):
            return
        python_path = shutil.which("python3") or sys.executable
        fixed = _LEGACY_EXEC_RE.sub("ExecStart=%s -m ftagent" % python_path, unit)
        with open(svc_path, "w") as f:
            f.write(fixed)
        os.system("systemctl daemon-reload >/dev/null 2>&1")
        logger.warning("Rewrote the legacy ExecStart line in %s to '%s -m ftagent' "
                       "so the service keeps starting after upgrades", svc_path, python_path)
    except Exception as exc:
        logger.debug("Legacy service unit check skipped: %s", exc)


_INSTANCE_LOCK = None


def _acquire_instance_lock() -> None:
    """Allow one agent per host. Two copies run two packet captures into the
    same ring directory, delete each other's files and double-report traffic."""
    global _INSTANCE_LOCK
    try:
        import fcntl
    except ImportError:
        return
    # /var/lib/ftagent is writable both for the hardened systemd unit and for a
    # manual root run, so both always contend for the same lock file.
    for path in ("/var/lib/ftagent/agent.lock", "/tmp/ftagent.lock"):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fh = open(path, "a+")
            break
        except OSError:
            continue
    else:
        return
    under_systemd = bool(os.environ.get("INVOCATION_ID"))
    warned = False
    while True:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fh.seek(0)
            fh.truncate()
            fh.write(str(os.getpid()))
            fh.flush()
            _INSTANCE_LOCK = fh
            return
        except BlockingIOError:
            if not under_systemd:
                print("  ftagent is already running on this host (probably as the "
                      "systemd service). Check it with: sudo systemctl status ftagent")
                sys.exit(1)
            if not warned:
                logger.warning("Another ftagent process holds %s; waiting for it to exit "
                               "before starting (only one agent may run per host)", path)
                warned = True
            time.sleep(10)


# ---------------------------------------------------------------------------
# CLI: Test connectivity
# ---------------------------------------------------------------------------

def test_connectivity(config_path: str) -> None:
    if not REQUESTS_AVAILABLE:
        print("  Error: 'requests' package is required. pip install requests")
        sys.exit(1)
    cfg = load_config(config_path)
    if not cfg["api_key"]:
        print("  Error: api_key not set. Run --setup first.")
        sys.exit(1)
    client = APIClient(cfg)
    print(f"  Testing connection to {cfg['api_base']} ...")
    if client.test_connectivity():
        ok = f"{Fore.GREEN}OK{Style.RESET_ALL}" if COLOR else "OK"
        print(f"  Connection: {ok}")
    else:
        fail = f"{Fore.RED}FAILED{Style.RESET_ALL}" if COLOR else "FAILED"
        print(f"  Connection: {fail}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description=f"Flowtriq DDoS Detection Agent v{VERSION}")
    parser.add_argument("--version", action="version",
                        version=f"ftagent {VERSION}")
    parser.add_argument("--config", default=CONFIG_PATH,
                        help="Path to config file")
    parser.add_argument("--setup", action="store_true",
                        help="Run interactive setup wizard")
    parser.add_argument("--api-key", default=None,
                        help="API key (skips interactive setup)")
    parser.add_argument("--node-uuid", default=None,
                        help="Node UUID (skips interactive setup)")
    parser.add_argument("--test", action="store_true",
                        help="Test API connectivity")
    parser.add_argument("--install-service", action="store_true",
                        help="Install systemd service unit")
    parser.add_argument("--update", action="store_true",
                        help="Check for and install agent updates")
    parser.add_argument("--no-update-check", action="store_true",
                        help="Skip automatic update check on startup")
    parser.add_argument("--tui", action="store_true",
                        help="Enable terminal UI dashboard (requires 'rich' package)")
    args = parser.parse_args()

    if args.update:
        check_for_updates(force=True, interactive=True)
        return

    # Non-interactive setup: --api-key + --node-uuid writes config directly
    if args.api_key and args.node_uuid:
        cfg = dict(DEFAULT_CONFIG)
        cfg["api_key"] = args.api_key
        cfg["node_uuid"] = args.node_uuid
        save_config(args.config, cfg)
        print(f"  Config written to {args.config}")
        print(f"  API key: {args.api_key[:8]}...{args.api_key[-4:]}")
        print(f"  Node UUID: {args.node_uuid}")
        # Auto-install systemd service
        if os.geteuid() == 0:
            install_service(quiet=True)
        return

    if args.setup:
        setup_wizard(args.config)
        return

    if args.install_service:
        install_service()
        return

    if not REQUESTS_AVAILABLE:
        print("Error: 'requests' package is required. pip install requests")
        sys.exit(1)

    cfg = load_config(args.config)
    cfg["_config_path"] = args.config  # pass through so PcapCapture can reference it
    setup_logging(cfg["log_file"], cfg["log_level"])

    if args.test:
        test_connectivity(args.config)
        return

    if not cfg["api_key"]:
        logger.error("No api_key configured. Run: ftagent --setup")
        sys.exit(1)

    if not cfg["node_uuid"]:
        logger.error("No node_uuid configured. Set it to the Node UUID from your Flowtriq dashboard. Run: ftagent --setup")
        sys.exit(1)

    # Check for updates on startup (non-blocking, logs only)
    if not args.no_update_check:
        check_for_updates(force=False, interactive=False)

    _repair_legacy_service_unit()
    _acquire_instance_lock()

    if cfg.get("mirror_mode"):
        agent = MirrorAgent(cfg)
    else:
        agent = Agent(cfg)

    if args.tui:
        from ftagent.tui import run_tui
        run_tui(agent)
    else:
        agent.run()


if __name__ == "__main__":
    main()
