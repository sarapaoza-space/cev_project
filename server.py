#!/usr/bin/env python3
"""Unified Cross-Platform Web Server for Security CVE Dashboards.

Serves Check Point, Fortinet (FortiOS), and Palo Alto Networks CVE dashboards
from a single HTTP server and executes each vendor's PowerShell update script
when the user clicks the "Update" button in the UI.

Works on Ubuntu Linux (via `pwsh` / PowerShell 7) and Windows (`pwsh` or `powershell`).
Zero external Python dependencies (uses Python 3 standard library only).

Usage:
    python3 server.py --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent

APPS: dict[str, dict[str, Any]] = {
    "checkpoint": {
        "name": "Check Point CVE Checker",
        "dir": BASE_DIR / "CVE_CheckPoint",
        "aliases": ("checkpoint", "cve_checkpoint"),
        "files": {
            "index.html": ("text/html; charset=utf-8", None),
            "data.js": ("application/javascript; charset=utf-8", "window.CVE_DATA={};"),
        },
        "jobs": {
            "cve": {
                "script": "update-data.ps1",
                "log": "update.log",
                "stop_flag": "stop.flag",
                "tail_lines": 8,
            }
        },
    },
    "fortios": {
        "name": "Fortinet CVE & Lifecycle Checker",
        "dir": BASE_DIR / "CVE_FortiOS",
        "aliases": ("fortios", "cve_fortios"),
        "files": {
            "index.html": ("text/html; charset=utf-8", None),
            "lifecycle.html": ("text/html; charset=utf-8", None),
            "data.js": ("application/javascript; charset=utf-8", "window.CVE_DATA={};"),
            "lifecycle-data.js": ("application/javascript; charset=utf-8", "window.LIFECYCLE_DB={};"),
        },
        "jobs": {
            "cve": {
                "script": "update-data.ps1",
                "log": "update.log",
                "stop_flag": "stop.flag",
                "tail_lines": 8,
            },
            "lifecycle": {
                "script": "update-lifecycle.ps1",
                "log": "update-lifecycle.log",
                "stop_flag": "stop-lifecycle.flag",
                "tail_lines": 8,
            },
        },
    },
    "palo": {
        "name": "Palo Alto Networks CVE Checker",
        "dir": BASE_DIR / "CVE_Palo",
        "aliases": ("palo", "cve_palo"),
        "files": {
            "index.html": ("text/html; charset=utf-8", None),
            "upgrade.html": ("text/html; charset=utf-8", None),
            "data.js": (
                "application/javascript; charset=utf-8",
                'window.CVE_DATA={panos:[],panorama:[],globalprotect:[],versions:{panos:[],panorama:[],globalprotect:[]},dates:{},updated:""};',
            ),
        },
        "jobs": {
            "cve": {
                "script": "update-data.ps1",
                "log": "update.log",
                "stop_flag": "stop.flag",
                "tail_lines": 10,
            }
        },
    },
}

ALIAS_TO_APP: dict[str, str] = {
    alias: app_key
    for app_key, cfg in APPS.items()
    for alias in cfg["aliases"]
}


def find_powershell() -> str | None:
    """Locate PowerShell binary (`pwsh` on Linux/macOS/Windows, or `powershell` on Windows)."""
    env_path = os.environ.get("PWSH_PATH")
    if env_path and shutil.which(env_path):
        return env_path
    for candidate in ("pwsh", "powershell", "powershell.exe"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class JobManager:
    """Thread-safe background job runner for PowerShell update scripts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: dict[str, subprocess.Popen[Any]] = {}
        self._log_handles: dict[str, Any] = {}
        self._clean_stale_flags()

    def _clean_stale_flags(self) -> None:
        for cfg in APPS.values():
            app_dir: Path = cfg["dir"]
            for job in cfg["jobs"].values():
                flag = app_dir / job["stop_flag"]
                if flag.exists():
                    try:
                        flag.unlink()
                    except OSError:
                        pass

    def _job_key(self, app_key: str, job_name: str) -> str:
        return f"{app_key}:{job_name}"

    def _is_running(self, key: str) -> bool:
        proc = self._procs.get(key)
        if proc is None:
            return False
        if proc.poll() is None:
            return True
        # Process finished; close its log file handle if still open
        fh = self._log_handles.pop(key, None)
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        return False

    def start(self, app_key: str, job_name: str) -> dict[str, Any]:
        pwsh = find_powershell()
        if not pwsh:
            return {
                "started": False,
                "message": "PowerShell (pwsh) is not installed on this server. Install pwsh to enable updates.",
            }

        cfg = APPS[app_key]
        job = cfg["jobs"][job_name]
        app_dir: Path = cfg["dir"]
        script_path = app_dir / job["script"]
        log_path = app_dir / job["log"]
        stop_flag = app_dir / job["stop_flag"]
        key = self._job_key(app_key, job_name)

        if not script_path.exists():
            return {"started": False, "message": f"Update script not found: {job['script']}"}

        with self._lock:
            if self._is_running(key):
                return {"started": False, "message": "Update process is already running"}

            if stop_flag.exists():
                try:
                    stop_flag.unlink()
                except OSError:
                    pass

            cmd = [pwsh, "-NoProfile"]
            if os.name == "nt":
                cmd += ["-ExecutionPolicy", "Bypass"]
            cmd += ["-File", str(script_path)]

            log_fh = open(log_path, "wb")
            header = (
                f"[INFO] Starting {job['script']} at "
                f"{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            ).encode("utf-8")
            log_fh.write(header)
            log_fh.flush()

            popen_kwargs: dict[str, Any] = {
                "cwd": str(app_dir),
                "stdout": log_fh,
                "stderr": subprocess.STDOUT,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            elif os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

            try:
                proc = subprocess.Popen(cmd, **popen_kwargs)
            except OSError as exc:
                log_fh.close()
                return {"started": False, "message": f"Failed to start update: {exc}"}

            self._procs[key] = proc
            self._log_handles[key] = log_fh
            return {"started": True, "message": "Update process started"}

    def stop(self, app_key: str, job_name: str) -> dict[str, Any]:
        cfg = APPS[app_key]
        job = cfg["jobs"][job_name]
        app_dir: Path = cfg["dir"]
        log_path = app_dir / job["log"]
        stop_flag = app_dir / job["stop_flag"]
        key = self._job_key(app_key, job_name)

        # Write stop.flag first so the script can gracefully flush partial data.js
        try:
            stop_flag.write_text("stop", encoding="utf-8")
        except OSError:
            pass

        killed = False
        with self._lock:
            proc = self._procs.get(key)
            if proc is not None and proc.poll() is None:
                # Give script a short window to notice stop.flag and save data.js
                deadline = time.time() + 1.5
                while time.time() < deadline and proc.poll() is None:
                    time.sleep(0.15)
                if proc.poll() is None:
                    try:
                        if os.name == "posix":
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        else:
                            proc.terminate()
                        proc.wait(timeout=2)
                        killed = True
                    except Exception:
                        try:
                            if os.name == "posix":
                                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                            else:
                                proc.kill()
                            killed = True
                        except Exception:
                            pass
            self._is_running(key)

        try:
            with open(log_path, "a", encoding="utf-8") as fh:
                ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                fh.write(f"\n[INFO] Stopped by user request at {ts}\n")
        except OSError:
            pass

        return {"stopping": True, "killed": killed, "message": "Stop signal sent"}

    def status(self, app_key: str, job_name: str) -> dict[str, Any]:
        cfg = APPS[app_key]
        job = cfg["jobs"][job_name]
        log_path = cfg["dir"] / job["log"]
        key = self._job_key(app_key, job_name)

        with self._lock:
            running = self._is_running(key)
            proc = self._procs.get(key)
            exit_code = proc.returncode if (proc is not None and not running) else None

        tail = ""
        if log_path.exists():
            try:
                text = log_path.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()
                tail = "\n".join(lines[-job["tail_lines"] :])
            except OSError:
                pass

        return {"running": running, "exitCode": exit_code, "log": tail}

    def overview(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for app_key, cfg in APPS.items():
            data_file: Path = cfg["dir"] / "data.js"
            updated_at = None
            if data_file.exists():
                mtime = datetime.datetime.fromtimestamp(
                    data_file.stat().st_mtime, tz=datetime.timezone.utc
                )
                updated_at = mtime.isoformat()

            jobs_status = {
                job_name: self.status(app_key, job_name)["running"]
                for job_name in cfg["jobs"]
            }
            result[app_key] = {
                "name": cfg["name"],
                "dataUpdatedAt": updated_at,
                "running": any(jobs_status.values()),
                "jobs": jobs_status,
            }
        return result

    def shutdown(self) -> None:
        with self._lock:
            for key, proc in list(self._procs.items()):
                if proc.poll() is None:
                    try:
                        if os.name == "posix":
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        else:
                            proc.terminate()
                    except Exception:
                        pass
            for fh in list(self._log_handles.values()):
                try:
                    fh.close()
                except OSError:
                    pass
            self._log_handles.clear()


JOB_MANAGER = JobManager()


class CVEPortalHandler(BaseHTTPRequestHandler):
    server_version = "CVEPortal/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sys.stdout.write(f"[{ts}] {self.address_string()} - {format % args}\n")
        sys.stdout.flush()

    def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, obj: dict[str, Any], status: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_bytes(raw, "application/json; charset=utf-8", status)

    def _send_redirect(self, location: str) -> None:
        self.send_response(301)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        # Drain any request body so keep-alive/reverse-proxy connections stay clean
        content_len = int(self.headers.get("Content-Length", "0") or "0")
        if content_len > 0:
            self.rfile.read(min(content_len, 65536))
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # Health & Overview endpoints
        if path == "/health" and method == "GET":
            self._send_json(
                {
                    "status": "ok",
                    "pwsh": find_powershell(),
                    "apps": list(APPS.keys()),
                }
            )
            return

        if path == "/api/overview" and method == "GET":
            self._send_json(JOB_MANAGER.overview())
            return

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        # Root portal page
        if path in ("/", "/index.html") and method == "GET":
            portal_html = BASE_DIR / "index.html"
            if portal_html.exists():
                self._send_bytes(portal_html.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send_bytes(b"<h1>CVE Portal index.html not found</h1>", "text/html; charset=utf-8", 404)
            return

        # Match /<app_alias> or /<app_alias>/<subpath>
        trimmed = path.lstrip("/")
        parts = trimmed.split("/", 1)
        prefix = parts[0].lower()

        if prefix not in ALIAS_TO_APP:
            self._send_json({"error": "Not found"}, 404)
            return

        # Redirect /checkpoint -> /checkpoint/ so relative assets & api/ work properly
        if len(parts) == 1:
            query = f"?{parsed.query}" if parsed.query else ""
            self._send_redirect(f"/{parts[0]}/{query}")
            return

        app_key = ALIAS_TO_APP[prefix]
        subpath = parts[1]
        cfg = APPS[app_key]

        # API routes under /<app>/api/...
        if subpath.startswith("api/"):
            self._handle_api(app_key, subpath, method)
            return

        # Static file routes under /<app>/...
        if method != "GET":
            self._send_json({"error": "Method not allowed"}, 405)
            return

        filename = "index.html" if subpath == "" else subpath
        allowed_files: dict[str, tuple[str, str | None]] = cfg["files"]
        if filename not in allowed_files:
            self._send_json({"error": "Not found"}, 404)
            return

        content_type, fallback_text = allowed_files[filename]
        file_path: Path = cfg["dir"] / filename
        if file_path.exists():
            self._send_bytes(file_path.read_bytes(), content_type)
        elif fallback_text is not None:
            self._send_bytes(fallback_text.encode("utf-8"), content_type)
        else:
            self._send_bytes(
                f"<h1>{filename} not found</h1>".encode("utf-8"),
                "text/html; charset=utf-8",
                404,
            )

    def _handle_api(self, app_key: str, subpath: str, method: str) -> None:
        jobs = APPS[app_key]["jobs"]

        if subpath == "api/update" and method == "POST":
            self._send_json(JOB_MANAGER.start(app_key, "cve"))
        elif subpath == "api/stop" and method == "POST":
            self._send_json(JOB_MANAGER.stop(app_key, "cve"))
        elif subpath == "api/status" and method == "GET":
            self._send_json(JOB_MANAGER.status(app_key, "cve"))
        elif subpath == "api/update-lifecycle" and method == "POST" and "lifecycle" in jobs:
            self._send_json(JOB_MANAGER.start(app_key, "lifecycle"))
        elif subpath == "api/stop-lifecycle" and method == "POST" and "lifecycle" in jobs:
            self._send_json(JOB_MANAGER.stop(app_key, "lifecycle"))
        elif subpath == "api/status-lifecycle" and method == "GET" and "lifecycle" in jobs:
            self._send_json(JOB_MANAGER.status(app_key, "lifecycle"))
        else:
            self._send_json({"error": "API endpoint not found"}, 404)


def main() -> None:
    parser = argparse.ArgumentParser(description="Security CVE Portal Web Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"), help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")), help="Bind port (default: 8080)")
    args = parser.parse_args()

    httpd = ThreadingHTTPServer((args.host, args.port), CVEPortalHandler)

    def _handle_signal(signum: int, _frame: Any) -> None:
        print(f"\n[INFO] Received signal {signum}, shutting down...")
        JOB_MANAGER.shutdown()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    pwsh = find_powershell()
    print("=" * 64)
    print(f" Security CVE Portal Server running at http://{args.host}:{args.port}/")
    print(f" PowerShell binary: {pwsh or 'NOT FOUND (install pwsh for Update button)'}")
    print(" Routes:")
    print("   /             -> Portal Home")
    print("   /checkpoint/  -> Check Point CVE Checker")
    print("   /fortios/     -> Fortinet CVE & Lifecycle Checker")
    print("   /palo/        -> Palo Alto Networks CVE & Upgrade Checker")
    print("   /health       -> Health Check JSON")
    print("=" * 64)

    try:
        httpd.serve_forever()
    finally:
        JOB_MANAGER.shutdown()
        httpd.server_close()


if __name__ == "__main__":
    main()
