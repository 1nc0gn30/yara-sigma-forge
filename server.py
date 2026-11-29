#!/usr/bin/env python3
"""
YARA-X & Sigma Threat Rule Forge Server (Port :8133)
Engineered by 1nc0gn30 (@1nc0gn30) • NullAI Platform
"""

import argparse
import http.server
import json
import math
import os
import re
import socketserver
import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(SCRIPT_DIR, "public")

_TRUSTED_HOSTS = ("127.0.0.1", "localhost", "::1")

# Max scan payload: 1 MiB. Anything larger is a 413, never scanned.
_MAX_SCAN_BODY = 1_048_576


class _BadInput(ValueError):
    """Malformed user input that must surface as HTTP 400 (never 500)."""


def _is_trusted_host(value) -> bool:
    """True only for loopback Host headers (DNS-rebinding guard)."""
    if not value:
        return False
    host = str(value).split("@")[-1].split(",")[0].strip()
    if host.startswith("["):
        return host[1:].split("]")[0].lower() in _TRUSTED_HOSTS
    try:
        import ipaddress as _ip
        candidate = host.split(":")[0] if host.count(":") == 1 and "." in host else host
        if _ip.ip_address(candidate).is_loopback:
            return True
    except ValueError:
        pass
    return host.split(":")[0].strip().lower() in _TRUSTED_HOSTS


def _is_local_origin(origin) -> bool:
    """True for no Origin (non-browser clients) or a localhost origin."""
    if not origin:
        return True
    try:
        u = urllib.parse.urlparse(origin)
    except ValueError:
        return False
    return u.scheme in ("http", "https") and (u.hostname or "") in _TRUSTED_HOSTS


def _cors_origin(handler) -> str:
    origin = handler.headers.get("Origin")
    return origin if origin and _is_local_origin(origin) else "http://127.0.0.1"


def _safe_rel(raw: str) -> str:
    """Request path -> safe relative path; '' if it tries to climb out."""
    rel = urllib.parse.unquote(str(raw or "")).replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts) or ":" in (parts[0] if parts else ""):
        return ""
    return "/".join(parts)

PRESETS = [
    {
        "id": "php-cgi-rce",
        "label": "PHP-CGI FastCGI RCE (CVE-2024-4577)",
        "ruleName": "ZOTH_PHP_CGI_Arg_Injection_RCE",
        "severity": "CRITICAL",
        "mitre": ["T1190 (Exploit Public-Facing App)", "T1059.004 (Unix Shell)"],
        "patterns": [
            {"id": "$soft_hyphen", "type": "ascii", "value": "%ADd"},
            {"id": "$allow_url", "type": "ascii", "value": "allow_url_include"},
            {"id": "$auto_prepend", "type": "ascii", "value": "auto_prepend_file"},
            {"id": "$php_input", "type": "ascii", "value": "php://input"},
            {"id": "$shell_exec", "type": "regex", "value": r"(system|passthru|shell_exec|popen)\s*\("},
        ],
        "minMatches": 2,
    },
    {
        "id": "agent-exfil-trap",
        "label": "AI Agent Prompt-to-Shell Credential Exfil",
        "ruleName": "ZOTH_Agent_MCP_Credential_Exfil",
        "severity": "HIGH",
        "mitre": ["T1552.001 (Credentials in Files)", "T1048 (Exfiltration Over Alt Protocol)"],
        "patterns": [
            {"id": "$env_file", "type": "ascii", "value": ".env"},
            {"id": "$ssh_key", "type": "ascii", "value": "id_ed25519"},
            {"id": "$curl_pipe", "type": "regex", "value": r"curl\s+-[a-zA-Z]*\s+https?://"},
            {"id": "$base64_exfil", "type": "ascii", "value": "base64 -w0"},
        ],
        "minMatches": 2,
    },
    {
        "id": "elf-shellcode-stager",
        "label": "ELF64 Memfd Reflective Stager",
        "ruleName": "ZOTH_ELF64_Memfd_Reflective_Loader",
        "severity": "CRITICAL",
        "mitre": ["T1620 (Reflective Code Loading)", "T1027 (Obfuscated Files)"],
        "patterns": [
            {"id": "$elf_magic", "type": "ascii", "value": r"\x7fELF"},
            {"id": "$memfd", "type": "ascii", "value": "memfd_create"},
            {"id": "$execveat", "type": "ascii", "value": "fexecve"},
            {"id": "$proc_self", "type": "ascii", "value": "/proc/self/fd/"},
        ],
        "minMatches": 2,
    },
    {
        "id": "ransomware-shadow-copy",
        "label": "Windows Shadow Copy Deletion (Ransomware Trigger)",
        "ruleName": "ZOTH_Ransomware_Vssadmin_Delete_Shadows",
        "severity": "CRITICAL",
        "mitre": ["T1490 (Inhibit System Recovery)", "T1059.001 (PowerShell)"],
        "patterns": [
            {"id": "$vssadmin", "type": "ascii", "value": "vssadmin delete shadows /all /quiet"},
            {"id": "$wmic_shadow", "type": "ascii", "value": "shadowcopy delete"},
            {"id": "$bcdedit_rec", "type": "ascii", "value": "bcdedit /set {default} recoveryenabled No"},
            {"id": "$wbadmin_del", "type": "ascii", "value": "wbadmin delete catalog -quiet"},
        ],
        "minMatches": 1,
    },
]


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    entropy = 0.0
    length = len(data)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


class YaraForgeHandler(http.server.SimpleHTTPRequestHandler):
    server_version = "YaraForge"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=PUBLIC_DIR, **kwargs)

    def end_headers(self):
        # Hardened on every response. No X-Frame-Options on purpose: it cannot
        # express an allowlist and SAMEORIGIN would break the first-party
        # Studio embed on :3000; the CSP frame-ancestors allowlist is the policy.
        # NOTE: script/style 'unsafe-inline' covers this page's own first-party
        # app logic (audited: no eval, no remote code, scripts same-origin).
        # Google Fonts allowlisted for JetBrains Mono / Space Grotesk / Syne.
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data:; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "connect-src 'self' http://127.0.0.1:* http://localhost:*; "
            "frame-ancestors 'self' http://127.0.0.1:3000 http://localhost:3000 http://127.0.0.1:* http://localhost:* https://zoth.nullai.tech; "
            "base-uri 'self'; "
            "object-src 'none'"
        )
        super().end_headers()

    def _deny_non_loopback_host(self) -> bool:
        """Reject DNS-rebinding style Host headers with 403. True when denied."""
        if not _is_trusted_host(self.headers.get("Host", "")):
            body = b'{"error": "Forbidden: non-loopback Host header"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True
        return False

    def _deny_evil_origin(self) -> bool:
        """Reject cross-origin browser POSTs with JSON 403."""
        if not _is_local_origin(self.headers.get("Origin")):
            body = b'{"error": "cross-origin request blocked"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True
        return False

    def list_directory(self, path):
        # Never render directory listings: information disclosure.
        self.send_error(404, "File not found")
        return None

    def do_GET(self):
        if self._deny_non_loopback_host():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/health", "/api/health"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", _cors_origin(self))
            self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "status": "ok",
                        "service": "yara-sigma-forge",
                        "version": "3.3.0",
                        "port": getattr(self.server, "port", 8133),
                        "mode": "standalone-sovereign",
                        "threat_rules": len(PRESETS),
                    }
                ).encode("utf-8")
            )
            return

        if path == "/api/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", _cors_origin(self))
            self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "status": "online",
                        "service": "yara-sigma-forge",
                        "presets": [p["id"] for p in PRESETS],
                        "free_open_access": True,
                    }
                ).encode("utf-8")
            )
            return

        if path == "/api/presets":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", _cors_origin(self))
            self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(json.dumps({"presets": PRESETS}).encode("utf-8"))
            return

        return super().do_GET()

    def do_POST(self):
        if self._deny_non_loopback_host():
            return
        if self._deny_evil_origin():
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/scan":
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                length = 0
            if length < 0:
                length = 0
            if length > _MAX_SCAN_BODY:
                self.send_response(413)
                self.send_header("Content-Type", "application/json")
                body = b'{"error": "Request body too large (max 1 MiB)"}'
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = self.rfile.read(length).decode("utf-8") if length else "{}"
            try:
                data = json.loads(body.strip() or "{}")
                if not isinstance(data, dict):
                    raise ValueError("top-level JSON must be an object")
                payload = data.get("payload", "")
            except (UnicodeDecodeError, ValueError):
                payload = None
            if payload is None:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                body = b'{"error": "Malformed JSON request"}'
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if not isinstance(payload, str):
                payload = ""

            entropy = shannon_entropy(payload)
            results = []
            for preset in PRESETS:
                matched_patterns = []
                for p in preset["patterns"]:
                    if p["type"] == "ascii" and p["value"] in payload:
                        matched_patterns.append(p["id"])
                    elif p["type"] == "regex":
                        if re.search(p["value"], payload):
                            matched_patterns.append(p["id"])
                results.append(
                    {
                        "preset": preset["id"],
                        "ruleName": preset["ruleName"],
                        "matched": len(matched_patterns) >= preset["minMatches"],
                        "matched_patterns": matched_patterns,
                        "total_patterns": len(preset["patterns"]),
                    }
                )

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", _cors_origin(self))
            self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "entropy": round(entropy, 2),
                        "bytes": len(payload.encode("utf-8")),
                        "verdict": "SUSPICIOUS" if entropy > 5.5 or any(r["matched"] for r in results) else "CLEAN",
                        "evaluations": results,
                    }
                ).encode("utf-8")
            )
            return

        self.send_response(404)
        self.end_headers()


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="YARA-X & Sigma Threat Rule Forge Daemon")
    parser.add_argument("--port", type=int, default=8133, help="Port to bind (default: 8133)")
    args = parser.parse_args()

    server = ThreadingTCPServer(("127.0.0.1", args.port), YaraForgeHandler)
    server.port = args.port
    print(f"⚡ YARA-X & Sigma Forge running on http://127.0.0.1:{args.port} (serving {PUBLIC_DIR})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping YARA-X Forge...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
