<div align="center">

# YARA-X & Sigma Threat Rule Forge

Local-first YARA-X and Sigma threat detection rule compiler, Shannon byte-entropy scanner, and MITRE ATT&CK technique mapper.

[![Zoth Studio v2 Dossier](https://img.shields.io/badge/Zoth_Studio_v2-Dossier-D4AF37?style=flat-square)](https://zoth.nullai.tech/tools/yara-sigma-forge)
[![Loopback Daemon](https://img.shields.io/badge/Daemon-127.0.0.1%3A8133-38BDF8?style=flat-square)](http://127.0.0.1:8133)
[![Version](https://img.shields.io/badge/Version-3.3.0-8B5CF6?style=flat-square)](server.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)

![Forge banner](public/og-banner.jpg)

| Threat rules | Entropy cut | Loopback bind | Runtime deps |
| :--- | :--- | :--- | :--- |
| 4 presets | `> 5.5` bits/byte → `SUSPICIOUS` | `127.0.0.1:8133` | Python 3.10+ stdlib only |

</div>

## What It Does

**YARA-X & Sigma Threat Rule Forge** (`yara-sigma-forge`) compiles YARA (`.yar`) and Sigma (`.yml`) rules locally in the browser or CLI, then evaluates payloads against 4 built-in exploit and exfiltration signatures with MITRE ATT&CK mappings. It ships as a zero-dependency Python 3 loopback server (`127.0.0.1:8133`), a standalone CLI rule compiler, and a browser workstation integrated into **Zoth Studio v2** (`https://zoth.nullai.tech/tools/yara-sigma-forge`) and **ZothOS v3.4.0**.

| Property | Value |
| :--- | :--- |
| **Tool ID** | `yara-sigma-forge` |
| **Category** | `Security & Recon` |
| **Loopback Bind** | `127.0.0.1:8133` |
| **Zoth Studio v2 Dossier** | `https://zoth.nullai.tech/tools/yara-sigma-forge` |
| **Local Studio Route** | `http://127.0.0.1:3000/tools/yara-sigma-forge` |
| **Runtime Dependencies** | Python 3.10+ standard library (`http.server`, `socketserver`, `re`, `math`) |
| **License** | MIT (free and open-source) |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/yara-sigma-forge.git
cd yara-sigma-forge

# Start the threaded loopback daemon on 127.0.0.1:8133
python3 server.py --port 8133
```

Open `http://127.0.0.1:8133` in a browser, or query the REST API directly:

```bash
# Health check
curl -s http://127.0.0.1:8133/health | python3 -m json.tool

# List built-in signature presets
curl -s http://127.0.0.1:8133/api/presets | python3 -m json.tool

# Scan a sample payload against all presets + Shannon entropy
curl -s -X POST http://127.0.0.1:8133/api/scan \
  -H "Content-Type: application/json" \
  -d '{"payload":"POST /index.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input"}' \
  | python3 -m json.tool
```

## Architecture

```mermaid
flowchart LR
    CLI["bin/yara-sigma-forge"] --> COMPILER["YARA-X & Sigma Rule Emitter"]
    CLI --> SCANNER["Entropy & Pattern Matcher"]
    UI["public/index.html"] --> API["server.py (127.0.0.1:8133)"]
    API --> PRESETS["4 Built-In MITRE ATT&CK Presets"]
    API --> SCANNER
```

### Built-In Threat Signature Presets

| Preset ID | Rule Name | Severity | MITRE ATT&CK Techniques |
| :--- | :--- | :--- | :--- |
| `php-cgi-rce` | `ZOTH_PHP_CGI_Arg_Injection_RCE` | `CRITICAL` | `T1190`, `T1059.004` (CVE-2024-4577 PHP-CGI argument injection) |
| `agent-exfil-trap` | `ZOTH_Agent_MCP_Credential_Exfil` | `HIGH` | `T1552.001`, `T1048` (Model Context Protocol credential exfiltration: `.env` / `id_ed25519` curl/base64) |
| `elf-shellcode-stager` | `ZOTH_ELF64_Memfd_Reflective_Loader` | `CRITICAL` | `T1620`, `T1027` (`\x7fELF`, `memfd_create`, `fexecve`, `/proc/self/fd/`) |
| `ransomware-shadow-copy` | `ZOTH_Ransomware_Vssadmin_Delete_Shadows` | `CRITICAL` | `T1490`, `T1059.001` (`vssadmin`, `shadowcopy delete`, `bcdedit`, `wbadmin`) |

Payloads are marked `SUSPICIOUS` when any preset meets its `minMatches` threshold or when Shannon entropy ($H = -\sum p_i \log_2 p_i$) exceeds `5.5` bits/byte.

## CLI & API

CLI flags (verified via `./bin/yara-sigma-forge --help`):

| Command | Result |
| :--- | :--- |
| `./bin/yara-sigma-forge --help` | Show flags and options |
| `./bin/yara-sigma-forge --json` | Print install and daemon telemetry as JSON |
| `./bin/yara-sigma-forge --compile yara --preset php-cgi-rce` | Compile a YARA rule to stdout |
| `./bin/yara-sigma-forge --compile sigma --preset agent-exfil-trap` | Compile a Sigma rule to stdout |
| `./bin/yara-sigma-forge --entropy "text" --json` | Shannon entropy of a string or file path |
| `./bin/yara-sigma-forge --scan "text" --json` | Scan a string or file path against all presets |
| `./bin/yara-sigma-forge --serve 8133` | Start the HTTP server on the given port |
| `./bin/yara-sigma-forge-tui [--json]` | Unicode Braille TUI sparkline view or JSON benchmark |

REST API endpoints (served by `server.py` on `127.0.0.1:8133`):

| Method | Route | Description |
| :--- | :--- | :--- |
| `GET` | `/health`, `/api/health` | Service health (`status: "ok"`), version, port (`8133`), and rule count (`4`). |
| `GET` | `/api/status` | Online status and available preset IDs. |
| `GET` | `/api/presets` | Full preset definitions, ASCII/regex patterns, severities, and MITRE mappings. |
| `POST` | `/api/scan` | Accepts JSON `{"payload": "..."}` (or raw text body); returns `entropy`, `bytes`, `verdict` (`CLEAN` or `SUSPICIOUS`), and per-rule match details. |
| `GET` | `/` | Serves the static browser workstation from `public/`. |

Input guards: loopback-only `Host` allowlist (`403` otherwise), local-`Origin` check on browser `POST`s (`403`), 1 MiB scan body cap (`413`), malformed JSON (`400`), and no directory listings or path traversal.

## Testing & Verification

```bash
python3 -m pytest -q
```

Verifies Shannon entropy bounds, preset schema integrity and MITRE ATT&CK mappings, and ephemeral-port HTTP `/health`, `/api/presets`, and `POST /api/scan` detection accuracy (15 tests). If an HTTP proxy is set in the environment, add `127.0.0.1,localhost` to `no_proxy` so loopback requests reach the test server directly.

<details>
<summary>Repository contents</summary>

```text
yara-sigma-forge/
├── server.py                  # Loopback daemon (127.0.0.1:8133)
├── bin/
│   ├── yara-sigma-forge       # CLI: compile, scan, entropy, serve
│   └── yara-sigma-forge-tui   # Braille TUI sparkline + JSON benchmark
├── public/
│   ├── index.html             # Browser workstation
│   ├── og-banner.jpg          # Banner asset
│   ├── sovereign_tutorial.js
│   ├── robots.txt
│   ├── sitemap.xml
│   └── assets/
├── electron/
│   └── main.cjs
├── tests/
│   ├── test_yara_sigma_forge.py
│   └── test_http_guards.py
├── netlify.toml
├── LICENSE                    # MIT
└── README.md
```

</details>

## Support

YARA-X & Sigma Threat Rule Forge is free and open-source with no paywalled features:

- **☕ Buy Us a Coffee (Stripe)**: [https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- **◎ Solana Tip Address**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`

## License

Engineered by **Neal Frazier Tech (@1nc0gn30) • NullAI Platform** ([GitHub](https://github.com/1nc0gn30/yara-sigma-forge) · [https://nullai.tech](https://nullai.tech)). Released under the [MIT License](LICENSE).
