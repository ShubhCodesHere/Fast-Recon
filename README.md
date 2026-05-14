# Fast-Recon Framework

```
  ___         _     ___
 | __|_ _ ___| |_  | _ \___ __ ___ _ _
 | _/ _` (_-<|  _| |   / -_) _/ _ \ ' \
 |_|\__,_/__/ \__| |_|_\___\__\___/_||_|

  Framework by @Shubhhacksu
```

Automated reconnaissance pipeline for bug bounty hunters and red teamers. Discovers subdomains, probes live services, hunts misconfigured cloud storage, and detects subdomain takeover vectors — with real-time alerting through Discord/Slack webhooks.

[![Python](https://img.shields.io/badge/python-3.10+-blue?style=flat-square)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white)](#docker-recommended)
[![Author](https://img.shields.io/badge/by-@Shubhhacksu-red?style=flat-square)](https://github.com/Shubhhacksu)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/subham-biswas-bb4b37306/)

> **If you find this useful, consider giving it a ⭐ — it helps more hunters discover the tool!**

---

## Why I Built This

Most recon tools spit out raw data and leave you to figure out what changed. I kept running into the same problem during bounty hunts — running the same subfinder/amass pipeline, manually diffing output, checking if cloud assets were exposed, all while trying to beat other hunters to new attack surface.

Fast-Recon fixes that. It wraps the entire recon workflow into a single pipeline with a state engine that only alerts on *new* findings. Hook it up to a cron job or use the `watch` command, and you've got continuous monitoring that actually works without drowning you in duplicate alerts.

## Features

- **Subdomain Enumeration** — Runs Subfinder + Amass in parallel, deduplicates results
- **State Tracking** — SQLite-backed diff engine surfaces only NEW subdomains per scan cycle
- **HTTP Probing** — Httpx probes live services, captures status codes, page titles, and tech stacks
- **Cloud Asset Scanning** — Permutation-based checks against S3, Azure Blob, GCP Storage, and Firebase
- **Subdomain Takeover Detection** — CNAME resolution + fingerprint matching against 20+ cloud services
- **Real-time Alerts** — Color-coded Discord/Slack webhooks with batched delivery
- **Web Dashboard** — Built-in Flask UI for target management, scan triggering, and result browsing
- **Data Management** — Search, select, and bulk-delete subdomains; purge old scan data from the dashboard
- **Structured Export** — Timestamped JSON and CSV output for reporting and integration

## Architecture

```
                    ┌─────────────┐
                    │  seeds.txt  │
                    └──────┬──────┘
                           │
                    ┌──────▼──────┐
                    │  Enumerator │  Subfinder + Amass
                    └──────┬──────┘
                           │
                    ┌──────▼──────┐
                    │ Diff Engine │  SQLite state comparison
                    └──────┬──────┘
                           │ only NEW subdomains
              ┌────────────┼────────────┐
              │            │            │
       ┌──────▼──────┐ ┌──▼───┐ ┌──────▼──────┐
       │   Prober    │ │Cloud │ │  Takeover   │
       │   (Httpx)   │ │Scan  │ │  Detector   │
       └──────┬──────┘ └──┬───┘ └──────┬──────┘
              │            │            │
              └────────────┼────────────┘
                           │
                    ┌──────▼──────┐
                    │  Notifier   │  Discord / Slack
                    └──────┬──────┘
                           │
                    ┌──────▼──────┐
                    │  Exporter   │  JSON / CSV
                    └─────────────┘
```

## Requirements

**Python 3.10+** with these Go-based tools on your `PATH`:

| Tool | Purpose | Install |
|------|---------|---------|
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Passive subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| [Amass](https://github.com/owasp-amass/amass) | Active/passive subdomain discovery | `go install github.com/owasp-amass/amass/v4/...@master` |
| [Httpx](https://github.com/projectdiscovery/httpx) | HTTP service probing | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |

The pipeline degrades gracefully — if a tool is missing, that phase gets skipped and the rest continues.

## Installation

### Docker (recommended)

The Docker image ships with Subfinder and Httpx pre-installed, so you don't need Go on your machine.

```bash
git clone https://github.com/Shubhhacksu/fast-recon.git
cd fast-recon
docker compose up -d
```

Dashboard opens at **http://localhost:8787**.

```bash
# run a scan inside the container
docker compose exec fast-recon python -m fast_recon scan -d target.com

# tail the logs
docker compose logs -f

# stop
docker compose down
```

### Manual Install

```bash
git clone https://github.com/Shubhhacksu/fast-recon.git
cd fast-recon
pip install -e .
```

Make sure Subfinder, Amass, and Httpx are installed and available in your `PATH`.

## Quick Start

```bash
# create config.yaml and seeds.txt templates
fast-recon init

# add your target domains
echo "target.com" > seeds.txt

# run a full pipeline scan
fast-recon scan

# scan a specific domain
fast-recon scan -d target.com

# continuous monitoring (every 5 min)
fast-recon watch -i 300

# launch the web dashboard
fast-recon dashboard

# check subdomain stats
fast-recon stats

# export findings
fast-recon export -f json
fast-recon export -f csv
```

## Web Dashboard

The built-in dashboard lets you manage the entire recon workflow from your browser:

```bash
fast-recon dashboard          # http://127.0.0.1:8787
fast-recon dashboard --host 0.0.0.0  # expose on all interfaces
```

### Dashboard Features

| Feature | Description |
|---------|-------------|
| **Target Management** | Add, remove, and switch between scope targets |
| **One-Click Scans** | Trigger full pipeline scans with real-time status polling |
| **Findings Browser** | Filter results by type — services, buckets, takeovers |
| **Subdomain Explorer** | Search bar, select-all checkbox, bulk delete selected entries |
| **Scan History** | View past scans with per-type breakdowns, delete old scan files |
| **Danger Zone** | Delete all data for a domain, or purge the entire database |
| **Auto-Refresh** | Dashboard polls the API every 30 seconds |
| **JSON Export** | Download all findings as a JSON file from the browser |

### API Endpoints

The dashboard exposes a REST API you can hit from scripts or other tools:

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/stats` | Subdomain counts, finding totals, last scan time |
| `GET` | `/api/targets` | List all seed domains |
| `POST` | `/api/targets/add` | Add a domain to scope |
| `POST` | `/api/targets/remove` | Remove a domain from scope |
| `POST` | `/api/scan` | Trigger a background scan |
| `GET` | `/api/scan/status` | Poll scan progress |
| `GET` | `/api/findings` | All findings across scans |
| `GET` | `/api/subdomains?domain=x` | Subdomains for a domain |
| `GET` | `/api/scans` | Scan history with breakdowns |
| `POST` | `/api/subdomains/delete` | Bulk delete selected subdomains |
| `POST` | `/api/domain/delete` | Delete all data for a domain |
| `POST` | `/api/scans/delete` | Delete a scan file |
| `POST` | `/api/purge` | Wipe all subdomains and scan files |

## Configuration

Copy `config.example.yaml` to `config.yaml`:

```yaml
seeds_file: seeds.txt
db_path: fast_recon.db

# Discord or Slack incoming webhook URL
webhook_url: "https://discord.com/api/webhooks/..."

concurrency: 20
rate_limit: 10
timeout: 120

cloud_providers:
  - aws
  - azure
  - gcp
  - firebase

output_dir: output

permutation_suffixes:
  - staging
  - dev
  - backup
  - assets
  - internal
  - prod
```

Config lookup order: `./config.yaml` → `./config.yml` → `~/.fast_recon/config.yaml`

## Cloud Providers

| Provider | What Gets Checked | How |
|----------|------------------|-----|
| AWS S3 | Bucket existence + public access | `HeadBucket` via Boto3 (anonymous) |
| Azure Blob | Container public listing | HTTP probe on `blob.core.windows.net` |
| GCP Storage | Bucket public access | HTTP probe on `storage.googleapis.com` |
| Firebase | Exposed Realtime Database | HTTP probe on `firebaseio.com/.json` |

Bucket names are permuted from the target domain using configurable suffixes — e.g., `target-staging`, `dev-target`, `target-backup`.

## Subdomain Takeover

CNAME records are resolved and matched against 20+ fingerprints covering:

AWS S3, GitHub Pages, Heroku, Azure, Shopify, Fastly, Netlify, Vercel, Pantheon, Tumblr, WordPress.com, Surge.sh, Ghost, Bitbucket, Zendesk, and more.

If a CNAME matches a known pattern, the framework attempts to verify the takeover by fetching the page and checking for the service's default error response. Fingerprints live in `src/fast_recon/fingerprints.json` — you can add your own.

## Project Structure

```
fast-recon/
├── Dockerfile              Multi-stage build (Go tools + Python)
├── docker-compose.yml      One-command deployment
├── pyproject.toml           Package metadata and dependencies
├── requirements.txt         Pip requirements
├── config.example.yaml      Configuration template
├── seeds.example.txt        Target list template
├── Makefile                 Dev shortcuts
└── src/fast_recon/
    ├── cli.py               Typer CLI (scan, watch, stats, export, init, dashboard)
    ├── config.py            YAML config loader with defaults
    ├── db.py                SQLite state engine (upsert, diff, delete, purge)
    ├── enumerator.py        Subfinder/Amass subprocess wrapper
    ├── differ.py            Set-based subdomain diffing
    ├── prober.py            Httpx JSON output parser
    ├── cloud.py             Multi-cloud bucket scanner
    ├── takeover.py          CNAME fingerprint matching
    ├── notifier.py          Discord/Slack webhook integration
    ├── exporter.py          JSON/CSV timestamped export
    ├── dashboard.py         Flask web application
    ├── fingerprints.json    Takeover service signatures
    ├── templates/           Dashboard HTML
    └── static/              Logo assets
```

## Roadmap

- [ ] Telegram + Microsoft Teams notification channels
- [ ] Screenshot capture for live hosts (Gowitness/Aquatone)
- [ ] Nuclei integration for vulnerability scanning
- [ ] Custom wordlist-based subdomain brute-forcing
- [ ] Multi-user auth for shared dashboard deployments

## Legal

**This tool is for authorized security testing only.** Only scan domains you own or have explicit written permission to test. Unauthorized scanning may violate computer fraud and abuse laws in your jurisdiction. The author is not responsible for misuse.

## License

MIT — see [LICENSE](LICENSE) for details.

## Author

Built by **Subham Biswas** ([@Shubhhacksu](https://github.com/Shubhhacksu))

[![LinkedIn](https://img.shields.io/badge/Follow_on_LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/subham-biswas-bb4b37306/)

---

If this helped your recon workflow, drop a ⭐ on the repo — it means a lot and helps other hunters find the tool.
