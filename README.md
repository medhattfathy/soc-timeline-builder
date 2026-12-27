# soc-timeline-builder

Zero-dependency **Multi-Artifact DFIR Timeline Builder** (pure Python stdlib) by **Medhat Fathy (`medhattfathy`)**.

Merges CSV, JSON, JSONL exports **and raw Web Server logs** from:
- **[`win-live-triage`](https://github.com/medhattfathy/win-live-triage)** (`processes.csv`, `browser_history.csv`, `browser_downloads.csv`, `recent_files.csv`, `events_highlights.csv`, `prefetch_listing.csv`, `persistence_startup.csv`, `web_logs_inventory.csv`, `ps_history.csv`, `network_connections.csv`)
- **Web Server Logs**: **IIS W3C (`.log`)** and **Apache / Nginx** combined/common access logs
- **Microsoft Defender / Sentinel (KQL)** exports
- **CrowdStrike Falcon (Event Search)** exports
- **FortiSIEM** exports
- **EZTools / KAPE** multi-timestamp CSVs

## Outputs (6 Files in One Run)

| File | Purpose |
| --- | --- |
| `timeline.csv` | Normalized UTC timeline for **Timeline Explorer** / Excel |
| `timeline.jsonl` | Structured newline-delimited JSON for scripts / `jq` / SIEM re-ingest |
| `timeline.html` | **Interactive Dark-Mode Viewer** (activity histogram, tactic/source/severity filters, **UTC / Cairo UTC+2 / KSA UTC+3 toggle**, collapsible IOCs table, and **Export Filtered CSV** button — zero CDN!) |
| `summary.md` | Ready-to-paste Markdown Incident Summary (stats, hosts, users, top findings, defanged IOCs) |
| `iocs.csv` / `iocs.json` | Automatically extracted & **defanged** public IPs, domains, URLs, and SHA-256 hashes |

## Quick Start

```bash
# Run on bundled multi-source demo (Browser + MDE + Falcon + FortiSIEM + IIS + Apache + EventLogs)
python timeline_builder.py sample_data -o timeline_out --dedup

# Pivot +/- 15 minutes around an IOC timestamp
python timeline_builder.py "C:\Triage\Triage_HOST_UTC" mde_export.csv falcon_export.csv \
  --around "2026-12-27T09:57:00Z" --window-minutes 15 --dedup -o timeline_out

# Filter by high-level tactic or keep only flagged events
python timeline_builder.py sample_data --tactic execution --tactic persistence -o timeline_out
python timeline_builder.py sample_data --only-flagged -o timeline_out
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

For the full Arabic study guide, see [`STUDY_GUIDE_AR.md`](STUDY_GUIDE_AR.md).
