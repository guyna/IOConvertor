# IOConvertor

Desktop tool that converts **TITAN** IOC files (the indicator exports distributed by the Israel National Cyber Directorate) into bulk-import files for:

| Target | Output file | How it is used |
|---|---|---|
| **CrowdStrike Falcon** | `CS_IOCs_YYYY-MM-DD.csv` | IOC Management → import CSV |
| **SentinelOne** | `S1_IOCs_YYYY-MM-DD.csv` (split into `_1`, `_2`, … if needed) | Blocklist → import CSV |
| **Rapid7 InsightIDR** | `R7_IOCs_YYYY-MM-DD.csv` | Values only, no header — paste into the *All* tab |

Pick any combination of CS / S1 / R7 — only the selected files are generated.

## Usage

**With Python (3.10+)**

```
pip install -r requirements.txt
python app.py
```

or double-click `run.bat`.

**As a standalone EXE (Windows 64-bit)**

1. Run `build_exe.bat` once on a machine with Python.
2. Share `dist\TitanIOCConverter_Generic.exe` — no Python needed on other machines.
3. Windows SmartScreen may warn because the EXE is unsigned: *More info → Run anyway*.

**In the app**

1. **Output formats** — click the CS / S1 / R7 cards to turn each on or off. When S1 is on, set the **S1 Scope Path** for your site (default `Global`).
2. **TITAN files** — **drag and drop** CSV / XLSX / XLSB files or folders onto the list, or use **Add files** / **Add folder** (subfolders included).
3. **Output** — choose the destination folder (defaults to the app / EXE directory). **Open** reveals it in the file manager.
4. **Generate** — writes only the selected vendor files. If today’s filenames already exist, a timestamped stamp is used so nothing is overwritten.
5. Settings (vendor toggles, S1 scope, folders) are remembered in `ioc_converter_settings.json` next to the app.

> Upload the generated CSVs as-is. Re-saving them in Excel can change values (e.g. `TRUE`, date formats).

Skipped / invalid rows are counted with reasons in the Generate summary (bad hash, unknown type, etc.).

## Conversion rules

**CrowdStrike**
- `sha256` → `prevent`; domain / hostname → `detect`; IPv4 / IPv6 → `detect`
- From a URL only an IP host is taken (no domain extraction)
- severity `HIGH`, platforms `windows,mac,linux`, applied_globally `TRUE`
- expiration = today + 3 months
- description = `Alert {event_id} - {event_info}`
- The same IOC across several alerts stays one row; the description lists every alert

**SentinelOne**
- Each SHA256 and each SHA1 → 3 rows (`windows`, `linux`, `osx`); SHA256 rows first
- `Scope=site`, `Scope Path=<from the app>`, `Source=user`
- MD5 / domains / IPs / URLs are not written to S1
- Duplicate hashes are kept once; the description lists every alert
- At most **999 data rows** per file (header not counted). The next hash starts a new file (`S1_IOCs_DATE_1.csv`, `_2.csv`, …). A hash’s 3 OS rows are never split across files.

**Rapid7**
- One column, **no header row** (no `indicators` / label line)
- Domains, MD5, IPs, URLs (protocol fixed, brackets removed)
- SHA1 / SHA256 are not written to R7

**Defang cleanup**
- `[.]` `[:]` `[://]` `[@]` `[ ]` are restored / removed
- `hxxp` / `hxxps` → `http` / `https`
- URLs without a protocol get `https://`

## Input format

TITAN files are expected to have the columns `event_id`, `event_info`, `type`, `value` (header names are case-insensitive).
