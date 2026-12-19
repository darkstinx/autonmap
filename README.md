# autonmap

[🇪🇸 Leer en español](README.es.md)

Interactive Python script that automates the **reconnaissance phase** of a pentest with `nmap`: fast full TCP port discovery, deep service scan, optional UDP / slow rescan / NSE vuln scripts, and clean reports in text and Markdown.

Built as a personal study aid for HTB-style machines and homelabs. Standard library only, no dependencies.

> ⚠️ **Legal notice:** use only on machines you own or are explicitly authorized to test (HTB, homelab, labs...). Scanning systems without permission is illegal. The author takes no responsibility for misuse.

## Features

- **Phase 1:** full TCP discovery (`-p- -sS --min-rate 4000`), splitting `open` from `filtered` / `open|filtered` ports.
- **Phase 2:** `-sVC` deep scan only on open ports.
- **Optional phases:**
  - UDP top 100 ports.
  - Slow rescan (`-T2`) of filtered ports to spot false positives caused by `--min-rate`.
  - NSE `vuln` scripts on open ports (default: yes).
  - Web detection: lists HTTP/HTTPS URLs and suggests ready-to-copy `whatweb` and `gobuster` / `feroxbuster` commands (never executed).
- **Progress bar** per phase (percentage, current nmap stage, elapsed and remaining time) using `--stats-every`.
- **Multiple targets:** several comma-separated IPs or a CIDR range, one subfolder per IP. IPv6 supported (`-6`).
- **Safe by design:** no `shell=True`, input validated with `ipaddress`, machine name sanitized, `Ctrl+C` closes nmap and still writes the reports.
- **Colored console output** with the duration of each phase.

## Requirements

- Linux (tested on Kali / Parrot)
- Python 3 (standard library only, no `pip install` needed)
- `nmap` (7.9x or later recommended, see [Limitations](#limitations))
- Root privileges (needed for `-sS` and `-sU`)

## Usage

```bash
git clone https://github.com/darkstinx/autonmap.git
cd autonmap
sudo python3 autonmap.py
```

Optionally, edit `RUTA_BASE` at the top of the script to choose where results are stored (e.g. `"~/htb"`). Default is `"."`.

The script asks for:

1. Machine name (e.g. `Lame`).
2. Target: one IP, several separated by commas (`10.10.10.3,10.10.10.4`) or a CIDR range (`10.10.10.0/28`).
3. Four y/n questions for the optional phases.

## Output

```
RUTA_BASE/
└── Lame/
    └── scan_2026-12-16_1210/
        ├── fase1.nmap / fase1.xml
        ├── fase2.nmap / fase2.xml
        ├── udp.nmap / udp.xml          (optional)
        ├── vuln.nmap / vuln.xml        (optional)
        ├── resumen.txt                 PORT | PROTO | SERVICE | VERSION + NSE results
        ├── informe.md                  full report in Markdown
        ├── filtrados.txt               one filtered port per line + comma-separated list
        └── puertos_abiertos.txt        open ports, comma-separated
```

With several IPs, each one gets its own subfolder.

## Limitations

- **Linux + root only.** Not meant for Windows.
- Filtered ports are grouped by nmap in the XML (`<extraports>`). The script expands them, which needs **nmap 7.9x or later**; with older versions `filtrados.txt` may be incomplete.
- If there are more than 200 filtered ports, the slow rescan asks for confirmation (it can take hours).
- The progress percentage can reset to 0 % when nmap moves to another stage (e.g. service scan → NSE). That is expected: nmap counts each stage separately.
- With no open ports, phase 2, vuln and web detection are skipped; UDP and the slow rescan still run if enabled.

## License

[MIT](LICENSE) © 2026 Ignacio González Domínguez
