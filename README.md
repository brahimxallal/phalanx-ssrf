# Phalanx SSRF

[![CI](https://github.com/brahimxallal/phalanx-ssrf/actions/workflows/ci.yml/badge.svg)](https://github.com/brahimxallal/phalanx-ssrf/actions/workflows/ci.yml)

Phalanx SSRF is a Python framework for authorized SSRF research in controlled lab
or bug-bounty environments. It turns reusable request templates into module-based
checks such as internal port probing, metadata endpoint checks, controlled file
path probes, and cookie replay validation.

Use this project only on systems you own or have explicit permission to test.

## Features

- Typer-based CLI with YAML scan profiles.
- Request templates with URL, form body, and JSON body injection points.
- Async HTTP execution with configurable concurrency and timeouts.
- Optional redirect server for payloads that need a public redirect hop.
- Structured findings with JSON or Markdown report output.
- Template and module filters for focused scans.
- Secret fingerprints in reports instead of raw secret values.
- Modular checks under `src/phalanx/modules`.

## Safety Model

Phalanx is intentionally built around explicit request templates, optional
`allowed_target_hosts`, redacted findings, and reportable module output. It is
for authorized assessments, lab validation, and bug-bounty work where scope is
clear.

## Kali Install

Kali Python applications should be installed in isolation. From a cloned copy of
this repository:

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
pipx install --force .
phalanx doctor
```

Or use the helper:

```bash
./scripts/kali-install.sh
```

## Development Install

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
python -m pip install -e ".[dev]"
```

## Usage

Copy the example config and edit it for an authorized target:

```bash
phalanx init --output config.yaml
phalanx validate-config --config config.yaml
phalanx scan --config config.yaml
```

Write a report and focus a scan without editing the YAML:

```bash
phalanx scan --config config.yaml --module port_scan --template lab_preview --output reports/scan.json
phalanx scan --config config.yaml --format markdown --output reports/scan.md
```

You can also run the package module directly during development:

```bash
python -m phalanx scan --config examples/scan_profile.yaml
```

Run a single quick probe:

```bash
phalanx quick --url "https://target.example/preview?u=SSRF" --target "http://127.0.0.1/"
```

Other operator commands:

```bash
phalanx --version
phalanx doctor
phalanx modules
phalanx validate-config --config config.yaml
```

## Debian/Kali Package Build

```bash
sudo apt install -y devscripts debhelper dh-python pybuild-plugin-pyproject
dpkg-buildpackage -us -uc -b
```

## Project Layout

```text
ssrf_phalanx/
+-- config.example.yaml
+-- debian/
+-- docs/
+-- scripts/
+-- examples/
+-- src/phalanx/
|   +-- cli.py
|   +-- config.py
|   +-- core/
|   +-- modules/
|   +-- utils/
+-- tests/
```

## Development

```bash
make check
python -m build
```

The test suite focuses on request templating, payload generation, and orchestration
behavior that should stay stable while modules evolve.
