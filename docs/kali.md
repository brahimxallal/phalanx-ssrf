# Kali Install Guide

Phalanx is designed to run as an isolated Python CLI application on Kali.

## Recommended: pipx

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
pipx install --force .
phalanx doctor
```

Or use the helper script:

```bash
./scripts/kali-install.sh
```

## Development Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e ".[dev]"
make check
```

## Debian Package Build

From a Kali/Debian build environment:

```bash
sudo apt install -y devscripts debhelper dh-python pybuild-plugin-pyproject
dpkg-buildpackage -us -uc -b
```

The `debian/` directory is intentionally minimal so it can be adjusted for a
Kali package import or a private apt repository.
