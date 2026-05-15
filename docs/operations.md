# Operations Guide

Use Phalanx only against systems you own or have explicit permission to test.

## First Run

```bash
phalanx init --output config.yaml
phalanx validate-config --config config.yaml
phalanx modules
```

Edit `config.yaml` for the authorized target. Set `allowed_target_hosts` to the
hostnames that are in scope.

## Scan Examples

```bash
phalanx scan --config config.yaml --module port_scan --output reports/ports.json
phalanx scan --config config.yaml --format markdown --output reports/report.md
```

## Reporting

JSON reports are intended for automation. Markdown reports are intended for
human review and notes. Potential secrets are stored as fingerprints, not raw
values.

## Troubleshooting

```bash
phalanx doctor
phalanx validate-config --config config.yaml
```

If redirect behavior is needed from a remote target, configure either
`redirect_public_base` or `use_ngrok` with an authorized ngrok token.
