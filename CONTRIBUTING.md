# Contributing to RMD PANEL

Thanks for helping! Issues and pull requests are welcome at
<https://github.com/RMDxRambod/RMD-Panel/issues>.

## Ground rules

- **Never commit secrets** — no real domains, tokens, chat IDs, card numbers
  or credentials. Use `example.com` placeholders.
- Keep **Persian and English** strings in sync; test RTL/LTR layouts at
  320 / 360 / 390 / 430px and desktop.
- Buyer-facing pages stay jargon-free: no ports, SNI or gateway terms on the
  subscription page.
- Node installer changes must stay safe on shared servers: read-only
  preflight first, never stop/restart other services, no firewall flush,
  no Docker prune, no global sysctl changes.
- Reseller isolation and allowed-plan/node checks must be enforced
  server-side, not only hidden in the UI.

## Tests

```bash
# Panel (Python)
python3 -m unittest discover -s license-server/tests

# Installers
python3 -m unittest discover -s tests/scripts
bash -n scripts/install-rmd-panel.sh scripts/install-rmd-node.sh

# Go engine / node binary
go vet ./...
go test ./...
```

## License

By contributing you agree your work is licensed under AGPL-3.0, the project
license. Only add third-party themes/assets whose license allows
redistribution, and keep their attribution.
