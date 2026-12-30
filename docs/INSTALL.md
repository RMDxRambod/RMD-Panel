# Install RMD PANEL

Releases are published at
<https://github.com/RMDxRambod/RMD-Panel/releases/latest> and contain
exactly: `install-rmd-panel.sh`, `install-rmd-node.sh`, `rmd.sh`,
`panel-version.json`, `rmd-panel-linux-amd64`, `rmd-panel-linux-arm64`,
`RMD-PANEL-Host-cPanel.zip` and `SHA256SUMS.txt`. There are no
Windows/macOS binaries and no offline bundle asset.

## Server panel (Linux amd64/arm64, systemd, root)

With a real domain:

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --domain panel.<your-real-domain>
```

Or IP mode (no domain):

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --ip
```

The installer prints the full panel address, the `admin` username and
the password in a clear box at the end. Re-show them anytime with
`sudo bash install-rmd-panel.sh --show-info`. The Telegram mini-app,
bot webhooks and HTTPS need a real domain.

## Node (Linux, systemd, root)

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install
```

The installer asks only for a node name (empty = `node1`), then prints
the panel address / connection code steps. Ports 53 (UDP+TCP), 80 and
443 must be free; DoH/DoT additionally use 8443/853.

## Shared hosting (cPanel)

Download `RMD-PANEL-Host-cPanel.zip` from the latest release, extract
it into the panel subdomain's app folder, and point the Python app at
`passenger_wsgi.py`. Updates afterwards run from inside the panel
(Settings → Panel update) against the official release checksum.
