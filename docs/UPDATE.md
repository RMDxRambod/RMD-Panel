# Update RMD PANEL

Update from inside the panel: **Settings → Panel update**. The panel
checks the official release
(<https://github.com/RMDxRambod/RMD-Panel/releases/latest>), verifies
the SHA-256 checksum from `SHA256SUMS.txt`, backs up, installs and
rolls back automatically if the health check fails. No manual file
replacement and no hosting-panel restart should be needed.

Nodes update from the panel too: **Nodes → Operations → Update to
latest version** (or reinstall with the same/new token from the same
menu). Identity, users, IPs, usage and remaining time are preserved.

If the in-panel update cannot download (filtered egress), download
the release asset for your install type from the release page on
another machine, verify it against `SHA256SUMS.txt`, and replace the
files manually; keep `panel-data` (host) / the data directory
(server) untouched.
