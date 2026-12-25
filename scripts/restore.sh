#!/usr/bin/env bash
set -euo pipefail

command -v python3 >/dev/null 2>&1 || { printf '%s\n' 'Error: python3 is required.' >&2; exit 1; }
exec python3 - "$@" <<'PY'
import argparse
import fcntl
import hashlib
import json
import signal
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

parser = argparse.ArgumentParser(description='Restore a WhitePrivateDns uninstall backup. Install WhitePrivateDns first. The service is left stopped after restoration.')
parser.add_argument('archive', type=Path, help='whiteprivatedns-backup-*.tar.gz (uninstall format only)')
parser.add_argument('--yes', '-y', action='store_true', help='confirm replacement without a prompt; current data is still backed up')
parser.add_argument('--check', action='store_true', help='validate archive layout without changing files or stopping the service')
parser.add_argument('--data-dir', type=Path, help='data-only restore to an existing disposable/offline directory; no service control')
parser.add_argument('--rmd-panel', action='store_true', help='restore into the RMD PANEL install (/opt/rmd-panel, service rmd-panel) instead of the legacy /opt/whiteprivatedns layout; auto-detected when only that install exists')
args = parser.parse_args()
NAMES = ('config.json', 'data.db', 'master.key', 'certs')
MAX_BYTES = 2 * 1024**3
MAX_MEMBERS = 10000


def fail(message):
    raise ValueError(message)


def plain_tree(path):
    if path.is_symlink():
        fail('Links are not allowed in restore destinations.')
    mode = path.stat().st_mode
    if stat.S_ISDIR(mode):
        for child in path.iterdir():
            plain_tree(child)
    elif not stat.S_ISREG(mode):
        fail('Only regular files and directories may be backed up.')


def private_tree(path):
    if path.is_dir():
        path.chmod(0o700)
        for child in path.iterdir():
            private_tree(child)
    else:
        path.chmod(0o600)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_journal(journal, state):
    tmp = journal.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, journal)
    fsync_dir(journal.parent)


def stage_archive(archive, stage):
    if not archive.is_file():
        fail('Backup archive does not exist or is not a file.')
    seen = set()
    entries = []
    total = 0
    with tarfile.open(archive, 'r:gz') as source:
        for member in source:
            if len(entries) >= MAX_MEMBERS:
                fail('Archive has too many members.')
            name = member.name
            if name.startswith('./'):
                name = name[2:]
            name = name.rstrip('/')
            if name in ('', '.') and member.isdir():
                continue
            parts = name.split('/')
            if any(part in ('', '.', '..') for part in parts) or '\\' in name:
                fail('Archive contains an unsafe path.')
            if parts[0] not in NAMES or (len(parts) > 1 and parts[0] != 'certs'):
                fail('Not an uninstall backup: unexpected archive member.')
            if name in seen:
                fail('Archive contains duplicate members.')
            if not (member.isfile() or member.isdir()) or (parts[0] != 'certs' and not member.isfile()):
                fail('Archive links, special files and invalid directories are not supported.')
            if name == 'certs' and not member.isdir():
                fail('certs must be a directory.')
            seen.add(name)
            entries.append((member, name))
            total += member.size
            if member.size < 0 or total > MAX_BYTES:
                fail('Archive exceeds the 2 GiB restore limit.')
        if not {'data.db', 'master.key'}.issubset(seen):
            fail('Backup must contain both data.db and master.key; never restore them separately.')
        # Copy bytes, not archive metadata: owners, links and modes are not trusted.
        for member, name in entries:
            output = stage / name
            if member.isdir():
                output.mkdir(parents=True, exist_ok=True, mode=0o700)
            else:
                output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with source.extractfile(member) as src, output.open('xb') as dst:
                    shutil.copyfileobj(src, dst)
                    dst.flush()
                    os.fsync(dst.fileno())
                if output.stat().st_size != member.size:
                    fail('Archive file is truncated.')
        for name in ('data.db', 'master.key'):
            if not (stage / name).stat().st_size:
                fail('Database and key must not be empty.')
        if (stage / 'config.json').exists():
            with (stage / 'config.json').open() as config:
                if not isinstance(json.load(config), dict):
                    fail('config.json must contain a JSON object.')
    private_tree(stage)


def run():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='whiteprivatedns-restore-check-') as scratch:
        staged = Path(scratch)
        stage_archive(args.archive, staged)
        print('Archive layout validated. This does not verify database integrity or that its key decrypts it.', flush=True)
        if args.check:
            return
        data_only = args.data_dir is not None
        # RMD PANEL installs live in /opt/rmd-panel with service
        # rmd-panel running as the unprivileged rmd-panel user;
        # the legacy layout is /opt/whiteprivatedns. An rmd backup
        # (config.json/data.db/master.key[/certs]) must restore
        # into the layout that actually exists, with ownership
        # the service user can read.
        rmd_target = Path('/opt/rmd-panel')
        legacy_target = Path('/opt/whiteprivatedns')
        use_rmd = args.rmd_panel or (
            not data_only
            and (rmd_target / 'rmd-panel').is_file()
            and not (legacy_target / 'whiteprivatedns').is_file())
        service = 'rmd-panel' if use_rmd else 'whiteprivatedns'
        binary = 'rmd-panel' if use_rmd else 'whiteprivatedns'
        target = Path(os.path.abspath(
            args.data_dir or (rmd_target if use_rmd else legacy_target)))
        if data_only and target in (legacy_target, rmd_target):
            fail('Use the default mode for ' + str(target)
                 + ' so its service is stopped safely.')
        if not data_only and os.geteuid() != 0:
            fail('Run with sudo or as root.')
        if target == Path('/') or not target.is_dir():
            fail('Restore directory must already exist. Install WhitePrivateDns first.')
        for ancestor in (target, *target.parents):
            if ancestor.is_symlink():
                fail('Restore directory and its parents must not be symlinks.')
        journal = target.parent / ("." + target.name + "-restore-journal.json")
        if journal.exists() or journal.is_symlink():
            fail("A previous restore journal exists at " + str(journal)
                 + "; a restore may have been interrupted mid-swap. "
                 "Inspect the journal and the pre-restore backup it names, "
                 "finish or undo that restore by hand, then remove the journal.")
        lock_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            fail('Another restore is already using this directory.')
        for name in NAMES:
            path = target / name
            if path.exists() or path.is_symlink():
                plain_tree(path)
                if (name == 'certs') != path.is_dir():
                    fail('Destination has an unexpected file type.')
        if not data_only:
            if not (target / binary).is_file():
                fail('Install the ' + binary + ' binary before restoring.')
            state = subprocess.check_output(['systemctl', 'show', service, '--property=LoadState', '--value'], text=True).strip()
            if state != 'loaded':
                fail('Install the ' + service + ' systemd service before restoring.')
        print('Target: ' + str(target), flush=True)
        print('Replaces archived data and settings. Missing optional config/certs are left unchanged.', flush=True)
        if data_only:
            print('Data-only mode: no service control. Ensure nothing is using this directory.', flush=True)
        if not args.yes:
            try:
                with open('/dev/tty', 'r+') as tty:
                    tty.write('Type RESTORE to replace current data (a rollback backup will be kept): ')
                    tty.flush()
                    if tty.readline().strip() != 'RESTORE':
                        fail('Cancelled; no destination files changed.')
            except OSError:
                fail('No terminal available. Use --yes only after reviewing the backup and target.')
        # Prepare on the destination filesystem so each replacement is a rename.
        with tempfile.TemporaryDirectory(prefix='.whiteprivatedns-restore-', dir=target.parent) as work:
            work = Path(work)
            incoming = work / 'incoming'
            shutil.copytree(staged, incoming)
            private_tree(incoming)
            if os.geteuid() == 0:
                # Restored files must belong to the service user
                # (the target dir owner), not root: the RMD daemon
                # runs unprivileged and 0600 root-owned data.db /
                # master.key would be unreadable after restore.
                owner = target.stat()
                for path in [incoming, *incoming.rglob('*')]:
                    os.chown(path, owner.st_uid, owner.st_gid)
            original = work / 'original'
            original.mkdir(mode=0o700)
            if not data_only:
                subprocess.run(['systemctl', 'stop', service], check=True)
                state = subprocess.check_output(['systemctl', 'show', service, '--property=ActiveState', '--value'], text=True).strip()
                if state not in ('inactive', 'failed'):
                    fail('Service did not stop; no data was replaced.')
            backup_dir = target.parent if data_only else Path('/root')
            fd, backup = tempfile.mkstemp(prefix='whiteprivatedns-before-restore-', suffix='.tar.gz', dir=backup_dir)
            os.close(fd)
            with tarfile.open(backup, 'w:gz', dereference=False) as out:
                for name in NAMES:
                    if (target / name).exists():
                        out.add(target / name, arcname=name)
            os.chmod(backup, 0o600)
            with open(backup, 'rb') as fh:
                os.fsync(fh.fileno())
            fsync_dir(Path(backup_dir))
            with tarfile.open(backup, 'r:gz') as check:
                for member in check:
                    if member.isfile():
                        with check.extractfile(member) as fh:
                            while fh.read(1024 * 1024):
                                pass
            print('Current state backup: ' + backup, flush=True)
            print('Archive SHA-256: ' + sha256_file(args.archive), flush=True)
            state = {"target": str(target), "archive": str(args.archive),
                     "archive_sha256": sha256_file(args.archive),
                     "pre_restore_backup": backup,
                     "moved": [], "installed": []}
            write_journal(journal, state)
            moved = []
            installed = []
            try:
                for name in NAMES:
                    if not (incoming / name).exists():
                        continue
                    if (target / name).exists():
                        os.replace(target / name, original / name)
                        moved.append(name)
                        state["moved"] = list(moved)
                        write_journal(journal, state)
                    os.replace(incoming / name, target / name)
                    installed.append(name)
                    state["installed"] = list(installed)
                    write_journal(journal, state)
                    fsync_dir(target)
            except BaseException:
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                try:
                    for name in reversed(installed):
                        path = target / name
                        if path.is_dir():
                            shutil.rmtree(path)
                        else:
                            path.unlink()
                    for name in moved:
                        os.replace(original / name, target / name)
                except BaseException:
                    # Keep the journal: rollback itself was interrupted
                    # or incomplete and the next run must not proceed
                    # as if nothing happened.
                    recovery = Path(tempfile.mkdtemp(prefix='whiteprivatedns-restore-recovery-', dir=target.parent))
                    os.replace(original, recovery / 'original')
                    print('Rollback incomplete. Original files retained at: ' + str(recovery), file=sys.stderr)
                    print('Complete pre-restore archive: ' + backup, file=sys.stderr)
                    raise
                journal.unlink(missing_ok=True)
                fsync_dir(journal.parent)
                raise
            journal.unlink(missing_ok=True)
            fsync_dir(journal.parent)
        print('Restore complete. Database and key were both restored; retain backups until the application has been checked.')
        if not data_only:
            print(service + ' is STOPPED. Check restored domains, ports and firewall rules, then run: systemctl start ' + service)
            print('Restored credentials and panel path replace those from the fresh installation.')
        print('Keep the original archive and the pre-restore backup private.')


def interrupted(signum, frame):
    raise KeyboardInterrupt('Interrupted; restore is stopping.')


signal.signal(signal.SIGTERM, interrupted)
try:
    run()
except (Exception, KeyboardInterrupt) as exc:
    print('Restore failed: ' + str(exc), file=sys.stderr)
    print('If service shutdown was reached, the panel service remains stopped. Do not start it until the error is resolved.', file=sys.stderr)
    sys.exit(1)
PY
