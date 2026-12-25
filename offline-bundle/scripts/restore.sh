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
import re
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
parser.add_argument('--rmd-panel', action='store_true', help='restore into the RMD PANEL install (/opt/rmd-panel, service rmd-panel)')
parser.add_argument('--legacy', action='store_true', help='restore into the legacy /opt/whiteprivatedns layout (service whiteprivatedns)')
args = parser.parse_args()
NAMES = ('config.json', 'data.db', 'master.key', 'certs')
# Round 8: an uninstall/rmd backup also carries the SQLite
# sidecars and version.json, and a complete backup carries the
# panel sidecars. They are part of the same atomic swap: leaving
# the fresh install's data.db-wal beside the restored data.db
# would replay another database's WAL into it, and leaving its
# admin-path.txt/.update-state.json/.prev/default-node.desired
# beside restored data points operators and rollback at the
# wrong install. Sidecars/WAL absent from the archive are
# therefore REMOVED (journaled + in the pre-restore backup),
# never left stale; version.json absent keeps the installed
# binary's own file.
EXTRA_NAMES = ('data.db-wal', 'data.db-shm', 'version.json',
               'admin-path.txt', '.update-state.json',
               'default-node.desired', 'tls-mode.desired',
               'tls-mode.current',
               'rmd-panel.prev', 'whiteprivatedns.prev')
ALL_NAMES = NAMES + EXTRA_NAMES
REMOVE_IF_ABSENT = ('data.db-wal', 'data.db-shm', 'admin-path.txt',
                    '.update-state.json', 'default-node.desired',
                    'tls-mode.desired', 'tls-mode.current',
                    'rmd-panel.prev', 'whiteprivatedns.prev')
PREV_NAMES = ('rmd-panel.prev', 'whiteprivatedns.prev')
# Round 13: 2 GiB was below a legitimate uninstall backup
# (data.db + certs + .prev binaries); such a backup could
# never be restored. The disk-space check below still
# bounds the real requirement before anything stops.
MAX_BYTES = 16 * 1024**3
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


def _lexical_join(base_parts, link):
    """Resolve link against base_parts (both archive-relative
    component lists) without touching the filesystem. Returns the
    normalized component list, or None when it escapes the root."""
    parts = list(base_parts)
    for part in link.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(part)
    return parts


def cert_tree(path, root=None):
    """Destination certs/ may hold the daemon's real ACME layout:
    <domain>.current -> <domain>.gen-<id> (directory link) and
    <domain>.crt/.key -> <domain>.current/cert.pem|key.pem.
    Round 10: plain_tree rejected every such link, so a normal
    backup of an install with a certificate could never restore
    over an install that also had one. Links are accepted only
    inside certs/, only relative, and only when their lexical
    resolution stays inside certs/ (a dangling contained link is
    fine: it is being replaced). The walk never follows a
    directory link, so a planted link cannot pull outside files
    into the pre-restore backup."""
    if root is None:
        if path.is_symlink():
            fail('certs must be a real directory, not a link.')
        root = path
    if path.is_symlink():
        link = os.readlink(path)
        if not link or link.startswith('/') or '\\' in link:
            fail('Certificate link in destination is unsafe: '
                 + str(path))
        parent = path.parent.relative_to(root).parts
        resolved = _lexical_join(parent, link)
        if not resolved:
            fail('Certificate link in destination escapes certs/: '
                 + str(path))
        return
    mode = path.stat().st_mode
    if stat.S_ISDIR(mode):
        for child in path.iterdir():
            cert_tree(child, root)
    elif not stat.S_ISREG(mode):
        fail('Only regular files and directories may be backed up.')


def private_tree(path):
    if path.is_symlink():
        # Never chmod through a cert link: its target is inside
        # the tree and is tightened when the walk reaches it.
        return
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


def prev_pin_path(use_rmd, data_only):
    """Root pin for the RMD .prev rollback binary (round 16).
    The helper trusts only this pin, never the service-writable
    .update-state.json; restore swapped .prev without touching
    the pin, so rollback silently refused forever after."""
    override = os.environ.get('RMD_RESTORE_PREV_PIN_FILE')
    if override:
        return Path(override)
    if use_rmd and not data_only:
        return Path('/etc/rmd-panel/rmd-panel.prev.pin')
    return None


def sync_prev_pin(pin, target):
    """Point the pin at the restored .prev (SHA computed from
    the file itself, version from the restored state when it
    is a sane semver), or remove a stale pin when the restore
    brought no .prev."""
    if pin is None:
        return
    prev = target / 'rmd-panel.prev'
    if not prev.is_file() or prev.is_symlink():
        pin.unlink(missing_ok=True)
        if pin.parent.is_dir():
            fsync_dir(pin.parent)
        return
    version = ''
    state_path = target / '.update-state.json'
    try:
        with state_path.open() as fh:
            state = json.load(fh)
        candidate = str(state.get('previous_version') or '')
        if re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+'
                        r'(-[A-Za-z0-9][A-Za-z0-9.-]*)?', candidate):
            version = candidate
    except (OSError, ValueError):
        version = ''
    pin.parent.mkdir(parents=True, exist_ok=True)
    tmp = pin.with_name(pin.name + '.new')
    with open(tmp, 'w', encoding='utf-8') as fh:
        fh.write('%s %s\n' % (sha256_file(prev), version))
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    if os.geteuid() == 0:
        os.chown(tmp, 0, 0)
    os.replace(tmp, pin)
    fsync_dir(pin.parent)


def restore_prev_pin(pin, saved):
    """Undo a pin sync after a swap rollback: saved is the old
    pin content, or None when no pin existed before."""
    if pin is None:
        return
    if saved is None:
        pin.unlink(missing_ok=True)
    else:
        pin.parent.mkdir(parents=True, exist_ok=True)
        tmp = pin.with_name(pin.name + '.new')
        with open(tmp, 'w', encoding='utf-8') as fh:
            fh.write(saved)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        if os.geteuid() == 0:
            os.chown(tmp, 0, 0)
        os.replace(tmp, pin)
    if pin.parent.is_dir():
        fsync_dir(pin.parent)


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
            if parts[0] not in ALL_NAMES or (len(parts) > 1 and parts[0] != 'certs'):
                fail('Not an uninstall backup: unexpected archive member.')
            if name in seen:
                fail('Archive contains duplicate members.')
            if member.issym() and parts[0] == 'certs' and len(parts) > 1:
                # Versioned cert pairs store canonical paths as
                # symlinks through a .current generation link:
                # <domain>.current -> <domain>.gen-<id> and
                # <domain>.crt -> <domain>.current/cert.pem.
                # Round 10: that real structure is restored as
                # links (materializing .current as a copied
                # directory broke the daemon's atomic pair swap
                # and the size accounting rejected the directory
                # link outright). Accept only relative links
                # whose lexical resolution stays inside certs/;
                # full chain resolution happens below, before
                # anything is extracted.
                link = member.linkname
                if not link or link.startswith('/') or '\\' in link:
                    fail('Archive contains an unsafe certificate link.')
                resolved = _lexical_join(parts[1:-1], link)
                if not resolved:
                    fail('Archive contains a certificate link '
                         'escaping certs/.')
            elif not (member.isfile() or member.isdir()) or (parts[0] != 'certs' and not member.isfile()):
                fail('Archive links, special files and invalid directories are not supported.')
            if name == 'certs' and not member.isdir():
                fail('certs must be a directory.')
            seen.add(name)
            entries.append((member, name))
            total += member.size
            if member.size < 0 or total > MAX_BYTES:
                fail('Archive exceeds the 16 GiB restore limit.')
        if not {'data.db', 'master.key'}.issubset(seen):
            fail('Backup must contain both data.db and master.key; never restore them separately.')
        # Resolve every cert link chain against the entry table
        # BEFORE extracting anything (round 9 cap, round 10
        # structure): a link is ~0 bytes in the archive, so the
        # 2 GiB cap must also cover what each file link points
        # at -- thousands of links to one large cert must not
        # bypass it. Directory links (.current -> .gen-<id>)
        # resolve to a directory entry; file links through them
        # (.crt -> .current/cert.pem) resolve through the
        # directory link to the generation file. Resolution is
        # component-wise, exactly like the filesystem: a link
        # prefix is substituted and walking continues, loops and
        # escapes fail, and no entry may live UNDER a link
        # (extraction would write through it).
        entry_kinds = {}
        for member, name in entries:
            entry_kinds[name] = ('link' if member.issym() else
                                 'dir' if member.isdir() else 'file')
        regular_sizes = {name: member.size for member, name in entries
                         if member.isfile()}
        link_targets = {name: member.linkname for member, name in entries
                        if member.issym()}
        for name in entry_kinds:
            parts = name.split('/')
            for i in range(1, len(parts)):
                if entry_kinds.get('/'.join(parts[:i])) == 'link':
                    fail('Archive entry lives under a certificate '
                         'link: ' + name)

        def resolve_entry(name):
            parts = name.split('/')
            for _ in range(40):
                hit = None
                for i in range(1, len(parts) + 1):
                    prefix = '/'.join(parts[:i])
                    if prefix in link_targets:
                        hit = (i, prefix)
                        break
                if hit is None:
                    return '/'.join(parts)
                i, prefix = hit
                parent = prefix.split('/')[:-1]
                target = _lexical_join(parent, link_targets[prefix])
                if not target or target[0] != 'certs':
                    fail('Certificate link escapes certs/: ' + prefix)
                parts = target + parts[i:]
            fail('Certificate link loop in archive: ' + name)

        materialized = total
        for name in link_targets:
            final = resolve_entry(name)
            kind = entry_kinds.get(final)
            if kind is None:
                fail('Certificate link target is missing from '
                     'the archive: ' + name)
            if kind == 'file':
                materialized += regular_sizes[final]
                if materialized > MAX_BYTES:
                    fail('Archive exceeds the 16 GiB restore limit '
                         'once certificate links are followed.')
        # Copy bytes, not archive metadata: owners and modes are
        # not trusted. Validated cert links are recreated as
        # links so the restored pair keeps its atomic-swap
        # structure.
        links = []
        for member, name in entries:
            output = stage / name
            if member.issym():
                links.append((member, name))
                continue
            if member.isdir():
                output.mkdir(parents=True, exist_ok=True, mode=0o700)
            else:
                output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with source.extractfile(member) as src, output.open('xb') as dst:
                    remaining = member.size
                    while remaining > 0:
                        chunk = src.read(min(1024 * 1024, remaining))
                        if not chunk:
                            break
                        dst.write(chunk)
                        remaining -= len(chunk)
                    if src.read(1):
                        fail('Archive file is larger than declared.')
                    dst.flush()
                    os.fsync(dst.fileno())
                if output.stat().st_size != member.size:
                    fail('Archive file is truncated.')
        for member, name in links:
            output = stage / name
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if output.exists() or output.is_symlink():
                fail('Archive contains duplicate members.')
            os.symlink(member.linkname, output)
        for name in ('data.db', 'master.key'):
            if not (stage / name).stat().st_size:
                fail('Database and key must not be empty.')
        if (stage / 'config.json').exists():
            with (stage / 'config.json').open() as config:
                if not isinstance(json.load(config), dict):
                    fail('config.json must contain a JSON object.')
        # Validate every extra before anything is touched: a
        # torn WAL, a non-JSON version/state file or a fake
        # .prev must fail --check, not the swap.
        wal = stage / 'data.db-wal'
        if wal.exists() and wal.stat().st_size:
            with wal.open('rb') as fh:
                if fh.read(4) not in (b'\x37\x7f\x06\x82',
                                      b'\x37\x7f\x06\x83'):
                    fail('data.db-wal is not a SQLite WAL file.')
        if (stage / 'version.json').exists():
            with (stage / 'version.json').open() as fh:
                meta = json.load(fh)
            if not isinstance(meta, dict) or not re.fullmatch(
                    r'[0-9]+\.[0-9]+\.[0-9]+',
                    str(meta.get('version') or '')):
                fail('version.json must be a JSON object with a '
                     'semver version.')
        if (stage / 'admin-path.txt').exists():
            admin = (stage / 'admin-path.txt').read_text(
                encoding='utf-8', errors='strict').strip()
            if not re.fullmatch(r'[0-9a-f]{16}', admin):
                fail('admin-path.txt must contain one 16-hex admin path.')
        for marker_name in ('tls-mode.desired', 'tls-mode.current'):
            if (stage / marker_name).exists():
                # Round 14/15: the pending domain/IP/none
                # instruction and the database-state mirror
                # are part of the restored set. A malformed
                # marker fails --check; a valid one is
                # installed with the set, and its ABSENCE
                # removes a stale marker/mirror from the
                # current install (REMOVE_IF_ABSENT) so it
                # cannot change or misdescribe the restored
                # panel's domain out of nowhere.
                marker = (stage / marker_name).read_text(
                    encoding='utf-8', errors='strict').strip()
                if marker not in ('ip', 'none') and not re.fullmatch(
                        r'domain:[a-z0-9]([a-z0-9.-]*[a-z0-9])?',
                        marker):
                    fail(marker_name + ' must contain ip, none or '
                         'domain:<domain>.')
                if marker.startswith('domain:') and \
                        '.' not in marker[len('domain:'):]:
                    fail(marker_name + ' domain must contain a dot.')
        if (stage / 'default-node.desired').exists():
            desired = (stage / 'default-node.desired').read_text(
                encoding='utf-8', errors='strict').strip()
            if desired not in ('on', 'off'):
                fail('default-node.desired must contain on or off.')
        state_file = stage / '.update-state.json'
        prevs = [name for name in PREV_NAMES if (stage / name).exists()]
        if len(prevs) > 1:
            fail('Backup contains both panel and legacy .prev binaries.')
        for name in prevs:
            with (stage / name).open('rb') as fh:
                if fh.read(4) != b'\x7fELF':
                    fail(name + ' is not an ELF binary.')
            if not (stage / name).stat().st_size:
                fail(name + ' must not be empty.')
        if state_file.exists():
            with state_file.open() as fh:
                update_state = json.load(fh)
            if not isinstance(update_state, dict):
                fail('.update-state.json must contain a JSON object.')
            want = str(update_state.get('previous_sha256') or '')
            if want and not re.fullmatch(r'[0-9a-f]{64}', want):
                fail('.update-state.json previous_sha256 is malformed.')
            if want:
                # State and .prev are one rollback pair: a state
                # pinning a checksum whose binary is absent (or
                # different) would make rollback refuse or, worse,
                # verify the wrong binary after restore.
                if not prevs:
                    fail('.update-state.json pins a .prev checksum '
                         'but the backup has no .prev binary.')
                if sha256_file(stage / prevs[0]) != want:
                    fail('.prev binary does not match '
                         '.update-state.json previous_sha256.')
    private_tree(stage)


def archive_header_bytes(archive):
    """Uncompressed size from tar headers only (round 15):
    the scratch-space check must happen BEFORE extraction,
    not after /tmp (often a small tmpfs) is already full."""
    if not archive.is_file():
        fail('Backup archive does not exist or is not a file.')
    total = 0
    count = 0
    try:
        with tarfile.open(archive, 'r:gz') as source:
            for member in source:
                count += 1
                if count > MAX_MEMBERS:
                    fail('Archive has too many members.')
                if member.isfile():
                    if member.size < 0:
                        fail('Archive member has a negative size.')
                    total += member.size
                    if total > MAX_BYTES:
                        fail('Archive exceeds the 16 GiB restore limit.')
    except (tarfile.TarError, EOFError, OSError) as exc:
        fail('Backup archive cannot be read: ' + str(exc))
    return total


def choose_scratch_parent(total_bytes):
    """Where the archive is staged. A real restore stages
    beside the destination (the /opt filesystem, or the
    data-only target's parent) instead of /tmp, so a small
    tmpfs cannot fill mid-extraction; --check stages in the
    system temp dir. Either way free space is proven BEFORE
    extracting a single byte."""
    margin = 16 * 1024 * 1024
    need = total_bytes + margin
    candidates = []
    if not args.check:
        if args.data_dir is not None:
            candidates.append(Path(os.path.abspath(args.data_dir)).parent)
        else:
            candidates.append(Path('/opt'))
    for candidate in candidates:
        if candidate.is_dir() and os.access(candidate, os.W_OK | os.X_OK):
            free = shutil.disk_usage(candidate).free
            if free < need:
                fail('Not enough free space to stage the restore on '
                     + str(candidate) + ': need about ' + str(need)
                     + ' bytes, have ' + str(free)
                     + '; nothing was extracted, stopped or changed.')
            return candidate
    temp_root = Path(tempfile.gettempdir())
    free = shutil.disk_usage(temp_root).free
    if free < need:
        fail('Not enough free space to stage the restore in '
             + str(temp_root) + ': need about ' + str(need)
             + ' bytes, have ' + str(free)
             + '; nothing was extracted, stopped or changed. '
             'Free space there or set TMPDIR to a larger filesystem.')
    return None


def run():
    os.umask(0o077)
    scratch_parent = choose_scratch_parent(
        archive_header_bytes(args.archive))
    with tempfile.TemporaryDirectory(
            prefix='.whiteprivatedns-restore-stage-',
            dir=scratch_parent) as scratch:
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
        if args.rmd_panel and args.legacy:
            fail('Pass only one of --rmd-panel and --legacy.')
        rmd_exists = (rmd_target / 'rmd-panel').is_file()
        legacy_exists = (legacy_target / 'whiteprivatedns').is_file()
        if not data_only and rmd_exists and legacy_exists \
                and not (args.rmd_panel or args.legacy):
            # Both layouts installed: auto-detection picked the
            # legacy one and restored panel data into the wrong
            # install. The destination must be explicit.
            fail('Both /opt/rmd-panel and /opt/whiteprivatedns exist; '
                 'pass --rmd-panel or --legacy to choose the restore '
                 'destination explicitly. Nothing was changed.')
        use_rmd = args.rmd_panel or (
            not data_only and rmd_exists and not legacy_exists)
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
        # Journal recovery runs AFTER the locks below (round
        # 16): recovering (unmask/restart/delete) without the
        # install lock could fight a live operation.
        # Lock the destination directory itself first (the
        # pre-round-7 restore lock): a directory another restore
        # or operator process has flocked must not be restored
        # into, in every mode (legacy, RMD and data-only).
        dir_lock_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(dir_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(dir_lock_fd)
            fail('Another restore is already using this directory.')
        # Then the shared per-install lock with installer/helper/
        # CLI/update/uninstall for this layout, so a restore
        # cannot interleave with an update on the same install.
        # Data-only restores lock beside the target directory.
        # Both locks are non-blocking and held until this process
        # exits, so taking them in this fixed order cannot
        # deadlock against an operation holding only one of them.
        if data_only:
            lock_path = target.parent / ('.' + target.name + '-install.lock')
        elif use_rmd:
            lock_path = Path('/run/lock/rmd-panel-install.lock')
        else:
            lock_path = Path('/run/lock/whiteprivatedns-install.lock')
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        if lock_path.is_symlink():
            fail('Install lock path is a symlink; refusing to use it.')
        # O_NOFOLLOW + fstat (round 15): the predictable lock
        # path in /run/lock must not be a planted symlink, FIFO
        # or foreign-owned file; check-then-open alone raced a
        # swap between the two.
        try:
            lock_fd = os.open(lock_path,
                              os.O_CREAT | os.O_RDWR
                              | getattr(os, 'O_NOFOLLOW', 0), 0o644)
        except OSError as exc:
            fail('Install lock cannot be opened safely: ' + str(exc))
        lock_stat = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_stat.st_mode):
            os.close(lock_fd)
            fail('Install lock is not a regular file; refusing to use it.')
        if lock_stat.st_uid not in (0, os.geteuid()):
            os.close(lock_fd)
            fail('Install lock is owned by uid %d; refusing to use it.'
                 % lock_stat.st_uid)
        if lock_stat.st_mode & 0o022:
            if lock_stat.st_uid == os.geteuid():
                os.fchmod(lock_fd, 0o644)
            else:
                os.close(lock_fd)
                fail('Install lock is group/other-writable; '
                     'refusing to use it.')
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            os.close(dir_lock_fd)
            fail('Another install/update/restore operation is already '
                 'running for this install; nothing was changed.')
        if journal.exists() or journal.is_symlink():
            # Round 16: the journal is written BEFORE mask/stop/
            # backup, so a power cut in that window no longer
            # leaves a masked/stopped service with no record.
            # A pre-swap journal (nothing moved/installed) is
            # recovered automatically here, under the locks:
            # incomplete backup removed, mask state restored,
            # service restarted if it was running. A swap-phase
            # or unreadable journal still needs a human.
            recovered = False
            try:
                with journal.open() as fh:
                    old_state = json.load(fh)
            except (OSError, ValueError):
                old_state = None
            if isinstance(old_state, dict) \
                    and old_state.get('phase') in \
                        ('preparing', 'masked', 'backup') \
                    and not old_state.get('moved') \
                    and not old_state.get('installed'):
                old_backup = str(old_state.get('pre_restore_backup')
                                 or '')
                if old_backup and not old_state.get('backup_complete'):
                    backup_path = Path(old_backup)
                    if backup_path.name.startswith(
                            'whiteprivatedns-before-restore-') \
                            and backup_path.parent in \
                                (Path('/root'), target.parent):
                        backup_path.unlink(missing_ok=True)
                if not data_only:
                    old_prev_mask = str(old_state.get('prev_mask')
                                        or '')
                    old_was_active = bool(old_state.get('was_active'))
                    if old_prev_mask != 'masked':
                        subprocess.run(
                            ['systemctl', 'unmask', service],
                            check=False)
                    if old_was_active:
                        if old_prev_mask == 'masked':
                            subprocess.run(
                                ['systemctl', 'unmask', service],
                                check=False)
                        subprocess.run(
                            ['systemctl', 'start', service],
                            check=False)
                        if old_prev_mask:
                            remask = ['systemctl', 'mask']
                            if old_prev_mask == 'masked-runtime':
                                remask.append('--runtime')
                            remask.append(service)
                            subprocess.run(remask, check=False)
                    elif old_prev_mask == 'masked-runtime':
                        subprocess.run(
                            ['systemctl', 'mask', '--runtime',
                             service], check=False)
                journal.unlink(missing_ok=True)
                fsync_dir(journal.parent)
                recovered = True
                print('Recovered an interrupted pre-swap restore: '
                      'incomplete backup removed, service state '
                      'restored, journal cleared.', flush=True)
            if not recovered:
                fail("A previous restore journal exists at "
                     + str(journal)
                     + "; a restore may have been interrupted "
                     "mid-swap. Inspect the journal and the "
                     "pre-restore backup it names, finish or "
                     "undo that restore by hand, then remove "
                     "the journal.")
        # Stale restore work dirs from a power cut (round 17):
        # under the install lock no live restore owns them.
        # Recovery dirs hold original files and are reported,
        # never swept.
        for stale in target.parent.glob('.whiteprivatedns-restore-*'):
            if stale.name.startswith(
                    '.whiteprivatedns-restore-stage-'):
                continue
            if stale.is_symlink():
                stale.unlink(missing_ok=True)
            elif stale.is_dir():
                shutil.rmtree(stale, ignore_errors=True)
        for recovery_dir in target.parent.glob(
                'whiteprivatedns-restore-recovery-*'):
            print('WARNING: restore recovery files retained at '
                  + str(recovery_dir)
                  + '; inspect and remove them manually once the '
                  'panel is verified.', file=sys.stderr)
        for name in ALL_NAMES:
            path = target / name
            if path.exists() or path.is_symlink():
                if name in ('tls-mode.desired', 'tls-mode.current') \
                        and path.is_symlink():
                    # A planted marker link is journaled away
                    # as a link by the swap below, never
                    # followed or backed up through.
                    continue
                # certs/ carries the daemon's .current/.crt/.key
                # links (round 10); everything else stays plain.
                if name == 'certs':
                    cert_tree(path)
                else:
                    plain_tree(path)
                if (name == 'certs') != (path.is_dir()
                                         and not path.is_symlink()):
                    fail('Destination has an unexpected file type.')
        if not data_only:
            # A .prev for the other layout is not this install's
            # rollback binary; restoring it would plant a stale,
            # unverifiable binary beside this service.
            wrong_prev = ('whiteprivatedns.prev' if use_rmd
                          else 'rmd-panel.prev')
            if (staged / wrong_prev).exists():
                fail('Backup .prev binary (' + wrong_prev + ') does '
                     'not match the restore layout; nothing changed.')
        if not data_only:
            if not (target / binary).is_file():
                fail('Install the ' + binary + ' binary before restoring.')
            state = subprocess.check_output(['systemctl', 'show', service, '--property=LoadState', '--value'], text=True).strip()
            if state != 'loaded':
                fail('Install the ' + service + ' systemd service before restoring.')
        print('Target: ' + str(target), flush=True)
        print('Replaces archived data and settings. Missing optional config/certs are left unchanged; stale WAL/sidecars absent from the archive are removed.', flush=True)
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
        # Disk space BEFORE stopping (and before staging copies):
        # the pre-restore backup (current set, uncompressed
        # estimate) plus the incoming copy must fit, or the
        # service stays up and nothing changes. A full disk
        # discovered after the stop used to leave the panel down.
        def tree_bytes(root):
            # Walk without following links: a .current directory
            # link must not double-count (or pull in) its
            # generation, and rglob on older Pythons follows it.
            total = 0
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames
                               if not os.path.islink(
                                   os.path.join(dirpath, d))]
                for filename in filenames:
                    path = Path(dirpath) / filename
                    if not path.is_symlink():
                        total += path.stat().st_size
            if root.is_file() and not root.is_symlink():
                total += root.stat().st_size
            return total
        backup_dest = target.parent if data_only else Path('/root')
        current_bytes = sum(tree_bytes(target / name)
                            for name in ALL_NAMES
                            if (target / name).exists())
        incoming_bytes = tree_bytes(staged)
        margin = 16 * 1024 * 1024
        # Round 9: when both destinations share one filesystem
        # (the usual /opt + /root case, and always in data-only
        # mode) the needs SUM; checking each against the same
        # free space separately passed with half the room.
        needs = {}
        for dest, needed in ((target.parent, incoming_bytes),
                             (backup_dest, current_bytes)):
            dev = os.stat(dest).st_dev
            entry = needs.setdefault(dev, [dest, 0])
            entry[1] += needed
        for dest, needed in needs.values():
            needed += margin
            free = shutil.disk_usage(dest).free
            if free < needed:
                fail('Not enough free disk space on ' + str(dest)
                     + ': need about ' + str(needed) + ' bytes, have '
                     + str(free) + '; service was not stopped and '
                     'nothing was changed.')
        # Prepare on the destination filesystem so each replacement is a rename.
        with tempfile.TemporaryDirectory(prefix='.whiteprivatedns-restore-', dir=target.parent) as work:
            work = Path(work)
            incoming = work / 'incoming'
            # symlinks=True: the cert .current/.crt/.key links
            # are part of the restored structure, not copies.
            shutil.copytree(staged, incoming, symlinks=True)
            private_tree(incoming)
            if os.geteuid() == 0:
                # Restored files must belong to the service user
                # (the target dir owner), not root: the RMD daemon
                # runs unprivileged and 0600 root-owned data.db /
                # master.key would be unreadable after restore.
                owner = target.stat()
                for dirpath, dirnames, filenames in os.walk(incoming):
                    os.chown(dirpath, owner.st_uid, owner.st_gid)
                    for entry in dirnames + filenames:
                        path = Path(dirpath) / entry
                        # lchown: never chown through a cert link
                        # (its in-tree target is visited itself).
                        os.lchown(path, owner.st_uid, owner.st_gid)
            original = work / 'original'
            original.mkdir(mode=0o700)
            for name in PREV_NAMES:
                if (incoming / name).exists():
                    (incoming / name).chmod(0o755)
            backup_dir = target.parent if data_only else Path('/root')
            was_active = False
            stopped = False
            masked = False
            prev_mask = ''
            mask_warning = ''
            backup = ''
            backup_complete = False
            rollback_incomplete = False
            pin = prev_pin_path(use_rmd, data_only)
            saved_pin = None
            if pin is not None and pin.is_file() \
                    and not pin.is_symlink():
                saved_pin = pin.read_text(encoding='utf-8',
                                          errors='replace')

            def restore_mask_state():
                """Return the service to its pre-restore mask
                state (round 15). Returns '' on success or an
                honest warning with the exact manual command;
                the old code unmasked unconditionally and hid
                failures, silently dropping an operator's
                pre-existing mask."""
                nonlocal masked
                if not masked:
                    return ''
                if prev_mask == 'masked':
                    masked = False
                    return ''
                result = subprocess.run(
                    ['systemctl', 'unmask', service],
                    capture_output=True, text=True)
                if result.returncode != 0:
                    return (service + ' could not be unmasked; it '
                            'remains masked and will not start. '
                            'Run: systemctl unmask ' + service)
                masked = False
                if prev_mask == 'masked-runtime':
                    result = subprocess.run(
                        ['systemctl', 'mask', '--runtime', service],
                        capture_output=True, text=True)
                    if result.returncode != 0:
                        return (service + ' was unmasked but its '
                                'previous runtime mask could not '
                                'be restored. Run: systemctl mask '
                                '--runtime ' + service)
                return ''
            if not data_only:
                was_active = subprocess.run(
                    ['systemctl', 'is-active', '--quiet', service]
                ).returncode == 0
            state = {"target": str(target),
                     "archive": str(args.archive),
                     "archive_sha256": sha256_file(args.archive),
                     "pre_restore_backup": "",
                     "backup_complete": False,
                     "phase": "preparing",
                     "service": service if not data_only else "",
                     "was_active": was_active,
                     "prev_mask": "",
                     "prev_pin_existed": saved_pin is not None,
                     "moved": [], "installed": [], "removed": []}
            try:
                # Journal BEFORE mask/stop/backup (round 16): a
                # power cut anywhere after this point leaves a
                # record the next restore can recover from.
                write_journal(journal, state)
                if not data_only:
                    # Round 13: persistently mask BEFORE the
                    # swap. A reboot mid-restore used to boot
                    # the service on half-moved data; a mask
                    # survives reboot (unlike --runtime) and
                    # is lifted only after the journal is
                    # gone (success or completed rollback).
                    # The enable symlink is untouched by mask,
                    # so unmask restores the boot behaviour.
                    # Record any PRE-EXISTING mask first
                    # (round 15) so the end of the restore
                    # returns to it instead of dropping it.
                    query = subprocess.run(
                        ['systemctl', 'show', service,
                         '--property=UnitFileState', '--value'],
                        capture_output=True, text=True)
                    if query.returncode == 0:
                        state_value = query.stdout.strip()
                        if state_value in ('masked', 'masked-runtime'):
                            prev_mask = state_value
                    else:
                        print('WARNING: could not read the current '
                              'mask state of ' + service
                              + '; it will be unmasked after the '
                              'restore.', file=sys.stderr)
                    state["was_active"] = was_active
                    state["prev_mask"] = prev_mask
                    write_journal(journal, state)
                    subprocess.run(['systemctl', 'mask', service],
                                   check=True)
                    masked = True
                    state["phase"] = "masked"
                    write_journal(journal, state)
                    subprocess.run(['systemctl', 'stop', service],
                                   check=True)
                    stopped = True
                    active_state = subprocess.check_output(['systemctl', 'show', service, '--property=ActiveState', '--value'], text=True).strip()
                    if active_state not in ('inactive', 'failed'):
                        fail('Service did not stop; no data was replaced.')
                state["phase"] = "backup"
                write_journal(journal, state)
                fd, backup = tempfile.mkstemp(prefix='whiteprivatedns-before-restore-', suffix='.tar.gz', dir=backup_dir)
                os.close(fd)
                state["pre_restore_backup"] = backup
                write_journal(journal, state)
                with tarfile.open(backup, 'w:gz', dereference=False) as out:
                    for name in ALL_NAMES:
                        # A symlinked marker is not real state
                        # and is never archived (restore would
                        # refuse the link member later).
                        if (target / name).exists() and \
                                not (target / name).is_symlink():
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
                backup_complete = True
                state["backup_complete"] = True
                state["phase"] = "swap"
                write_journal(journal, state)
                print('Current state backup: ' + backup, flush=True)
                print('Archive SHA-256: ' + sha256_file(args.archive), flush=True)
                moved = []
                installed = []
                removed = []
                try:
                    for name in ALL_NAMES:
                        if not (incoming / name).exists():
                            if name in REMOVE_IF_ABSENT and \
                                    ((target / name).exists()
                                     or (target / name).is_symlink()):
                                # Stale WAL/sidecar of the fresh
                                # install: journaled removal in
                                # the same swap (pre-restore
                                # backup above holds it).
                                os.replace(target / name,
                                           original / name)
                                moved.append(name)
                                removed.append(name)
                                state["moved"] = list(moved)
                                state["removed"] = list(removed)
                                write_journal(journal, state)
                                fsync_dir(target)
                            continue
                        if (target / name).exists() \
                                or (target / name).is_symlink():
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
                        rollback_incomplete = True
                        # Keep the journal: rollback itself was interrupted
                        # or incomplete and the next run must not proceed
                        # as if nothing happened.
                        recovery = Path(tempfile.mkdtemp(prefix='whiteprivatedns-restore-recovery-', dir=target.parent))
                        os.replace(original, recovery / 'original')
                        print('Rollback incomplete. Original files retained at: ' + str(recovery), file=sys.stderr)
                        print('Complete pre-restore archive: ' + backup, file=sys.stderr)
                        raise
                    restore_prev_pin(pin, saved_pin)
                    journal.unlink(missing_ok=True)
                    fsync_dir(journal.parent)
                    raise
                # Pin sync BEFORE the journal goes (round 16):
                # a crash between swap and pin sync is still
                # journaled, and rollback restores the old pin.
                sync_prev_pin(pin, target)
                journal.unlink(missing_ok=True)
                fsync_dir(journal.parent)
                mask_warning = restore_mask_state()
                if mask_warning:
                    print('WARNING: ' + mask_warning, file=sys.stderr)
            except BaseException:
                # Pre-swap failure (stop/backup/journal) or a swap
                # failure whose rollback completed: the previous
                # install is intact, so a service that was running
                # is restarted automatically instead of being left
                # down. If rollback was incomplete the journal
                # still exists and the service stays stopped.
                # An incomplete pre-restore backup is removed so
                # it is never mistaken for a complete copy
                # (round 16).
                if backup and not backup_complete:
                    Path(backup).unlink(missing_ok=True)
                if not rollback_incomplete and journal.exists():
                    journal.unlink(missing_ok=True)
                    fsync_dir(journal.parent)
                if masked and not journal.exists():
                    if prev_mask and was_active:
                        # It was running despite the mask:
                        # unmask, restart below, then the
                        # operator's mask goes back on.
                        subprocess.run(['systemctl', 'unmask', service],
                                       check=False)
                        masked = False
                    else:
                        mask_warning = restore_mask_state()
                        if mask_warning:
                            print('WARNING: ' + mask_warning,
                                  file=sys.stderr)
                if stopped and was_active and not journal.exists():
                    if subprocess.run(['systemctl', 'start', service]).returncode == 0:
                        print(service + ' was restarted; the previous '
                              'install is running again.', flush=True)
                    else:
                        print('WARNING: ' + service + ' could not be '
                              'restarted automatically; check: '
                              'systemctl status ' + service,
                              file=sys.stderr)
                    if prev_mask:
                        remask = ['systemctl', 'mask']
                        if prev_mask == 'masked-runtime':
                            remask.append('--runtime')
                        remask.append(service)
                        if subprocess.run(remask).returncode != 0:
                            print('WARNING: the previous mask of '
                                  + service + ' could not be '
                                  'restored. Run: '
                                  + ' '.join(remask),
                                  file=sys.stderr)
                raise

        print('Restore complete. Database and key were both restored; retain backups until the application has been checked.')
        if mask_warning:
            print('WARNING: the data was restored, but ' + mask_warning)
        if not data_only and prev_mask and not mask_warning:
            print(service + ' is STOPPED and remains masked, as it '
                  'was before the restore. Check restored domains, '
                  'ports and firewall rules, then run: systemctl '
                  'unmask ' + service + ' && systemctl start ' + service)
        elif not data_only:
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
    print('If the swap could not be rolled back, the panel service remains stopped and the restore journal was kept; otherwise a previously running service was restarted.', file=sys.stderr)
    sys.exit(1)
PY
