"""Take online SQLite snapshots and restore them only to a new directory."""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import zlib

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
SNAPSHOT = re.compile(r"sb-easy-\d{8}-\d{6}-\d{6}Z\.db\.gz")
BUFFER = 1024 * 1024
STAMP = "sb-easy-%Y%m%d-%H%M%S-%fZ.db.gz"
ERRORS = (ValueError, OSError, sqlite3.Error, EOFError, zlib.error)


def positive(name, default):
    value = int(os.environ.get(name, default))
    if value < 1:
        raise ValueError(f"{name} must be positive")
    return value


def checksum_path(archive):
    return archive.with_suffix(".gz.sha256")


def digest(stream):
    sha = hashlib.sha256()
    for chunk in iter(lambda: stream.read(BUFFER), b""):
        sha.update(chunk)
    return sha.hexdigest()


def inspect_database(snapshot):
    # Only open our isolated copy. Immutable mode cannot ignore any pending
    # transactions because SQLite's online backup already included the WAL.
    with closing(sqlite3.connect(snapshot.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
            raise ValueError("SQLite integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("SQLite foreign key check failed")
        # The C server checks each applied SQL migration by version and SHA-384.
        applied = db.execute("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version").fetchall()
        expected = sorted((int(p.name.split('_')[0]), 1, hashlib.sha384(p.read_bytes()).digest())
                          for p in MIGRATIONS.glob("[0-9]*_*.sql"))
        if not applied or applied != expected[:len(applied)]:
            raise ValueError("Database migrations missing or incompatible with this checkout")
        if not db.execute("SELECT 1 FROM config_profiles WHERE id='default'").fetchone():
            raise ValueError("Missing shared default configuration")
        version = applied[-1][0]
        return {
            "schema_version": version,
            "hosts": db.execute("SELECT COUNT(*) FROM hosts").fetchone()[0],
            "profiles": db.execute("SELECT COUNT(*) FROM config_profiles").fetchone()[0],
            "device_settings": db.execute("SELECT COUNT(*) FROM device_config_sync").fetchone()[0]
                               if version >= 20 else None,
        }


def unpack(archive, expected, snapshot):
    if archive.is_symlink() or not archive.is_file():
        raise ValueError("Select a regular .db.gz archive")
    if expected is None:
        sidecar = checksum_path(archive)
        if sidecar.is_symlink() or not sidecar.is_file() or sidecar.stat().st_size > 4096:
            raise ValueError("Missing or invalid .sha256 sidecar. Supply a trusted --sha256 for legacy archives")
        expected = sidecar.read_text().split(" ", 1)[0].strip()
    limit = positive("SB_EASY_BACKUP_MAX_BYTES", 8 * 1024**3)
    with archive.open("rb") as source:
        if not re.fullmatch("[0-9a-f]{64}", expected) or digest(source) != expected:
            raise ValueError("Archive SHA-256 mismatch")
        source.seek(0)
        with gzip.GzipFile(fileobj=source, mode="rb") as data, snapshot.open("xb") as output:
            while chunk := data.read(BUFFER):
                if output.tell() + len(chunk) > limit:
                    raise ValueError("Uncompressed database exceeds SB_EASY_BACKUP_MAX_BYTES")
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
    return {"archive": str(archive), "sha256": expected, "bytes": snapshot.stat().st_size,
            **inspect_database(snapshot)}


def snapshots(directory):
    # Old .db.gz files, operator copies, partial writes and symlinks are not
    # managed by this retention policy.
    return sorted((p for p in directory.iterdir() if SNAPSHOT.fullmatch(p.name)
                   and p.is_file() and not p.is_symlink() and checksum_path(p).is_file()
                   and not checksum_path(p).is_symlink()), reverse=True)


def created(archive):
    return datetime.strptime(archive.name, STAMP).replace(tzinfo=timezone.utc)


def at_or_before(directory, timestamp):
    target = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if target.tzinfo is None:
        raise ValueError("Specify a timezone, e.g. 2026-01-15T03:30:00Z")
    for archive in snapshots(directory):
        if created(archive) <= target:
            return archive
    raise ValueError("No complete snapshot at or before that time")


def daily_deadline(now, clock):
    due = now.replace(hour=clock.hour, minute=clock.minute, second=0, microsecond=0)
    return due if due <= now else due - timedelta(days=1)


@contextmanager
def locked_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def create(source, directory, due=None):
    keep = positive("SB_EASY_BACKUP_KEEP", 14)
    if not source.is_file() or source.is_symlink():
        raise ValueError("No regular database file at SB_EASY_DB")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_mode & 0o022:
        raise ValueError("Backup directory must be private and not a symlink")
    with locked_directory(directory) as lock:
        now = datetime.now(timezone.utc)
        if due is not None:
            retained = snapshots(directory)
            if retained and created(retained[0]) > now:
                raise ValueError("Future archive timestamp. Check system clock")
            if retained and created(retained[0]) >= due:
                return {"action": "already_saved", "archive": str(retained[0])}
        with tempfile.TemporaryDirectory(dir=directory) as work:
            snapshot = Path(work) / "snapshot.db"
            archive = Path(work) / now.strftime(STAMP)
            deadline = time.monotonic() + 300

            def progress(_status, _remaining, _total):
                if time.monotonic() > deadline:
                    raise TimeoutError("SQLite backup timed out")

            with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as live, \
                    closing(sqlite3.connect(snapshot)) as copy:
                live.backup(copy, pages=256, progress=progress)
            with snapshot.open("rb") as db, gzip.open(archive, "xb", compresslevel=6) as output:
                shutil.copyfileobj(db, output, BUFFER)
            snapshot.unlink()
            with archive.open("rb") as stream:
                sha = digest(stream)
                os.fsync(stream.fileno())
            with checksum_path(archive).open("x") as output:
                output.write(f"{sha}  {archive.name}\n")
                output.flush()
                os.fsync(output.fileno())
            report = unpack(archive, None, snapshot)
            target = directory / archive.name
            os.link(checksum_path(archive), checksum_path(target))
            os.link(archive, target)
            os.fsync(lock)
        for old in [p for p in snapshots(directory) if p != target][keep - 1:]:
            old.unlink()
            checksum_path(old).unlink()
        return {**report, "archive": str(target), "retained": len(snapshots(directory))}


def schedule(source, directory, at, once):
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise ValueError("--at requires HH:MM in UTC")
    clock = datetime.strptime(at, "%H:%M").time()
    while True:
        due = daily_deadline(datetime.now(timezone.utc), clock)
        try:
            report = create(source, directory, due)
            if once:
                return report
            print(json.dumps(report), flush=True)
        except ERRORS as error:
            if once:
                raise
            print(f"Scheduled backup failed ({type(error).__name__}). Retrying in 5 minutes",
                  file=sys.stderr, flush=True)
            time.sleep(300)
            continue
        # Recheck the wall clock after suspend and clock corrections.
        while (wait := (due + timedelta(days=1) - datetime.now(timezone.utc)).total_seconds()) > 0:
            time.sleep(min(60, wait))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action")
    actions.add_parser("create", help="create a verified online backup (default)")
    actions.add_parser("list", help="list complete snapshots newest first without extracting them")
    run = actions.add_parser("run", help="daily backups and catch-up after downtime")
    run.add_argument("--at", default="03:30", help="daily time in UTC, HH:MM")
    run.add_argument("--once", action="store_true", help="check the latest due time, then exit")
    status = actions.add_parser("status", help="recheck the latest retained backup and display counts")
    status.add_argument("--max-age-hours", type=int, help="fail if the latest snapshot is older")
    for name in ("verify", "restore"):
        command = actions.add_parser(name)
        command.add_argument("archive", type=Path, nargs="?")
        command.add_argument("--before", help="select newest snapshot at or before an ISO timestamp with timezone")
        command.add_argument("--sha256", help="expected SHA-256 instead of the sidecar")
        if name == "restore":
            command.add_argument("--into", type=Path, required=True, help="new directory, must not exist")
    args = parser.parse_args()
    directory = Path(os.environ.get("SB_EASY_BACKUP_DIR", "./backups"))
    source = Path(os.environ.get("SB_EASY_DB", "./data/sb-easy.db"))
    if args.action in (None, "create"):
        return create(source, directory)
    if args.action == "run":
        return schedule(source, directory, args.at, args.once)
    if args.action == "list":
        return [{"archive": str(path), "created_at": created(path).isoformat(),
                 "compressed_bytes": path.stat().st_size} for path in snapshots(directory)]
    if args.action == "status":
        files = snapshots(directory)
        if not files:
            raise ValueError("No complete snapshots found")
        args.archive, args.sha256 = files[0], None
        if args.max_age_hours is not None:
            age = (datetime.now(timezone.utc) - created(args.archive)).total_seconds()
            if args.max_age_hours < 1 or not 0 <= age <= args.max_age_hours * 3600:
                raise ValueError("Latest snapshot outside expected age range")
    elif (args.archive is None) == (args.before is None):
        raise ValueError("Choose either the archive file or --before")
    elif args.before is not None:
        args.archive = at_or_before(directory, args.before)
    # Stage on the same filesystem as the new directory. Never replace a
    # database path or mix a restored database with existing WAL sidecars.
    restore = args.action == "restore"
    with tempfile.TemporaryDirectory(dir=args.into.parent if restore else None) as work:
        snapshot = Path(work) / "sb-easy.db"
        report = unpack(args.archive, args.sha256, snapshot)
        if restore:
            args.into.mkdir(mode=0o700)
            restored = args.into / snapshot.name
            with locked_directory(args.into) as fd:
                os.link(snapshot, restored)
                os.fsync(fd)
            report["restored"] = str(restored)
        if args.action == "status":
            report["retained"] = len(files)
        return report


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except ERRORS as error:
        sys.exit(f"Backup failed: {error}")
