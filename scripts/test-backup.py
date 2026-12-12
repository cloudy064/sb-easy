#!/usr/bin/env python3
"""Exercise the backup CLI with real migrations and no production files."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/backup.sh"


class BackupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.source = self.home / "data" / "sb-easy.db"
        self.source.parent.mkdir()
        self.backups = self.home / "backups"
        self.db = db = sqlite3.connect(self.source)
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("CREATE TABLE _sqlx_migrations(version INTEGER PRIMARY KEY,success,checksum)")
        for path in sorted((ROOT / "migrations").glob("*.sql")):
            db.executescript(path.read_text())
            db.execute("INSERT INTO _sqlx_migrations VALUES (?,1,?)",
                       (int(path.name.split("_")[0]), hashlib.sha384(path.read_bytes()).digest()))
        db.execute("INSERT INTO device_config_sync(host_id, agent_settings) VALUES ('self', ?)",
                   ('{"node":"keep-this-private"}',))
        db.commit()

    def run_cli(self, *args, fail=False, **env):
        result = subprocess.run([TOOL, *args], cwd=self.home, env={"PATH": os.environ["PATH"], **env},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        self.assertNotIn("keep-this-private", result.stdout + result.stderr)
        if fail:
            self.assertEqual(result.returncode, 1, result)
            self.assertFalse(result.stdout)
            return result.stderr
        self.assertEqual(result.returncode, 0, result)
        return json.loads(result.stdout)

    def test_online_snapshot_and_isolated_restore(self):
        self.db.execute("UPDATE config_profiles SET name='uncommitted'")
        report = self.run_cli()
        self.db.rollback()
        self.assertEqual(self.run_cli("status"), report)
        archive = self.home / report["archive"]
        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.backups.stat().st_mode & 0o777, 0o700)
        self.assertEqual(report["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertEqual(self.run_cli("verify", archive)["device_settings"], 1)
        self.run_cli("restore", archive, "--into", "data", fail=True)
        self.db.execute("DELETE FROM device_config_sync")
        self.db.commit()
        restored = self.run_cli("restore", archive, "--into", "new")
        dest = self.home / restored["restored"]
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        db = sqlite3.connect(dest)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT name FROM config_profiles WHERE id='default'").fetchone(), ("Default (tun + mixed)",))
        self.assertEqual(db.execute("SELECT agent_settings FROM device_config_sync").fetchone(),
                         ('{"node":"keep-this-private"}',))
        self.assertFalse(self.db.execute("SELECT * FROM device_config_sync").fetchall())
        self.run_cli("restore", archive, "--into", "new", fail=True)

    def test_scheduled_catch_up_catalog_and_timestamp_restore(self):
        self.run_cli("run", "--once", "--at", "24:00", fail=True)
        first = self.run_cli("run", "--once", "--at", "00:00")
        self.assertEqual(self.run_cli("run", "--once", "--at", "00:00")["action"], "already_saved")
        self.assertEqual(self.run_cli("status", "--max-age-hours", "1"), first)
        self.run_cli("status", "--max-age-hours", "0", fail=True)
        self.db.execute("DELETE FROM device_config_sync")
        self.db.commit()
        second = self.run_cli("create")
        versions = self.run_cli("list")
        self.assertEqual([v["archive"] for v in versions], [second["archive"], first["archive"]])
        first_time = versions[1]["created_at"]
        self.assertEqual(self.run_cli("verify", "--before", first_time)["sha256"], first["sha256"])
        restored = self.run_cli("restore", "--into", "recovered", "--before", first_time)
        self.assertEqual(restored["device_settings"], 1)
        self.assertEqual(self.run_cli("status")["device_settings"], 0)
        for t in ("2025-01-01", "1970-01-01T00:00:00Z", "invalid"):
            self.run_cli("verify", "--before", t, fail=True)
        self.run_cli("verify", first["archive"], "--before", first_time, fail=True)
        # Never silently fall back to an older copy when the selected one is bad.
        (self.home / second["archive"]).write_bytes(b"bad")
        self.run_cli("restore", "--before", versions[0]["created_at"], "--into", "bad", fail=True)
        self.assertFalse((self.home / "bad").exists())

    def test_missed_schedule_and_stale_health(self):
        archive = self.home / self.run_cli("create")["archive"]
        old = self.backups / "sb-easy-20200101-120000-000000Z.db.gz"
        archive.rename(old)
        Path(str(archive) + ".sha256").rename(Path(str(old) + ".sha256"))
        self.run_cli("status", "--max-age-hours", "36", fail=True)
        self.assertEqual(self.run_cli("run", "--once")["retained"], 2)
        self.assertEqual(self.run_cli("run", "--once")["action"], "already_saved")
        self.assertEqual(self.run_cli("status", "--max-age-hours", "36")["retained"], 2)

    def test_rotation_and_locking(self):
        directory = self.home / "snapshots with spaces"
        directory.mkdir(mode=0o700)
        legacy = directory / "sb-easy-20200101-120000.db.gz"
        legacy.write_bytes(b"untouched")
        env = dict(SB_EASY_BACKUP_DIR=str(directory), SB_EASY_BACKUP_KEEP="2")
        lock = os.open(directory, os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.run_cli("create", fail=True, **env)
        finally:
            os.close(lock)
        snapshots = [Path(self.run_cli("create", **env)["archive"]) for _ in range(3)]
        self.assertFalse(snapshots[0].exists())
        self.assertEqual(self.run_cli("status", **env)["retained"], 2)
        self.assertEqual(legacy.read_bytes(), b"untouched")
        self.assertEqual(set(directory.glob("*.sha256")), {Path(f"{p}.sha256") for p in snapshots[1:]})

    def test_corrupt_archive_and_legacy_checksum(self):
        report = self.run_cli()
        archive = self.home / report["archive"]
        Path(f"{archive}.sha256").unlink()
        self.run_cli("verify", archive, fail=True)
        self.run_cli("verify", archive, "--sha256", report["sha256"])
        archive.write_bytes(archive.read_bytes()[:-4])
        for sha in [report["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest()]:
            self.run_cli("restore", archive, "--sha256", sha, "--into", "partial", fail=True)
            self.assertFalse((self.home / "partial").exists())

    def test_failure_does_not_rotate_or_create_live_files(self):
        good = self.run_cli()
        self.run_cli(fail=True, SB_EASY_DB="missing.db")
        self.assertFalse((self.home / "missing.db").exists())
        self.run_cli(fail=True, SB_EASY_BACKUP_KEEP="0")
        self.run_cli(fail=True, SB_EASY_BACKUP_MAX_BYTES="1024")
        self.db.execute("UPDATE _sqlx_migrations SET checksum=X'00' WHERE version=1")
        self.db.commit()
        self.run_cli(fail=True, SB_EASY_BACKUP_KEEP="1")
        self.assertEqual(self.run_cli("status"), good)
        self.assertEqual(len(list(self.backups.iterdir())), 2)

    def test_foreign_key_and_symlink_failures(self):
        self.db.execute("PRAGMA foreign_keys=OFF")
        self.db.execute("INSERT INTO device_config_sync(host_id) VALUES ('missing')")
        self.db.commit()
        self.assertIn("foreign key", self.run_cli(fail=True))
        self.assertEqual(list(self.backups.iterdir()), [])
        self.db.execute("DELETE FROM device_config_sync WHERE host_id='missing'")
        self.db.commit()
        (self.home / "redirect").symlink_to(self.backups)
        self.run_cli(fail=True, SB_EASY_BACKUP_DIR="redirect")
        self.assertEqual(list(self.backups.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
