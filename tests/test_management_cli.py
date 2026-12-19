"""Isolated management CLI tests; no production directories or Docker calls."""

import hashlib
import http.server
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "logscan"


class Capabilities(http.server.BaseHTTPRequestHandler):
    status = 200

    def do_GET(self):
        self.send_response(self.status if self.path == "/api/capabilities" else 404)
        self.end_headers()
        self.wfile.write(b'{"tools":["kometa","imagemaid"],"deduplication":"content-sha256"}')

    def log_message(self, *args):
        pass


@unittest.skipIf(os.name == "nt", "Exercises the Linux host-management script")
class ManagementCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="logscan-cli-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.app = self.root / "opt/logscan"
        self.publisher = self.root / "opt/people-publisher"
        self.backups = self.root / "opt/logscan-backups"
        self.cli = self.root / "usr/local/bin/logscan"
        self.lock = self.root / "run/logscan-update.lock"
        self.bin = self.root / "bin"
        for path in (self.app / "data/scans", self.app / "scripts", self.cli.parent, self.lock.parent, self.bin):
            path.mkdir(parents=True, exist_ok=True)
        (self.app / ".env").write_text("TEST_SECRET=not-a-real-secret\n")
        (self.app / "compose.yml").write_text("services: {}\n")
        (self.app / "compose.yml.pre-oauth").write_text("preserve me\n")
        for name in ("one.sqlite3", "two.db"):
            with sqlite3.connect(self.app / "data/scans" / name) as db:
                db.execute("CREATE TABLE records(value TEXT)")
                db.execute("INSERT INTO records VALUES ('kept')")
        text = SCRIPT.read_text(encoding="utf8")
        replacements = {
            "APP=/opt/logscan": f"APP={self.app}",
            "BACKUPS=/opt/logscan-backups": f"BACKUPS={self.backups}",
            "LOCK=/run/lock/logscan-update.lock": f"LOCK={self.lock}",
            "CLI=/usr/local/bin/logscan": f"CLI={self.cli}",
            "ARCHIVE_ROOT=/": f"ARCHIVE_ROOT={self.root}",
            "PUBLISHER=/opt/people-publisher": f"PUBLISHER={self.publisher}",
        }
        for old, new in replacements.items():
            self.assertEqual(text.count(old), 1)
            text = text.replace(old, new)
        self.source = self.app / "scripts/logscan"
        self.source.write_text(text, encoding="utf8")
        self.cli.write_text(text + "\n# prior CLI\n", encoding="utf8")
        self.cli.chmod(0o755)
        self.log = self.root / "calls.jsonl"
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Capabilities)
        self.addCleanup(self.server.server_close)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)
        self.env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin", CALL_LOG=str(self.log), PORT=str(self.server.server_port))
        self.install_mock(
            "docker",
            r"""#!/usr/bin/python3
import json, os, subprocess, sys
args = sys.argv[1:]
with open(os.environ['CALL_LOG'], 'a') as out: out.write(json.dumps(args) + '\n')
if args[:2] == ['image', 'inspect']:
    print('sha256:' + 'b' * 64); sys.exit(0)
if args[0] == 'run':
    sys.exit(1 if os.getenv('FAIL_PUBLISHER_SMOKE') else 0)
if args[0] == 'inspect' and args[3] == 'b' * 64:
    print('sha256:' + 'b' * 64 if args[2] == '{{.Image}}' else os.environ['PUBLISHER_STATE'])
    sys.exit(0)
if args[:3] == ['compose', '-p', 'publisher']:
    if 'ps' in args and os.environ['PUBLISHER_STATE'] != 'absent': print('b' * 64)
    sys.exit(0)
if args[0] == 'inspect':
    print('true' if '.State.Running' in args[2] else 'none')
    sys.exit(0)
if 'stop' in args: sys.exit(1 if os.getenv('FAIL_STOP') else 0)
if 'start' in args: sys.exit(1 if os.getenv('FAIL_START') else 0)
if 'up' in args: sys.exit(1 if os.getenv('FAIL_UP') else 0)
if 'ps' in args: print('test-container'); sys.exit(0)
if 'exec' in args: sys.exit(subprocess.call(['/usr/bin/python3','-c',args[-1]]))
sys.exit(1)
""",
        )
        self.install_mock(
            "git",
            r"""#!/usr/bin/python3
import os, sys
if '--show-toplevel' in sys.argv:
    print(sys.argv[2]); sys.exit(0)
if any(command in sys.argv for command in ('diff', 'fetch', 'switch', 'merge-base')):
    sys.exit(0)
if 'rev-parse' in sys.argv:
    if os.getenv('FAIL_GIT_REV'): sys.exit(1)
    print('a' * 40); sys.exit(0)
if 'pull' in sys.argv: sys.exit(1 if os.getenv('FAIL_GIT_PULL') else 0)
sys.exit(1)
""",
        )
        self.install_mock("sleep", "#!/bin/sh\nexit 0\n")

    def install_mock(self, name, text):
        path = self.bin / name
        path.write_text(text, encoding="utf8")
        path.chmod(0o755)

    def run_cli(self, action, *args, **env):
        return subprocess.run(["bash", str(self.cli), action, *map(str, args)], env={**self.env, **env}, capture_output=True, text=True, timeout=30)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def configure_publisher(self):
        compose = self.publisher / "create_people_posters/publisher/compose.yml"
        compose.parent.mkdir(parents=True)
        compose.write_text("services: {}\n")
        (self.publisher / ".env").write_text("GITHUB_PUBLISHER_TOKEN_FILE=/elsewhere/token\n")
        (self.publisher / "logscan-publisher-revision").write_text("c" * 40 + "\n")
        (self.publisher / "token").write_text("secret outside backup scope\n")

    def test_publisher_backup_records_configuration_and_state(self):
        self.configure_publisher()
        result = self.run_cli("backup", PUBLISHER_STATE="running")
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = next(self.backups.glob("auto-*"))
        with tarfile.open(backup / "logscan.tar") as archive:
            publisher_files = [name for name in archive.getnames() if name.startswith("opt/people-publisher/")]
            self.assertCountEqual(
                publisher_files,
                [
                    "opt/people-publisher/.env",
                    "opt/people-publisher/create_people_posters/publisher/compose.yml",
                    "opt/people-publisher/logscan-publisher-revision",
                ],
            )
            self.assertIn(b"Container state: running", archive.extractfile("publisher-state.txt").read())
        self.assertFalse(any("stop" in call and "people-publisher" in call for call in self.calls()))
        self.assertEqual(self.run_cli("verify", backup).returncode, 0)

    def check_publisher_update(self, state):
        self.configure_publisher()
        result = self.run_cli("update", PUBLISHER_STATE=state)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertTrue(any("build" in call and "people-publisher" in call for call in calls))
        self.assertEqual(any("stop" in call and call[-1] == "people-publisher" for call in calls), state == "running")
        return calls

    def test_running_publisher_resumes_after_logscan_health_check(self):
        calls = self.check_publisher_update("running")
        server_probe = max(i for i, call in enumerate(calls) if "exec" in call)
        publisher = next(i for i, call in enumerate(calls) if "up" in call and call[-1] == "people-publisher")
        self.assertLess(server_probe, publisher)
        self.assertIn("-d", calls[publisher])
        self.assertNotIn("--no-start", calls[publisher])

    def test_stopped_publisher_is_updated_without_starting(self):
        calls = self.check_publisher_update("exited")
        publisher = next(call for call in calls if "up" in call and call[-1] == "people-publisher")
        self.assertIn("--no-start", publisher)

    def test_absent_publisher_stays_absent(self):
        calls = self.check_publisher_update("absent")
        self.assertFalse(any("up" in call and "people-publisher" in call for call in calls))

    def test_failed_publisher_smoke_does_not_update_logscan_or_start_publisher(self):
        self.configure_publisher()
        result = self.run_cli("update", PUBLISHER_STATE="running", FAIL_PUBLISHER_SMOKE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any("up" in call for call in self.calls()))
        self.assertFalse(any("stop" in call and call[-1] == "people-publisher" for call in self.calls()))

    def test_status_reports_backup_storage_and_safe_settings(self):
        with (self.app / ".env").open("a") as document:
            document.write('LOGSCAN_POSTER_STUDIO_ENABLED="1" # enabled\nLOGSCAN_SECURE_COOKIES=false\n')
            document.write("DISCORD_SUPPORT_ROLE_IDS=123,456\nDISCORD_CLIENT_SECRET=private-secret\n")
        before = self.run_cli("status")
        self.assertEqual(before.returncode, 0, before.stderr)
        self.assertIn("Backup directories: 0", before.stdout)
        self.assertIn("Backup filesystem available:", before.stdout)
        self.assertIn("Automatic backup retention: 10", before.stdout)
        self.assertIn("LOGSCAN_POSTER_STUDIO_ENABLED=1 [.env]", before.stdout)
        self.assertIn("LOGSCAN_SECURE_COOKIES=false [.env]", before.stdout)
        self.assertIn("DISCORD_SUPPORT_ROLE_IDS=123,456 [.env]", before.stdout)
        self.assertNotIn("private-secret", before.stdout)
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.calls(), [])

        self.backups.mkdir()
        for name in ("auto-20010101T000000Z", "manual-backup"):
            directory = self.backups / name
            directory.mkdir()
            (directory / "logscan.tar").write_bytes(b"x" * 8192)
        after = self.run_cli("status")
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertIn("Backup directories: 2", after.stdout)
        self.assertIn("Automatic backup directories: 1", after.stdout)
        self.assertIn("Other backup directories: 1", after.stdout)
        expected = subprocess.check_output(["du", "-sh", str(self.backups)], text=True).split()[0]
        self.assertIn(f"Total backup storage used: {expected}", after.stdout)
        self.assertEqual(self.calls(), [])

    def test_backup_verifies_both_databases_and_http(self):
        result = self.run_cli("backup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS (2 databases)", result.stdout)
        self.assertIn("application HTTP: healthy", result.stdout)
        self.assertIn("Backup directories: 1", result.stdout)
        backup = next(self.backups.glob("auto-*"))
        digest = hashlib.sha256((backup / "logscan.tar").read_bytes()).hexdigest()
        self.assertEqual((backup / "logscan.tar.sha256").read_text(), f"{digest}  logscan.tar\n")
        self.assertEqual((backup / "logscan.tar").stat().st_mode & 0o777, 0o600)
        self.assertTrue(any("stop" in call for call in self.calls()))
        self.assertTrue(any("start" in call for call in self.calls()))
        self.assertTrue(any("exec" in call for call in self.calls()))

    def test_verify_rechecks_archived_databases_without_live_data(self):
        result = self.run_cli("backup")
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = next(self.backups.glob("auto-*"))
        (self.app / "data/scans/one.sqlite3").unlink()
        checked = self.run_cli("verify", backup)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("PASS (2 databases)", checked.stdout)
        with (backup / "logscan.tar").open("ab") as archive:
            archive.write(b"tampered")
        checked = self.run_cli("verify", backup)
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn("checksum", checked.stderr.lower())

    def test_verify_rejects_paths_outside_the_backup_directory(self):
        result = self.run_cli("verify", self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("backup directory directly", result.stderr)

    def test_invalid_database_aborts_and_restarts(self):
        (self.app / "data/scans/one.sqlite3").write_bytes(b"not sqlite")
        result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(any("start" in call for call in self.calls()))
        self.assertEqual(list(self.backups.iterdir()), [])

    def test_symlink_in_data_is_rejected_without_reading_outside_target(self):
        outside = self.root / "private-outside.txt"
        outside.write_text("do not copy")
        (self.app / "data/scans/link").symlink_to(outside)
        result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Symlinks in persistent data", result.stderr)
        self.assertEqual(outside.read_text(), "do not copy")
        self.assertTrue(any("start" in call for call in self.calls()))

    def test_archive_traversal_is_rejected(self):
        self.install_mock(
            "tar",
            r"""#!/usr/bin/python3
import io, subprocess, sys, tarfile
args = sys.argv[1:]
code = subprocess.call(['/usr/bin/tar', *args])
if code == 0 and '-cf' in args:
    archive = args[args.index('-cf') + 1]
    with tarfile.open(archive, 'a') as tar:
        info = tarfile.TarInfo('../../escape.db')
        info.size = 1
        tar.addfile(info, io.BytesIO(b'x'))
sys.exit(code)
""",
        )
        result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe or duplicate", result.stderr)
        self.assertFalse((self.root / "escape.db").exists())
        self.assertTrue(any("start" in call for call in self.calls()))

    def test_unexpected_archive_member_is_rejected(self):
        self.install_mock(
            "tar",
            r"""#!/usr/bin/python3
import io, subprocess, sys, tarfile
args = sys.argv[1:]
code = subprocess.call(['/usr/bin/tar', *args])
if code == 0 and '-cf' in args:
    with tarfile.open(args[args.index('-cf') + 1], 'a') as tar:
        info = tarfile.TarInfo('etc/unexpected')
        info.size = 1
        tar.addfile(info, io.BytesIO(b'x'))
sys.exit(code)
""",
        )
        result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected archive member", result.stderr)
        self.assertTrue(any("start" in call for call in self.calls()))

    def test_wal_database_is_verified_with_its_sidecars(self):
        db = sqlite3.connect(self.app / "data/scans/wal.sqlite3")
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE wal_records(value TEXT)")
        db.execute("INSERT INTO wal_records VALUES ('retained')")
        db.commit()
        self.assertTrue((self.app / "data/scans/wal.sqlite3-wal").exists())
        result = self.run_cli("backup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS (3 databases)", result.stdout)

    def test_insufficient_storage_stops_before_container(self):
        self.install_mock("df", "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nmock 10 9 1 90%% /\\n'\n")
        result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Insufficient free space", result.stderr)
        self.assertFalse(any("stop" in call for call in self.calls()))

    def test_git_failure_preserves_cli_and_local_configuration(self):
        before = {p: p.read_bytes() for p in (self.cli, self.app / ".env", self.app / "compose.yml", self.app / "compose.yml.pre-oauth")}
        result = self.run_cli("update", FAIL_GIT_PULL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any("up" in call for call in self.calls()))
        self.assertTrue(any("start" in call for call in self.calls()))
        self.assertEqual({p: p.read_bytes() for p in before}, before)

    def test_git_commit_lookup_failure_does_not_report_backup_success(self):
        result = self.run_cli("backup", FAIL_GIT_REV="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(self.backups.glob("auto-*/manifest.txt")))
        self.assertTrue(any("start" in call for call in self.calls()))

    def test_docker_stop_failure_attempts_restart(self):
        result = self.run_cli("backup", FAIL_STOP="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(any("start" in call for call in self.calls()))

    def test_docker_build_failure_leaves_previous_cli(self):
        previous = self.cli.read_bytes()
        result = self.run_cli("update", FAIL_UP="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.cli.read_bytes(), previous)
        self.assertGreaterEqual(sum("start" in call for call in self.calls()), 2)

    def test_application_http_failure_is_not_container_health(self):
        with mock.patch.object(Capabilities, "status", 503):
            result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("application health check", result.stderr)
        self.assertTrue(any("start" in call for call in self.calls()))

    def test_update_installs_cli_after_health_check(self):
        result = self.run_cli("update")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.cli.read_bytes(), self.source.read_bytes())
        self.assertTrue(any("up" in call for call in self.calls()))
        self.assertEqual((self.app / "compose.yml.pre-oauth").read_text(), "preserve me\n")

    def test_install_rolls_back_if_post_install_verification_fails(self):
        previous = self.cli.read_bytes()
        self.install_mock(
            "cmp",
            r"""#!/bin/sh
counter="$CALL_LOG.cmp"
if [ -f "$counter" ]; then exit 1; fi
touch "$counter"
exec /usr/bin/cmp "$@"
""",
        )
        result = self.run_cli("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.cli.read_bytes(), previous)

    def test_invalid_cli_source_is_not_installed(self):
        previous = self.cli.read_bytes()
        self.source.write_text("if (\n")
        result = self.run_cli("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.cli.read_bytes(), previous)

    def test_cleanup_caps_all_backup_directories_and_prefers_verified_copies(self):
        result = self.run_cli("backup")
        self.assertEqual(result.returncode, 0, result.stderr)
        [verified] = self.backups.glob("auto-*")
        older = []
        for index in range(9):
            path = self.backups / f"auto-200101{index + 1:02d}T000000Z"
            shutil.copytree(verified, path)
            os.utime(path, (1000000000 + index, 1000000000 + index))
            older.append(path)
        manual = self.backups / "manual backup"
        shutil.copytree(verified, manual)
        (manual / ".logscan-auto-managed").unlink()
        os.utime(manual, (1100000000, 1100000000))
        old_manual = self.backups / "older manual backup"
        shutil.copytree(verified, old_manual)
        os.utime(old_manual, (900000000, 900000000))
        incomplete = self.backups / "auto-20000101T000000Z"
        incomplete.mkdir()
        corrupt = self.backups / "auto-20000102T000000Z"
        shutil.copytree(verified, corrupt)
        (corrupt / "logscan.tar").write_bytes(b"corrupt")
        calls = self.calls()
        before = self.run_cli("status")
        self.assertIn("Backup directories: 14", before.stdout)
        self.assertIn("Cleanup available for 4 excess backup directories", before.stdout)
        self.assertEqual(self.calls(), calls)

        result = self.run_cli("cleanup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), calls)
        self.assertIn("Backup directories: 10", result.stdout)
        self.assertIn("Automatic backup retention: 10 total directories", result.stdout)
        self.assertEqual(set(self.backups.iterdir()), {verified, manual, *older[-8:]})

        # A subsequent backup reserves its slot first, even if free space is low.
        self.install_mock("df", "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nmock 10 9 1 90%% /\\n'\n")
        result = self.run_cli("backup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Insufficient free space", result.stderr)
        self.assertEqual(len(list(self.backups.iterdir())), 9)
        self.assertFalse(older[-8].exists())


    def test_cleanup_retains_newest_unverified_copies_when_no_verified_backup_exists(self):
        self.backups.mkdir()
        for index in range(14):
            directory = self.backups / f"manual-{index:02d}"
            directory.mkdir()
            os.utime(directory, (1000000000 + index, 1000000000 + index))
        result = self.run_cli("cleanup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual({directory.name for directory in self.backups.iterdir()},
                         {f"manual-{index:02d}" for index in range(4, 14)})


if __name__ == "__main__":
    unittest.main()
