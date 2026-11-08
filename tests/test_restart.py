"""Self-restart (app/restart.py + app/_restart_worker.py): command
reconstruction, worker staging/config shape, single-flight scheduling,
failure handling and the worker's launch semantics.

The real os._exit/Popen are always mocked here — nothing in this file may
ever kill the test runner or spawn a server.
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from app import _restart_worker as restart_worker
from app import restart
from app import config as app_config


def _reset_pending():
    with restart._lock:
        restart._pending["on"] = False


class RelaunchCommandTests(unittest.TestCase):
    def test_module_launch_maps_to_dash_m(self):
        self.assertEqual(
            restart.relaunch_command(["/mnt/hgfs/Udjat/app/web.py"]),
            [sys.executable, "-m", "app.web"])

    def test_relative_script_launch_maps_to_dash_m(self):
        self.assertEqual(
            restart.relaunch_command(["app\\web.py", "--flag"]),
            [sys.executable, "-m", "app.web", "--flag"])

    def test_uvicorn_console_script_maps_to_dash_m_uvicorn(self):
        self.assertEqual(
            restart.relaunch_command(["/usr/local/bin/uvicorn", "app.web:app",
                                      "--port", "8000"]),
            [sys.executable, "-m", "uvicorn", "app.web:app", "--port", "8000"])

    def test_python_m_uvicorn_main_maps_to_dash_m_uvicorn(self):
        self.assertEqual(
            restart.relaunch_command(["/x/site-packages/uvicorn/__main__.py",
                                      "app.web:app"]),
            [sys.executable, "-m", "uvicorn", "app.web:app"])

    def test_unknown_launch_reexecutes_verbatim(self):
        self.assertEqual(
            restart.relaunch_command(["/opt/run.py", "x"]),
            [sys.executable, "/opt/run.py", "x"])

    def test_empty_argv_defaults_to_app_web(self):
        self.assertEqual(restart.relaunch_command([]),
                         [sys.executable, "-m", "app.web"])


class RespawnCommandTests(unittest.TestCase):
    def test_points_at_worker_module_with_config_path(self):
        cmd = restart.build_respawn_cmd(r"C:\tmp\cfg.json")
        self.assertEqual(cmd, [sys.executable, "-m", "app._restart_worker",
                               r"C:\tmp\cfg.json"])


class PerformRestartTests(unittest.TestCase):
    def setUp(self):
        _reset_pending()

    def tearDown(self):
        _reset_pending()

    def test_stages_config_spawns_worker_then_hard_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("app.restart.tempfile.gettempdir", return_value=tmp), \
                 patch("app.localrun.ensure_local_copy", return_value=None), \
                 patch("app.restart.subprocess.Popen") as spawn, \
                 patch("app.restart.os._exit") as die, \
                 patch("app.restart.time.sleep") as nap:
                ok = restart._perform_restart(grace=0.8, delay=2.0,
                                              marker="t", argv=["/x/app/web.py"])
            cfg_path = Path(tmp) / f"udjat-restart-{os.getpid()}.json"
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            cmd = spawn.call_args.args[0]
            spawn_kwargs = dict(spawn.call_args.kwargs)
        self.assertTrue(ok)
        nap.assert_called_once_with(0.8)
        self.assertEqual(cfg["delay"], 2.0)
        self.assertEqual(cfg["cmd"], [sys.executable, "-m", "app.web"])
        self.assertEqual(cfg["cwd"], os.getcwd())
        self.assertEqual(cfg["marker"], "t")
        self.assertEqual(cmd, [sys.executable, "-m", "app._restart_worker",
                               str(cfg_path)])
        self.assertEqual(spawn_kwargs["cwd"], os.getcwd())
        die.assert_called_once_with(0)

    def test_staging_failure_keeps_server_alive_and_clears_pending(self):
        with restart._lock:
            restart._pending["on"] = True
        with patch("app.restart.time.sleep"), \
             patch("pathlib.Path.write_text", side_effect=OSError("disk full")), \
             patch("app.restart.subprocess.Popen") as spawn, \
             patch("app.restart.os._exit") as die:
            ok = restart._perform_restart(grace=0, delay=1.0, marker="", argv=[])
        self.assertFalse(ok)
        spawn.assert_not_called()
        die.assert_not_called()
        with restart._lock:
            self.assertFalse(restart._pending["on"])

    def test_spawn_failure_keeps_server_alive_and_clears_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            with restart._lock:
                restart._pending["on"] = True
            with patch("app.restart.tempfile.gettempdir", return_value=tmp), \
                 patch("app.restart.subprocess.Popen", side_effect=OSError("boom")), \
                 patch("app.restart.os._exit") as die, \
                 patch("app.restart.time.sleep"):
                ok = restart._perform_restart(grace=0, delay=2.0, marker="", argv=[])
            leftovers = list(Path(tmp).iterdir())
        self.assertFalse(ok)
        die.assert_not_called()
        with restart._lock:
            self.assertFalse(restart._pending["on"])
        self.assertEqual(leftovers, [])  # staged config cleaned up on spawn failure


class RequestRestartTests(unittest.TestCase):
    def setUp(self):
        _reset_pending()

    def tearDown(self):
        _reset_pending()

    def test_single_flight(self):
        done = threading.Event()

        def fake(*args, **kwargs):
            done.set()

        with patch("app.restart._perform_restart", side_effect=fake):
            restart.request_restart(grace=0, delay=0)
            self.assertTrue(done.wait(2))
            with self.assertRaises(RuntimeError):
                restart.request_restart(grace=0, delay=0)


class ActiveJobsTests(unittest.TestCase):
    def test_lists_running_scan_and_fuzz_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj-a"
            proj.mkdir()
            db_path = proj / "project.db"
            con = sqlite3.connect(db_path)
            con.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, "
                        "started_at TEXT NOT NULL, finished_at TEXT, "
                        "status TEXT NOT NULL)")
            con.execute("INSERT INTO scans(started_at, status) VALUES('t','running')")
            con.execute("CREATE TABLE fuzz_jobs (id INTEGER PRIMARY KEY, "
                        "target TEXT, mode TEXT, keyword1 TEXT, keyword2 TEXT, "
                        "lists1 TEXT, lists2 TEXT, rate INTEGER, engine TEXT, "
                        "status TEXT, approved_by TEXT, started_at TEXT, "
                        "finished_at TEXT, hits INTEGER DEFAULT 0, "
                        "suggestions INTEGER DEFAULT 0, recursion_depth INTEGER, "
                        "content_check TEXT, options TEXT)")
            con.execute("INSERT INTO fuzz_jobs(target, mode, keyword1, rate, "
                        "status, approved_by, started_at) "
                        "VALUES('http://x/FUZZ','single','FUZZ',20,'running','operator','t')")
            con.commit()
            con.close()
            with patch.object(app_config, "PROJECTS_DIR", root):
                busy = restart.active_jobs()
        self.assertEqual(len(busy), 2)
        self.assertIn("proj-a: scan 1", busy)
        self.assertIn("proj-a: fuzz job 1", busy)

    def test_finished_jobs_are_not_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj-b"
            proj.mkdir()
            con = sqlite3.connect(proj / "project.db")
            con.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, "
                        "started_at TEXT NOT NULL, finished_at TEXT, "
                        "status TEXT NOT NULL)")
            con.execute("INSERT INTO scans(started_at, status) VALUES('t','done')")
            con.execute("CREATE TABLE fuzz_jobs (id INTEGER PRIMARY KEY, "
                        "status TEXT)")
            con.commit()
            con.close()
            with patch.object(app_config, "PROJECTS_DIR", root):
                self.assertEqual(restart.active_jobs(), [])

    def test_unreadable_database_is_surfaced_not_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj-c"
            proj.mkdir()
            (proj / "project.db").write_bytes(b"not a database")
            with patch.object(app_config, "PROJECTS_DIR", root):
                busy = restart.active_jobs()
        self.assertEqual(len(busy), 1)
        self.assertIn("proj-c", busy[0])


class RestartWorkerTests(unittest.TestCase):
    def _write_cfg(self, tmp, **overrides):
        cfg = {"delay": 0, "cmd": [sys.executable, "-c", "pass"],
               "cwd": tmp, "marker": "t"}
        cfg.update(overrides)
        path = Path(tmp) / "cfg.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return path

    def test_launches_relaunch_command_and_removes_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_cfg(tmp, delay=1.5)
            with patch("app._restart_worker.subprocess.Popen") as spawn, \
                 patch("app._restart_worker.time.sleep") as nap:
                rc = restart_worker.main(["worker", str(path)])
            self.assertEqual(rc, 0)
            nap.assert_called_once_with(1.5)
            self.assertEqual(spawn.call_args.args[0],
                             [sys.executable, "-c", "pass"])
            self.assertEqual(spawn.call_args.kwargs["cwd"], tmp)
            self.assertFalse(path.exists())

    def test_negative_delay_floored_to_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_cfg(tmp, delay=-3)
            with patch("app._restart_worker.subprocess.Popen"), \
                 patch("app._restart_worker.time.sleep") as nap:
                rc = restart_worker.main(["worker", str(path)])
            self.assertEqual(rc, 0)
            nap.assert_called_once_with(0.0)

    def test_missing_config_argument_prints_usage(self):
        self.assertEqual(restart_worker.main(["worker"]), 2)

    def test_unreadable_config_fails_without_spawning(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text("{not json", encoding="utf-8")
            with patch("app._restart_worker.subprocess.Popen") as spawn, \
                 patch("app._restart_worker.time.sleep") as nap:
                rc = restart_worker.main(["worker", str(path)])
            self.assertEqual(rc, 2)
            spawn.assert_not_called()
            nap.assert_not_called()
            self.assertTrue(path.exists())

    def test_relaunch_failure_keeps_config_for_debugging(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_cfg(tmp)
            with patch("app._restart_worker.subprocess.Popen",
                       side_effect=OSError("boom")), \
                 patch("app._restart_worker.time.sleep"):
                rc = restart_worker.main(["worker", str(path)])
            self.assertEqual(rc, 1)
            self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
