import os
from pathlib import Path
import tempfile
import unittest

from backend.capture_cleanup import (
    MAX_RETRY_DELAY_SECONDS,
    CleanupPolicy,
    UnsafeCapturePath,
    managed_capture_path,
    retry_delay_seconds,
)
from backend.worker_scheduler import WorkerPassFailed, WorkerScheduler


class RetryDelayTests(unittest.TestCase):
    def test_exponential_from_base(self):
        policy = CleanupPolicy(max_attempts=5, retry_delay_seconds=60)
        self.assertEqual(
            [retry_delay_seconds(policy, n) for n in range(1, 5)],
            [60, 120, 240, 480],
        )

    def test_capped_at_one_hour(self):
        policy = CleanupPolicy(max_attempts=50, retry_delay_seconds=60)
        self.assertEqual(retry_delay_seconds(policy, 7), MAX_RETRY_DELAY_SECONDS)
        self.assertEqual(retry_delay_seconds(policy, 1000), MAX_RETRY_DELAY_SECONDS)

    def test_zero_delay(self):
        policy = CleanupPolicy(max_attempts=3, retry_delay_seconds=0)
        self.assertEqual(retry_delay_seconds(policy, 3), 0)

    def test_attempt_must_be_positive(self):
        with self.assertRaises(ValueError):
            retry_delay_seconds(CleanupPolicy(), 0)


class PolicyTests(unittest.TestCase):
    def test_rejects_invalid_values(self):
        for kwargs in (
            {"max_attempts": 0},
            {"retry_delay_seconds": -1},
            {"max_attempts": True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                CleanupPolicy(**kwargs)

    def test_from_env(self):
        saved = {
            key: os.environ.get(key)
            for key in (
                "CAPTURE_CLEANUP_MAX_ATTEMPTS",
                "CAPTURE_CLEANUP_RETRY_DELAY_SECONDS",
            )
        }
        try:
            os.environ["CAPTURE_CLEANUP_MAX_ATTEMPTS"] = "7"
            os.environ["CAPTURE_CLEANUP_RETRY_DELAY_SECONDS"] = "3"
            self.assertEqual(
                CleanupPolicy.from_env(),
                CleanupPolicy(max_attempts=7, retry_delay_seconds=3),
            )
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


class ManagedPathTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name).resolve()
        self.root = base / "captures"
        self.root.mkdir()
        self.outside = base / "outside.pcap"
        self.outside.write_bytes(b"x")

    def tearDown(self):
        self._tmp.cleanup()

    def test_accepts_file_inside_root(self):
        path = self.root / "a.pcap"
        path.write_bytes(b"x")
        self.assertEqual(managed_capture_path(str(path), self.root), path)

    def test_accepts_missing_file_inside_root(self):
        path = self.root / "gone.pcap"
        self.assertEqual(managed_capture_path(str(path), self.root), path)

    def test_rejections(self):
        link = self.root / "link.pcap"
        link.symlink_to(self.outside)
        directory = self.root / "sub"
        directory.mkdir()

        cases = {
            "vazio": "",
            "relativo": "captures/a.pcap",
            "fora da raiz": str(self.outside),
            "travessia": str(self.root / ".." / "outside.pcap"),
            "raiz": str(self.root),
            "ligação simbólica": str(link),
            "diretório": str(directory),
        }
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(UnsafeCapturePath):
                managed_capture_path(value, self.root)

    def test_message_does_not_leak_path(self):
        with self.assertRaises(UnsafeCapturePath) as ctx:
            managed_capture_path(str(self.outside), self.root)
        self.assertNotIn(str(self.outside), str(ctx.exception))


class SchedulerCleanupTests(unittest.TestCase):
    def test_cleanup_runs_last_in_every_pass(self):
        calls = []
        scheduler = WorkerScheduler()

        def make(name):
            def processor():
                calls.append(name)
                return False
            return processor

        for _ in range(2):
            scheduler.run_once(
                ingest_one=make("ingestion"),
                consume_modules=make("modules"),
                cleanup_files=make("cleanup"),
            )

        self.assertEqual(calls, [
            "modules", "ingestion", "cleanup",
            "ingestion", "modules", "cleanup",
        ])

    def test_cleanup_optional(self):
        self.assertTrue(WorkerScheduler().run_once(
            ingest_one=lambda: True,
            consume_modules=lambda: False,
        ))

    def test_cleanup_work_counts(self):
        self.assertTrue(WorkerScheduler().run_once(
            ingest_one=lambda: False,
            consume_modules=lambda: False,
            cleanup_files=lambda: True,
        ))

    def test_failures_isolated(self):
        calls = []

        def broken():
            calls.append("modules")
            raise RuntimeError("falha simulada")

        def cleanup():
            calls.append("cleanup")
            return True

        with self.assertLogs("ot-v2-worker", level="ERROR"):
            with self.assertRaises(WorkerPassFailed) as ctx:
                WorkerScheduler().run_once(
                    ingest_one=lambda: calls.append("ingestion") or False,
                    consume_modules=broken,
                    cleanup_files=cleanup,
                )

        self.assertEqual(calls, ["modules", "ingestion", "cleanup"])
        self.assertTrue(ctx.exception.did_work)
        self.assertEqual([name for name, _ in ctx.exception.failures], ["modules"])

    def test_cleanup_failure_after_main_queues(self):
        def broken():
            raise OSError("falha simulada")

        with self.assertLogs("ot-v2-worker", level="ERROR"):
            with self.assertRaises(WorkerPassFailed) as ctx:
                WorkerScheduler().run_once(
                    ingest_one=lambda: True,
                    consume_modules=lambda: False,
                    cleanup_files=broken,
                )

        self.assertTrue(ctx.exception.did_work)
        self.assertEqual([name for name, _ in ctx.exception.failures], ["cleanup"])


if __name__ == "__main__":
    unittest.main()
