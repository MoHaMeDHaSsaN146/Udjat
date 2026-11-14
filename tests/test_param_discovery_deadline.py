import threading
import time
import unittest
from unittest.mock import patch

from app.collectors import param_discovery


class ParamDiscoveryDeadlineTests(unittest.TestCase):
    def test_miner_stops_probing_at_the_absolute_deadline(self):
        calls = []

        def slow_get(url):
            calls.append(url)
            time.sleep(0.05)
            return 200, "no reflection", None

        started = time.monotonic()
        with patch.object(param_discovery, "_get", side_effect=slow_get), \
                patch.object(param_discovery, "PROBE_WORKERS", 1), \
                patch.object(param_discovery, "SLEEP", 0):
            found, failures = param_discovery._miner(
                "http://example.test", "/", [f"p{i}" for i in range(40)],
                [1000], threading.Lock(), stop_at=started + 0.2)

        elapsed = time.monotonic() - started
        self.assertEqual(found, [])
        self.assertEqual(failures, [])
        self.assertLess(elapsed, 2.0)
        # The deadline, not the 40-name list, must terminate the work.
        self.assertLess(len(calls), 40)


if __name__ == "__main__":
    unittest.main()
