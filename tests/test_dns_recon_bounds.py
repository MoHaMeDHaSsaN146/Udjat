"""Regression tests for dns_recon PTR bounds and run-context propagation."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import runtime
from app.collectors import dns_recon
from app.models import Project


class DnsReconBoundsTests(unittest.TestCase):
    def test_ptr_lookup_budget_env_is_bounded(self):
        with mock.patch.dict(os.environ, {"UDJAT_DNS_PTR_LOOKUPS": "12"}):
            self.assertEqual(dns_recon._ptr_lookup_budget(), 12)
        with mock.patch.dict(os.environ, {"UDJAT_DNS_PTR_LOOKUPS": "-5"}):
            self.assertEqual(dns_recon._ptr_lookup_budget(), 0)
        with mock.patch.dict(os.environ, {"UDJAT_DNS_PTR_LOOKUPS": "bad"}):
            self.assertEqual(dns_recon._ptr_lookup_budget(),
                             dns_recon.PTR_LOOKUPS_DEFAULT)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("UDJAT_DNS_PTR_LOOKUPS", None)
            self.assertEqual(dns_recon._ptr_lookup_budget(),
                             dns_recon.PTR_LOOKUPS_DEFAULT)

    def test_ptr_workers_keep_project_dns_bucket(self):
        from app.budget_io import dns_bucket

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = Project(name="p", root_target="a.test",
                              project_dir=root, db_path=root / "project.db",
                              scope_path=root / ".scope")
            seen: list[str] = []

            def fake_call(_fn, _addr):
                seen.append(dns_bucket("127.0.0.1"))
                raise OSError("stop")

            token = runtime.current.set({"project": project})
            try:
                with mock.patch.object(dns_recon, "budget_dns_call",
                                       side_effect=fake_call):
                    dns_recon.ptr_sweep("192.0.2.1", cap=4)
            finally:
                runtime.current.reset(token)
        self.assertEqual(seen, ["dns:p:127.0.0.1"] * 4)

    def test_ip_cache_and_total_ptr_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = Project(name="p", root_target="a.test",
                              project_dir=root, db_path=root / "project.db",
                              scope_path=root / ".scope")
            asn_calls: list[str] = []
            ptr_calls: list[tuple[str, int]] = []

            def fake_asn(ip):
                asn_calls.append(ip)
                return None

            def fake_ptr(ip, cap=256):
                ptr_calls.append((ip, cap))
                return []

            with mock.patch.dict(os.environ,
                                 {"UDJAT_DNS_PTR_LOOKUPS": "3"}), \
                    mock.patch.object(dns_recon.scope, "check_or_raise",
                                      return_value=None), \
                    mock.patch.object(dns_recon, "check_axfr",
                                      return_value=[]), \
                    mock.patch.object(
                        dns_recon, "_prior_a_records",
                        return_value={"a.test": ["192.0.2.1"],
                                      "b.test": ["192.0.2.1"]}), \
                    mock.patch.object(dns_recon.db, "scan_hostnames",
                                      return_value=["a.test", "b.test"]), \
                    mock.patch.object(dns_recon, "asn_info",
                                      side_effect=fake_asn), \
                    mock.patch.object(dns_recon, "ptr_sweep",
                                      side_effect=fake_ptr), \
                    mock.patch.object(dns_recon, "_rrsets",
                                      return_value=[]):
                dns_recon.run(project, root)
        self.assertEqual(asn_calls, ["192.0.2.1"])
        self.assertEqual(ptr_calls, [("192.0.2.1", 3)])


if __name__ == "__main__":
    unittest.main()
