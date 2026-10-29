"""Unit tests for app/chains.py — the dependency contract, not the YAML.

The tests that matter here are the negative ones: a chain must be unable to
express co-occurrence, must refuse to fire when the disclosed value does not
reach the second step, and must have no execution path at all.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import chains  # noqa: E402


def finding(fid: int, host: str, path: str, *, formats=(), hints=None,
            headers=None, status=200, params=()):
    return {
        "id": fid, "hostname": host, "value": f"{host}{path}",
        "endpoint_path": path, "kind": "endpoint", "category": "config",
        "raw_json": json.dumps({"response": {"anon": {
            "status": status, "formats": list(formats),
            "headers": {name: "x" for name in (headers or {})},
            "params": list(params), "json_keys": [],
            "hints": hints or {},
        }}}),
    }


def spec(**over):
    data = {
        "id": "chain-demo",
        "title": "demo",
        "category": "CONFIG",
        "steps": [
            {"id": "leak", "label": "config leak",
             "where": {"path": "/actuator/env"},
             "playbook": "spring-config",
             "discloses": {"name": "db", "kind": "host"}},
            {"id": "db", "label": "database",
             "where": {"host": "10.4.2.9"},
             "playbook": "mongo-http"},
        ],
        "links": [{"from_step": "leak", "from_name": "db", "to_step": "db",
                   "op": "host_eq"}],
    }
    data.update(over)
    return chains.ChainSpec(**data)


class SpecValidation(unittest.TestCase):
    def test_linkless_chain_is_rejected(self):
        with self.assertRaises(Exception):
            spec(links=[])

    def test_auto_try_true_is_rejected(self):
        with self.assertRaises(Exception):
            spec(auto_try=True)

    def test_backward_link_is_rejected(self):
        with self.assertRaises(Exception):
            spec(links=[{"from_step": "db", "from_name": "db", "to_step": "leak",
                         "op": "host_eq"}])

    def test_undeclared_disclosure_is_rejected(self):
        with self.assertRaises(Exception):
            spec(links=[{"from_step": "leak", "from_name": "other",
                         "to_step": "db", "op": "host_eq"}])

    def test_empty_predicate_is_rejected(self):
        with self.assertRaises(Exception):
            chains.Where()


class Matching(unittest.TestCase):
    def setUp(self):
        self.leak = finding(1, "app.example", "/actuator/env",
                            formats=["spring-config-server"],
                            hints={"hosts": [{"host": "10.4.2.9", "port": 27017,
                                              "key": "spring.data.mongodb.uri"}]})
        self.pivot = finding(2, "10.4.2.9", "/", headers=["x-mongodb"])
        self.scores = {(1, "spring-config"): 0.62, (2, "mongo-http"): 0.55}

    def test_dependency_verifies(self):
        matches = chains.match_chains([spec()], [self.leak, self.pivot],
                                      self.scores)
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m.hosts, ["10.4.2.9", "app.example"])
        self.assertAlmostEqual(m.score, 1 - (1 - 0.62) * (1 - 0.55), places=4)
        self.assertEqual(m.links[0]["value"], "10.4.2.9")

    def test_missing_pivot_host_does_not_fire(self):
        other = finding(2, "10.4.2.10", "/")
        self.assertEqual(chains.match_chains([spec()], [self.leak, other],
                                             self.scores), [])

    def test_disclosure_absent_does_not_fire(self):
        leak = finding(1, "app.example", "/actuator/env")
        self.assertEqual(chains.match_chains([spec()], [leak, self.pivot],
                                             self.scores), [])

    def test_step_without_recognised_playbook_does_not_fire(self):
        # A chain may not introduce evidence the matcher refused: no score
        # entry for the pivot step means the engine never suggested it.
        self.assertEqual(chains.match_chains([spec()], [self.leak, self.pivot],
                                             {(1, "spring-config"): 0.62}), [])

    def test_host_suffix_matches_subdomain(self):
        leak = finding(1, "app.example", "/actuator/env",
                       hints={"hosts": [{"host": "redis-01", "port": None,
                                         "key": "redis_host"}]})
        pivot = finding(2, "redis-01.cache.svc.cluster.local", "/")
        chain = spec(links=[{"from_step": "leak", "from_name": "db",
                             "to_step": "db", "op": "host_fqdn"}],
                     steps=[{"id": "leak", "label": "leak",
                             "where": {"path": "/actuator/env"},
                             "playbook": "spring-config",
                             "discloses": {"name": "db", "kind": "host"}},
                            {"id": "db", "label": "cache",
                             "where": {"header": "x-redis"},
                             "playbook": "mongo-http"}])
        pivot["raw_json"] = json.dumps({"response": {"anon": {
            "status": 200, "formats": [], "headers": {"x-redis": "1"},
            "params": [], "json_keys": [], "hints": {}}}})
        matches = chains.match_chains([chain], [leak, pivot], self.scores)
        self.assertEqual(len(matches), 1)

    def test_path_suffix_link_for_traceback(self):
        trace = finding(1, "app.example", "/api/orders/1",
                        formats=["stack-trace"],
                        hints={"files": ["/srv/app/config/settings.py"]})
        served = finding(2, "app.example", "/config/settings.py",
                         headers=["content-disposition"])
        chain = chains.ChainSpec(
            id="chain-trace", title="t", category="INFO",
            steps=[
                {"id": "trace", "label": "trace",
                 "where": {"format": "stack-trace"},
                 "playbook": "stack-trace-detector",
                 "discloses": {"name": "file", "kind": "file"}},
                {"id": "served", "label": "served file",
                 "where": {"path": r"^/config/settings\.py$"}}],
            links=[{"from_step": "trace", "from_name": "file",
                    "to_step": "served", "op": "path_suffix"}])
        matches = chains.match_chains([chain], [trace, served],
                                      {(1, "stack-trace-detector"): 0.6})
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].links[0]["value"],
                         "/srv/app/config/settings.py")

    def test_credential_disclosure_is_names_only(self):
        leak = finding(1, "app.example", "/env",
                       hints={"cred_keys": ["aws_secret_access_key"]})
        chain = chains.ChainSpec(
            id="chain-cred", title="t", category="CONFIG",
            steps=[{"id": "leak", "label": "l", "where": {"path": "/env"},
                    "playbook": "dot-env",
                    "discloses": {"name": "cred", "kind": "cred"}},
                   {"id": "use", "label": "u", "where": {"host": "10.4.2.9"}}],
            links=[{"from_step": "leak", "from_name": "cred",
                    "to_step": "use", "op": "host_eq"}])
        # cred link cannot verify a host — proves the kind is not free-form
        self.assertEqual(chains.match_chains([chain], [leak], {}), [])
        obs = chains.observe(leak)
        self.assertEqual(chains._disclosed(chain.steps[0], obs),
                         ["aws_secret_access_key"])


class NoExecutionPath(unittest.TestCase):
    def test_module_does_not_import_the_executor(self):
        source = Path(chains.__file__).read_text(encoding="utf-8")
        # Call-shaped, not mention-shaped: the docstring is allowed to NAME
        # the executor it deliberately does not use.
        for forbidden in ("run_check(", "from app import checks",
                          "import requests", "urllib.request.urlopen",
                          "subprocess."):
            self.assertNotIn(forbidden, source,
                             f"chains.py must not reference {forbidden}")


class Persistence(unittest.TestCase):
    def test_list_recorded_on_empty_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(chains.list_recorded(Path(tmp) / "x.db"), [])


if __name__ == "__main__":
    unittest.main()
