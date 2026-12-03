"""Test accounts belong to one project and one target — never global."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app import accounts, db
from app.models import Project


def _project(root: Path, name: str, root_target: str) -> Project:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    db_path = directory / "project.db"
    db.init_project_db(db_path)
    db.set_meta(db_path, "name", name)
    db.set_meta(db_path, "root_target", root_target)
    return Project(name=name, root_target=root_target, project_dir=directory,
                   db_path=db_path, scope_path=directory / ".scope")


class AccountRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project = _project(self.root, "alpha", "app.test")

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_get_list_and_remove(self):
        created = accounts.add_account(
            self.project, name="alice", role="owner", target="app.test",
            username="alice@example.test", notes="primary account")
        self.assertEqual(created["role"], "owner")
        self.assertEqual(created["target"], "app.test")
        self.assertEqual(accounts.get_account(self.project, "alice")["username"],
                         "alice@example.test")
        self.assertEqual(len(accounts.list_accounts(self.project)), 1)
        self.assertTrue(accounts.remove_account(self.project, "alice"))
        self.assertEqual(accounts.list_accounts(self.project), [])
        self.assertFalse(accounts.remove_account(self.project, "alice"))

    def test_role_vocabulary_is_enforced(self):
        with self.assertRaises(ValueError):
            accounts.add_account(self.project, name="x", role="superuser",
                                 target="app.test")

    def test_an_account_cannot_be_bound_to_another_program(self):
        # The whole point: a peer from one engagement must not be reusable on
        # a different program by a typo in the target.
        with self.assertRaises(ValueError):
            accounts.add_account(self.project, name="eve", role="peer",
                                 target="other.test")

    def test_a_subdomain_of_the_project_root_is_allowed(self):
        account = accounts.add_account(self.project, name="svc", role="peer",
                                       target="api.app.test")
        self.assertEqual(account["target"], "api.app.test")

    def test_target_is_normalised_to_a_host(self):
        account = accounts.add_account(self.project, name="web", role="owner",
                                       target="https://app.test:8443/login")
        self.assertEqual(account["target"], "app.test")

    def test_duplicate_name_is_refused(self):
        accounts.add_account(self.project, name="alice", role="owner",
                             target="app.test")
        with self.assertRaises(ValueError):
            accounts.add_account(self.project, name="alice", role="peer",
                                 target="app.test")

    def test_two_projects_are_isolated(self):
        other = _project(self.root, "beta", "beta.test")
        accounts.add_account(self.project, name="alice", role="owner",
                             target="app.test")
        self.assertEqual(accounts.list_accounts(other), [])
        # The same local name in the other project is a different account.
        accounts.add_account(other, name="alice", role="owner",
                             target="beta.test")
        self.assertEqual(accounts.get_account(other, "alice")["target"],
                         "beta.test")
        self.assertEqual(accounts.get_account(self.project, "alice")["target"],
                         "app.test")

    def test_accounts_for_matches_the_host_or_its_parent(self):
        accounts.add_account(self.project, name="alice", role="owner",
                             target="app.test")
        accounts.add_account(self.project, name="bob", role="peer",
                             target="api.app.test")
        names = [row["name"] for row in
                 accounts.accounts_for(self.project, "api.app.test")]
        self.assertEqual(names, ["alice", "bob"])
        self.assertEqual([row["name"] for row in
                          accounts.accounts_for(self.project, "app.test")],
                         ["alice"])
        self.assertEqual(accounts.accounts_for(self.project, "elsewhere.test"),
                         [])

    def test_pair_prefers_explicit_roles(self):
        accounts.add_account(self.project, name="peer1", role="peer",
                             target="app.test")
        accounts.add_account(self.project, name="owner1", role="owner",
                             target="app.test")
        owner, peer = accounts.pair(self.project, "app.test")
        self.assertEqual(owner["name"], "owner1")
        self.assertEqual(peer["name"], "peer1")

    def test_pair_returns_no_peer_when_only_one_account_exists(self):
        accounts.add_account(self.project, name="solo", role="owner",
                             target="app.test")
        owner, peer = accounts.pair(self.project, "app.test")
        self.assertEqual(owner["name"], "solo")
        self.assertIsNone(peer)

    def test_binding_to_an_unknown_session_is_refused(self):
        with self.assertRaises(ValueError):
            accounts.add_account(self.project, name="alice", role="owner",
                                 target="app.test", session="never-saved")

    def test_summary_counts_roles_and_targets(self):
        accounts.add_account(self.project, name="a", role="owner",
                             target="app.test")
        accounts.add_account(self.project, name="b", role="peer",
                             target="api.app.test")
        summary = accounts.summary(self.project)
        self.assertEqual(summary["accounts"], 2)
        self.assertEqual(summary["roles"]["owner"], 1)
        self.assertEqual(summary["roles"]["peer"], 1)
        self.assertEqual(summary["targets"], ["api.app.test", "app.test"])


if __name__ == "__main__":
    unittest.main()
