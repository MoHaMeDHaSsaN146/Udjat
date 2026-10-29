"""Exercise the API embedding provider end-to-end against a local stand-in.

This is NOT a quality measurement. It answers a narrower question that can be
answered on this machine: does the API code path work — request shape, batching,
disk cache, provider name, and the failure path that must fall back to the tier
order — before anyone spends money on real vectors.

Why a stand-in instead of the real provider: there is no `EMBED_API_KEY`,
`EMBED_API_BASE` or `EMBED_MODEL` in the environment, no local model, and no
Ollama on this machine (all checked, see REPORT §4.0). The comparison the round
asks for — lexical-v2 vs a real semantic embedder on the same nine reorders —
cannot run without a credential, so this script verifies everything that can be
verified without one and prints what the real run would cost.

The stub serves `POST /v1/embeddings` with deterministic pseudo-vectors derived
from the text, which is enough to prove batching and caching and is explicitly
NOT enough to rank classes.

    python labs/disambig/api_provider_check.py
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402
from app.disambiguation import embed as embed_mod  # noqa: E402
from app.disambiguation.rerank import Disambiguator, rerank_all  # noqa: E402
from app.disambiguation.schema import load_corpus  # noqa: E402

DIM = 64
CALLS: list[dict] = []


def pseudo_vector(text: str) -> list[float]:
    """Deterministic, content-dependent, and deliberately not semantic."""
    digest = hashlib.sha256(text.encode()).digest()
    raw = [(digest[i % len(digest)] - 128) / 128.0 for i in range(DIM)]
    norm = sum(v * v for v in raw) ** 0.5 or 1.0
    return [v / norm for v in raw]


class Stub(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (stdlib naming)
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        CALLS.append({"path": self.path, "model": body.get("model"),
                      "batch": len(body.get("input") or []),
                      "auth": bool(self.headers.get("Authorization"))})
        if "/fail" in self.path:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"error":"stub failure"}')
            return
        rows = [{"index": i, "embedding": pseudo_vector(text)}
                for i, text in enumerate(body.get("input") or [])]
        payload = json.dumps({"data": rows, "model": body.get("model")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        return


def main() -> int:
    ids = {pb.id for pb in pe.load_playbooks()}
    entries, problems = load_corpus(known_classes=ids)
    cache = ROOT / "labs" / "disambig" / ".embed-cache-stub.json"
    if cache.exists():
        cache.unlink()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}/v1"
    print(f"stub provider on {base}")

    try:
        provider = embed_mod.APIEmbedder(base, "stub-model", "test-key",
                                         cache_path=cache)
        print(f"provider name: {provider.name}")

        # 1. one batch for the whole corpus, with auth and model in the body
        layer = Disambiguator(provider, entries)
        ok = layer.prepare()
        print(f"prepare(): {ok}  error={layer.error!r}")
        print(f"calls after corpus: {CALLS}")
        assert ok and CALLS and CALLS[0]["batch"] == len(entries)
        assert CALLS[0]["model"] == "stub-model" and CALLS[0]["auth"]

        # 2. a second layer over the same corpus is served from the cache
        before = len(CALLS)
        Disambiguator(provider, entries).prepare()
        print(f"calls after second prepare: {len(CALLS)} (delta {len(CALLS) - before})")
        assert len(CALLS) == before, "cache miss on an unchanged corpus"

        # 3. the failure path: HTTP 500 must raise, and the layer must fall back
        broken = embed_mod.APIEmbedder(base + "/fail", "stub-model", "test-key",
                                       cache_path=cache)
        try:
            broken.embed(["anything"])
            raise AssertionError("a 500 must raise EmbedError, not fall back silently")
        except embed_mod.EmbedError as exc:
            print(f"500 -> EmbedError: {str(exc)[:70]}")
        class Sug:
            def __init__(self, pid, score):
                self.playbook_id, self.score, self.finding_id = pid, score, 1
                self.matched = ()
        finding = {"id": 1, "endpoint_path": "/probe", "raw_json": {}}
        group = [Sug("a", 0.50), Sug("b", 0.50)]
        out, decision = Disambiguator(broken, entries).rerank(finding, group)
        print(f"fallback reason: {decision.reason}")
        print(f"order unchanged: {[s.playbook_id for s in out] == ['a', 'b']}")
        assert not decision.applied and decision.reason.startswith("fallback")

        # 4. cost model for a real run
        data = json.loads((ROOT / "labs/matrix-all/results-disambig-baseline.json")
                          .read_text(encoding="utf-8"))
        bands = 0
        for row in data["rows"]:
            for route in (row.get("routes") or {}).values():
                plays = route.get("suggestions") or []
                if len(plays) < 2:
                    continue
                top = max(s["score"] for s in plays)
                if len([s for s in plays if top - s["score"] <= 0.05]) >= 2:
                    bands += 1
        corpus_chars = sum(len(e.evidence) for e in entries)
        tokens = corpus_chars // 4 + bands * 40
        print("\n-- cost of one full 561-route pass --")
        print(f"  corpus texts      {len(entries)} (cached after the first pass)")
        print(f"  finding texts     {bands} (one per near-tie band)")
        print(f"  HTTP calls        {1 + bands}")
        print(f"  approx tokens     {tokens} (corpus {corpus_chars // 4} + findings {bands * 40})")
        print(f"  at $0.02 / 1M     ${tokens / 1_000_000 * 0.02:.6f}")
        print(f"  at $0.13 / 1M     ${tokens / 1_000_000 * 0.13:.6f}")
        if problems:
            print(f"\ncorpus problems: {problems}")
        print("\nOK: the API path, the cache and the fallback all behave; "
              "ranking quality is NOT measured here.")
    finally:
        server.shutdown()
        server.server_close()
        if cache.exists():
            cache.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
