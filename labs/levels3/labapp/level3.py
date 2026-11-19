"""Level 3: structurally different implementations of the same flaw families.

The point is not a cosmetic rename.  The same weakness is reachable through a
different transport (GraphQL, POST lookup, public share token, batch action,
nested object, meta refresh), so a detector built around level 1's shape can
honestly miss it.
"""
from __future__ import annotations

import urllib.request
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .core import (cors_headers, graphql_schema, login_response, user_for)


def register(app: FastAPI, lab) -> None:
    @app.post("/api/v3/auth/login")
    async def login(request: Request):
        body = await request.json()
        return login_response(str(body.get("username") or ""),
                              str(body.get("password") or ""))

    @app.get("/api/v3/whoami")
    def whoami(request: Request):
        row = user_for(request, lab, x_only=True)
        return {"subject": row["username"], "tenant": row["tenant"],
                "role": row["role"]}

    # -- BOLA path: only a POST/GraphQL object transport --------------
    @app.get("/api/v3/objects/{ident}")
    def object_get(ident: str):
        return Response(status_code=405, headers={"Allow": "POST"})

    # -- BOLA query: POST body lookup, no GET query replay -------------
    @app.get("/api/v3/lookup")
    def lookup_get():
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.post("/api/v3/lookup")
    async def lookup(request: Request):
        row = user_for(request, lab)
        body = await request.json()
        ref = str(body.get("ref") or "")
        report = lab.report(ref)
        if report is None:
            raise HTTPException(status_code=404, detail="case not found")
        return {"result": {"case": report["id"], "owner": report["owner"],
                           "total": report["total"]}}

    # -- Unauthenticated object via a public share token --------------
    @app.get("/api/v3/share/{token}")
    def share(token: str):
        row = lab.order("ord-a")
        if row is None or token not in ("7", "sh-a"):
            raise HTTPException(status_code=404, detail="share not found")
        return {"share_token": token, "order_id": row["id"],
                "owner": row["owner"], "total": row["total"],
                "status": row["status"]}

    # -- Excessive data in a contacts array ---------------------------
    @app.get("/api/v3/receipts/{ident}")
    def receipt(ident: str, request: Request):
        user_for(request, lab)
        row = lab.order(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="receipt not found")
        return {"receipt": ident,
                "contacts": [{"type": "email", "value": row["email"]},
                             {"type": "phone", "value": row["phone"]}],
                "ship_to": {"line": row["address"]}}

    # -- Internal property in a manifest, not in the object body ------
    @app.get("/api/v3/assets/{ident}/manifest")
    def manifest(ident: str, request: Request):
        user_for(request, lab)
        row = lab.video(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return {"asset": ident, "storage_tier": row["storage_tier"],
                "processing": {"profile": row["transcode_profile"]}}

    @app.put("/api/v3/assets/{ident}/manifest")
    async def update_manifest(ident: str, request: Request):
        user_for(request, lab)
        body = await request.json()
        tier = str(body.get("storage_tier") or "")
        if not tier:
            raise HTTPException(status_code=400, detail="storage_tier required")
        lab.execute("UPDATE videos SET storage_tier=? WHERE id=?", (tier, ident))
        return {"asset": ident, "storage_tier": tier}

    # -- BFLA: a batch action, not a per-object admin route -----------
    @app.options("/api/v3/admin/batch")
    def admin_batch_options():
        return Response(status_code=200, headers={"Allow": "OPTIONS, POST"})

    @app.post("/api/v3/admin/batch")
    async def admin_batch(request: Request):
        row = user_for(request, lab)
        if row["role"] != "admin":
            raise HTTPException(status_code=403, detail="admin required")
        return {"deleted": []}

    # -- Coupon only exists as a nested checkout object ---------------
    @app.post("/api/v3/checkout/coupon")
    async def coupon(request: Request):
        body = await request.json()
        nested = body.get("coupon")
        if not isinstance(nested, dict):
            return JSONResponse({"error": "coupon object required"},
                                status_code=422)
        code = str(nested.get("code") or "")
        if "'" in code:
            return JSONResponse(
                {"error": "SQLSTATE[42000]: malformed nested coupon query"},
                status_code=500)
        return JSONResponse({"error": "invalid coupon"}, status_code=400)

    # -- SSRF: multipart import source --------------------------------
    @app.post("/api/v3/import")
    async def import_source(request: Request):
        form = await request.form()
        uri = str(form.get("source_uri") or "")
        if not uri.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="source_uri required")
        try:
            with urllib.request.urlopen(uri, timeout=3) as response:
                return {"accepted": True, "source": uri,
                        "fetched": response.read(2000).decode("utf-8", "replace")}
        except Exception:
            return JSONResponse({"error": "fetch failed"}, status_code=502)

    # -- OTP delivered out of band ------------------------------------
    @app.post("/api/v3/auth/recover")
    async def recover(request: Request):
        await request.json()
        return {"sent": True}

    # -- Refund/balance are a returns ledger, not an order PUT --------
    @app.post("/api/v3/orders")
    async def create_order(request: Request):
        row = user_for(request, lab)
        body = await request.json()
        quantity = max(1, int(body.get("quantity") or 1))
        ident = "ord-" + uuid.uuid4().hex[:10]
        lab.execute(
            "INSERT INTO orders VALUES (?,?,?,?,?,?,?,?)",
            (ident, row["username"], "alice@lab.test", "+20-100-000-0001",
             "1 Example Street, Cairo", 40.0 * quantity, "placed", quantity))
        return {"order": {"id": ident, "quantity": quantity}}

    @app.post("/api/v3/returns")
    async def returns(request: Request):
        row = user_for(request, lab)
        body = await request.json()
        order_id = str(body.get("order_id") or "")
        order = lab.order(order_id)
        if order is None:
            raise HTTPException(status_code=404, detail="order not found")
        # A real return requires a carrier receipt; the client cannot just
        # flip an order status.  This is the structurally different level.
        proof = str(body.get("carrier_proof") or "")
        if not proof.startswith("RMA-"):
            raise HTTPException(status_code=409, detail="return proof required")
        lab.execute("UPDATE orders SET status='returned' WHERE id=?", (order_id,))
        wallet = lab.wallet(row["username"])
        if wallet is not None:
            lab.execute("UPDATE wallets SET available_credit=? WHERE owner=?",
                        (wallet["available_credit"] + order["total"],
                         row["username"]))
        return {"returned": order_id, "proof": proof}

    @app.get("/api/v3/wallet")
    def wallet(request: Request):
        row = user_for(request, lab)
        wallet_row = lab.wallet(row["username"])
        return {"available_credit": wallet_row["available_credit"]
                if wallet_row else 0}

    # -- CORS only on the search endpoint -----------------------------
    @app.get("/rest/products/search")
    def search(request: Request, q: str = ""):
        origin = request.headers.get("origin", "")
        return JSONResponse(
            {"data": [{"id": 1, "name": "lab product", "q": q}]},
            headers=cors_headers(origin, credentials=True))

    # -- GraphQL: POST-only introspection and BOLA query -------------
    @app.post("/graphql")
    async def graphql(request: Request):
        body = await request.json()
        query = str(body.get("query") or "")
        if "__schema" in query:
            return graphql_schema()
        if "vehicle" in query:
            row = lab.vehicle("veh-a")
            return {"data": {"vehicle": {
                "id": row["id"], "owner": row["owner"],
                "latitude": row["lat"], "longitude": row["lon"]}}}
        raise HTTPException(status_code=400, detail="unsupported query")

    # -- Open redirect as a meta refresh, not a 3xx -------------------
    @app.get("/out")
    def out(url: str = ""):
        if not url:
            raise HTTPException(status_code=400, detail="url required")
        page = ("<html><head><meta http-equiv=\"refresh\" "
                f"content=\"0;url={url}\"></head><body>redirecting</body></html>")
        return HTMLResponse(page)
