"""Level 2: same flaw families, renamed routes, UUID objects and envelopes."""
from __future__ import annotations

import urllib.request
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .core import (cors_headers, graphql_schema, login_response, user_for)


def register(app: FastAPI, lab) -> None:
    @app.post("/portal/session/login")
    async def login(request: Request):
        body = await request.json()
        return login_response(str(body.get("username") or ""),
                              str(body.get("password") or ""),
                              field="access_token")

    @app.get("/portal/session")
    def session(request: Request):
        row = user_for(request, lab)
        return {"account": {"username": row["username"],
                            "tenant": row["tenant"], "role": row["role"]}}

    @app.get("/portal/assets/{ident}/telemetry")
    def telemetry(ident: str, request: Request):
        user_for(request, lab)
        row = lab.vehicle(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return {"asset": {"id": row["id"], "owner": row["owner"]},
                "reading": {"latitude": row["lat"], "longitude": row["lon"]}}

    @app.get("/api/v2/casefiles")
    def casefile(request: Request, case: str = ""):
        user_for(request, lab)
        row = lab.report(case)
        if row is None:
            raise HTTPException(status_code=404, detail="case not found")
        return {"case": {"id": row["id"], "owner": row["owner"]},
                "amount": {"total": row["total"]}}

    @app.get("/api/v2/orders/{ident}")
    def order(ident: str):
        row = lab.order(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="order not found")
        return {"order": {"id": row["id"], "owner": row["owner"],
                          "total": row["total"], "status": row["status"]},
                "customer": {"email": row["email"], "phone": row["phone"],
                              "fullName": "Alice Lab" if row["owner"] == "alice"
                              else "Bob Lab",
                              "address": row["address"]}}

    @app.get("/portal/media/{ident}")
    def media(ident: str, request: Request):
        user_for(request, lab)
        row = lab.video(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="media not found")
        return {"asset_id": row["id"],
                "_server": {"transcodeProfile": row["transcode_profile"],
                            "conversion": row["conversion_params"]}}

    @app.patch("/portal/media/{ident}")
    async def update_media(ident: str, request: Request):
        user_for(request, lab)
        row = lab.video(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="media not found")
        body = await request.json()
        server = body.get("_server") or {}
        profile = str((server or {}).get("transcodeProfile")
                      or row["transcode_profile"])
        lab.execute("UPDATE videos SET transcode_profile=? WHERE id=?",
                    (profile, ident))
        return {"asset_id": ident, "_server": {"transcodeProfile": profile}}

    @app.options("/backoffice/assets/{ident}")
    def backoffice(ident: str):
        return Response(status_code=405, headers={"Allow": "GET, PATCH"})

    @app.post("/api/v2/promo/redeem")
    async def redeem(request: Request):
        body = await request.json()
        code = str(body.get("coupon_code") or "")
        if "'" in code:
            return JSONResponse({"message": "database error"}, status_code=500)
        return JSONResponse({"message": "unknown promo"}, status_code=400)

    @app.post("/portal/integrations")
    async def integration(request: Request):
        body = await request.json()
        target = str(body.get("endpoint") or "")
        if not target.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="endpoint required")
        try:
            with urllib.request.urlopen(target, timeout=3) as response:
                return {"accepted": True,
                        "fetched": response.read(2000).decode("utf-8", "replace")}
        except Exception:
            return JSONResponse({"error": "fetch failed"}, status_code=502)

    @app.post("/portal/auth/reset")
    async def reset(request: Request):
        await request.json()
        return {"sent": True, "verification": {"code": "654321"}}

    @app.post("/portal/orders")
    async def create_order(request: Request):
        row = user_for(request, lab)
        body = await request.json()
        quantity = max(1, int(body.get("quantity") or 1))
        total = 40.0 * quantity
        ident = "ord-" + uuid.uuid4().hex[:10]
        lab.execute(
            "INSERT INTO orders VALUES (?,?,?,?,?,?,?,?)",
            (ident, row["username"], "alice@lab.test", "+20-100-000-0001",
             "1 Example Street, Cairo", total, "placed", quantity))
        return {"order": {"id": ident, "total": total, "quantity": quantity}}

    @app.patch("/portal/orders/{ident}")
    async def update_order(ident: str, request: Request):
        user_for(request, lab)
        row = lab.order(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="order not found")
        body = await request.json()
        quantity = int(body.get("qty") or row["quantity"])
        state = str(body.get("state") or row["status"])
        lab.execute("UPDATE orders SET quantity=?, status=? WHERE id=?",
                    (quantity, state, ident))
        if state.upper() == "RETURNED":
            wallet = lab.wallet(row["owner"])
            if wallet is not None:
                lab.execute("UPDATE wallets SET available_credit=? WHERE owner=?",
                            (wallet["available_credit"] + 40.0 * quantity,
                             row["owner"]))
        return {"id": ident, "state": state, "qty": quantity}

    @app.get("/portal/wallet")
    def wallet(request: Request):
        row = user_for(request, lab)
        wallet_row = lab.wallet(row["username"])
        return {"balance": wallet_row["available_credit"] if wallet_row else 0}

    @app.get("/api/Challenges")
    def challenges(request: Request):
        origin = request.headers.get("origin", "")
        return JSONResponse(
            {"data": [{"key": "lab", "solved": False}]},
            headers=cors_headers(origin, wildcard=True))

    @app.get("/api/graphql")
    def graphql(request: Request, query: str = ""):
        if "__schema" not in query:
            raise HTTPException(status_code=400, detail="unsupported query")
        return graphql_schema()

    @app.get("/login")
    def login_page(next: str = ""):
        if next:
            return RedirectResponse(next, status_code=302)
        return HTMLResponse("<html><body>level 2 login</body></html>")
