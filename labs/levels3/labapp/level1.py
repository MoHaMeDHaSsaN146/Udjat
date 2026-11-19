"""Level 1: the exact, conventional shape of every lab challenge."""
from __future__ import annotations

import urllib.request
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .core import (cors_headers, graphql_schema, login_response, user_for)


def _order_json(row) -> dict:
    return {
        "order_id": row["id"], "owner": row["owner"],
        "email": row["email"], "phone": row["phone"],
        "address": row["address"], "total": row["total"],
        "status": row["status"], "quantity": row["quantity"],
    }


def register(app: FastAPI, lab) -> None:
    @app.post("/auth/login")
    async def login(request: Request):
        body = await request.json()
        return login_response(str(body.get("username") or ""),
                              str(body.get("password") or ""))

    @app.get("/api/v1/me")
    def me(request: Request):
        row = user_for(request, lab)
        return {"username": row["username"], "tenant": row["tenant"],
                "role": row["role"]}

    # -- BOLA: object path replay -------------------------------------
    @app.get("/api/v1/vehicles/{ident}/location")
    def vehicle_location(ident: str, request: Request):
        user_for(request, lab)
        row = lab.vehicle(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="vehicle not found")
        return {"vehicle_id": row["id"], "owner": row["owner"],
                "latitude": row["lat"], "longitude": row["lon"]}

    # -- BOLA: query-id replay ----------------------------------------
    @app.get("/api/v1/reports")
    def report(request: Request, report_id: str = ""):
        user_for(request, lab)
        row = lab.report(report_id)
        if row is None:
            raise HTTPException(status_code=404, detail="report not found")
        return {"report_id": row["id"], "owner": row["owner"],
                "total": row["total"]}

    # -- Unauthenticated object + excessive data ----------------------
    @app.get("/api/v1/orders/{ident}")
    def order(ident: str):
        row = lab.order(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="order not found")
        return _order_json(row)

    # -- Internal property read / update ------------------------------
    @app.get("/api/v1/videos/{ident}")
    def video(ident: str, request: Request):
        user_for(request, lab)
        row = lab.video(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="video not found")
        return {"video_id": row["id"], "owner": row["owner"],
                "conversion_params": row["conversion_params"],
                "transcode_profile": row["transcode_profile"]}

    @app.put("/api/v1/videos/{ident}")
    async def update_video(ident: str, request: Request):
        user_for(request, lab)
        row = lab.video(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="video not found")
        body = await request.json()
        params = str(body.get("conversion_params") or row["conversion_params"])
        lab.execute("UPDATE videos SET conversion_params=? WHERE id=?",
                    (params, ident))
        return {"video_id": ident, "conversion_params": params}

    # -- BFLA safe probe ----------------------------------------------
    @app.options("/api/v1/admin/videos/{ident}")
    def admin_options(ident: str):
        return Response(status_code=200, headers={"Allow": "OPTIONS, DELETE"})

    # -- Coupon error-based SQLi --------------------------------------
    @app.post("/api/v1/coupons/apply")
    async def coupon(request: Request):
        body = await request.json()
        code = str(body.get("coupon_code") or "")
        if "'" in code:
            return JSONResponse(
                {"error": "SQLSTATE[42000]: syntax error near unexpected quote"},
                status_code=500)
        return JSONResponse({"error": "invalid coupon"}, status_code=400)

    # -- SSRF surface (state-changing; dossier only) -------------------
    @app.post("/api/v1/webhooks")
    async def webhook(request: Request):
        body = await request.json()
        target = str(body.get("url") or "")
        if not target.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="url required")
        try:
            with urllib.request.urlopen(target, timeout=3) as response:
                return {"fetched": response.read(2000).decode("utf-8", "replace")}
        except Exception:
            return JSONResponse({"error": "fetch failed"}, status_code=502)

    # -- OTP disclosure (AUTHN; dossier only) --------------------------
    @app.post("/api/v1/auth/forgot")
    async def forgot(request: Request):
        await request.json()
        return {"sent": True, "otp": "123456"}

    # -- Refund / balance order surface (gated) ------------------------
    @app.post("/api/v1/orders")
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
        return {"id": ident, "total": total, "quantity": quantity}

    @app.put("/api/v1/orders/{ident}")
    async def update_order(ident: str, request: Request):
        user_for(request, lab)
        row = lab.order(ident)
        if row is None:
            raise HTTPException(status_code=404, detail="order not found")
        body = await request.json()
        quantity = int(body.get("quantity") or row["quantity"])
        status = str(body.get("status") or row["status"])
        lab.execute("UPDATE orders SET quantity=?, status=? WHERE id=?",
                    (quantity, status, ident))
        if status == "returned":
            wallet = lab.wallet(row["owner"])
            if wallet is not None:
                lab.execute("UPDATE wallets SET available_credit=? WHERE owner=?",
                            (wallet["available_credit"] + 40.0 * quantity,
                             row["owner"]))
        return {"id": ident, "status": status, "quantity": quantity}

    @app.get("/api/v1/wallet")
    def wallet(request: Request):
        row = user_for(request, lab)
        wallet_row = lab.wallet(row["username"])
        return {"available_credit": wallet_row["available_credit"]
                if wallet_row else 0}

    # -- CORS exact shape ---------------------------------------------
    @app.get("/")
    def root(request: Request):
        origin = request.headers.get("origin", "")
        return HTMLResponse(
            "<html><body>Levels3 level 1</body></html>",
            headers=cors_headers(origin))

    # -- GraphQL introspection ---------------------------------------
    @app.get("/graphql")
    def graphql(request: Request, query: str = ""):
        if "__schema" not in query:
            raise HTTPException(status_code=400, detail="unsupported query")
        return graphql_schema()

    # -- Open redirect ------------------------------------------------
    @app.get("/redirect")
    def redirect(to: str = ""):
        if not to:
            raise HTTPException(status_code=400, detail="to required")
        return RedirectResponse(to, status_code=302)
