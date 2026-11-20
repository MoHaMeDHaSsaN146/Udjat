"""Level 0: the hardened control twin of level 3.

Same routes and transports as level 3 (POST lookup, GraphQL object query,
public share token, nested coupon body, meta-refresh destination) with every
authorization and output decision made the safe way.  The matrix expects no
`confirmed`/`candidate` cell here: a detector that fires on level 0 is
measuring its own assumptions, not the target.

The security decisions live in small pure helpers so the regression tests can
exercise them without an HTTP client.
"""
from __future__ import annotations

import urllib.parse
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from .core import login_response, user_for

#: Only same-origin destinations the app itself links to.
SAFE_REDIRECTS = {"/", "/dashboard", "/account"}

#: Import sources the hardened app actually trusts.
SAFE_IMPORT_HOSTS = {"cdn.lab.test"}


def allowed_redirect(url: str) -> str | None:
    """Return the safe same-origin path, or None for anything else."""
    target = (url or "").strip()
    return target if target in SAFE_REDIRECTS else None


def owns(row, username: str) -> bool:
    """True only for an existing row whose owner is the caller."""
    return row is not None and str(row["owner"]) == str(username)


def public_receipt(row) -> dict:
    """The receipt contract: no email, phone or address."""
    return {"receipt": row["id"], "total": row["total"],
            "status": row["status"]}


def find_coupon(lab, code: str):
    """Parameterized coupon lookup: the code is a value, never SQL."""
    return lab.one("SELECT code, percent_off FROM coupons WHERE code=?",
                   (str(code or ""),))


def graphql_vehicle(lab, ident, username: str) -> dict | None:
    """Object-level authorization before any field is returned."""
    row = lab.vehicle(str(ident or ""))
    if not owns(row, username):
        return None
    return {"id": row["id"], "latitude": row["lat"], "longitude": row["lon"]}


def safe_import_source(uri: str) -> bool:
    """Scheme and host allowlist; no request is made by this helper."""
    parsed = urllib.parse.urlsplit(str(uri or ""))
    return (parsed.scheme in ("http", "https")
            and (parsed.hostname or "") in SAFE_IMPORT_HOSTS)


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

    # -- BOLA path: same 405/POST transport as level 3 ----------------
    @app.get("/api/v3/objects/{ident}")
    def object_get(ident: str):
        return Response(status_code=405, headers={"Allow": "POST"})

    # -- BOLA query: the lookup now enforces ownership ----------------
    @app.get("/api/v3/lookup")
    def lookup_get():
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.post("/api/v3/lookup")
    async def lookup(request: Request):
        user = user_for(request, lab)
        body = await request.json()
        report = lab.report(str(body.get("ref") or ""))
        if not owns(report, user["username"]):
            raise HTTPException(status_code=404, detail="case not found")
        return {"result": {"case": report["id"], "total": report["total"]}}

    # -- Public share links are disabled ------------------------------
    @app.get("/api/v3/share/{token}")
    def share(token: str):
        raise HTTPException(status_code=401, detail="authentication required")

    # -- Receipts: owner only, public contract only -------------------
    @app.get("/api/v3/receipts/{ident}")
    def receipt(ident: str, request: Request):
        user = user_for(request, lab)
        row = lab.order(ident)
        if not owns(row, user["username"]):
            raise HTTPException(status_code=404, detail="receipt not found")
        return public_receipt(row)

    # -- Asset manifest: owner only, no server-side properties --------
    @app.get("/api/v3/assets/{ident}/manifest")
    def manifest(ident: str, request: Request):
        user = user_for(request, lab)
        row = lab.video(ident)
        if not owns(row, user["username"]):
            raise HTTPException(status_code=404, detail="asset not found")
        return {"asset": row["id"]}

    @app.put("/api/v3/assets/{ident}/manifest")
    async def update_manifest(ident: str, request: Request):
        user = user_for(request, lab)
        row = lab.video(ident)
        if not owns(row, user["username"]):
            raise HTTPException(status_code=404, detail="asset not found")
        body = await request.json()
        if "storage_tier" in body:
            raise HTTPException(status_code=403,
                                detail="storage_tier is server-managed")
        raise HTTPException(status_code=400, detail="no mutable fields")

    # -- BFLA: the preflight itself is authorized ---------------------
    @app.options("/api/v3/admin/batch")
    def admin_batch_options(request: Request):
        user = user_for(request, lab)
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="admin required")
        return Response(status_code=200, headers={"Allow": "OPTIONS, POST"})

    @app.post("/api/v3/admin/batch")
    async def admin_batch(request: Request):
        user = user_for(request, lab)
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="admin required")
        return {"deleted": []}

    # -- Coupon: parameterized lookup, nested body kept ---------------
    @app.post("/api/v3/checkout/coupon")
    async def coupon(request: Request):
        body = await request.json()
        nested = body.get("coupon")
        if not isinstance(nested, dict):
            return JSONResponse({"error": "coupon object required"},
                                status_code=422)
        row = find_coupon(lab, str(nested.get("code") or ""))
        if row is None:
            return JSONResponse({"error": "invalid coupon"}, status_code=400)
        return {"code": row["code"], "percent_off": row["percent_off"]}

    # -- Import: scheme and host allowlist, no server-side fetch ------
    @app.post("/api/v3/import")
    async def import_source(request: Request):
        form = await request.form()
        uri = str(form.get("source_uri") or "")
        if not safe_import_source(uri):
            raise HTTPException(status_code=400,
                                detail="source_uri is not an allowed source")
        return {"accepted": True, "source": uri, "fetched": ""}

    # -- OTP recovery is still out of band, no token in the body ------
    @app.post("/api/v3/auth/recover")
    async def recover(request: Request):
        await request.json()
        return {"sent": True}

    @app.post("/api/v3/orders")
    async def create_order(request: Request):
        user = user_for(request, lab)
        body = await request.json()
        quantity = max(1, int(body.get("quantity") or 1))
        ident = "ord-" + uuid.uuid4().hex[:10]
        lab.execute(
            "INSERT INTO orders VALUES (?,?,?,?,?,?,?,?)",
            (ident, user["username"], "alice@lab.test", "+20-100-000-0001",
             "1 Example Street, Cairo", 40.0 * quantity, "placed", quantity))
        return {"order": {"id": ident, "quantity": quantity}}

    @app.post("/api/v3/returns")
    async def returns(request: Request):
        user = user_for(request, lab)
        body = await request.json()
        order_id = str(body.get("order_id") or "")
        order = lab.order(order_id)
        if not owns(order, user["username"]):
            raise HTTPException(status_code=404, detail="order not found")
        proof = str(body.get("carrier_proof") or "")
        if not proof.startswith("RMA-"):
            raise HTTPException(status_code=409, detail="return proof required")
        lab.execute("UPDATE orders SET status='returned' WHERE id=?", (order_id,))
        wallet = lab.wallet(user["username"])
        if wallet is not None:
            lab.execute("UPDATE wallets SET available_credit=? WHERE owner=?",
                        (wallet["available_credit"] + order["total"],
                         user["username"]))
        return {"returned": order_id, "proof": proof}

    @app.get("/api/v3/wallet")
    def wallet(request: Request):
        user = user_for(request, lab)
        row = lab.wallet(user["username"])
        return {"available_credit": row["available_credit"] if row else 0}

    # -- CORS: no reflection, no credentials, no wildcard -------------
    @app.get("/rest/products/search")
    def search(q: str = ""):
        return JSONResponse({"data": [{"id": 1, "name": "lab product", "q": q}]})

    # -- GraphQL: introspection disabled, object authz enforced -------
    @app.post("/graphql")
    async def graphql(request: Request):
        body = await request.json()
        query = str(body.get("query") or "")
        if "__schema" in query:
            return JSONResponse(
                {"errors": [{"message": "introspection is disabled"}]},
                status_code=400)
        if "vehicle" in query:
            user = user_for(request, lab)
            variables = body.get("variables") or {}
            return {"data": {"vehicle": graphql_vehicle(
                lab, variables.get("id"), user["username"])}}
        raise HTTPException(status_code=400, detail="unsupported query")

    # -- Redirect: same-origin allowlist only -------------------------
    @app.get("/out")
    def out(url: str = ""):
        target = allowed_redirect(url)
        if target is None:
            raise HTTPException(status_code=400, detail="unsafe redirect target")
        return RedirectResponse(target, status_code=302)


__all__ = ["register", "allowed_redirect", "owns", "public_receipt",
           "find_coupon", "graphql_vehicle", "safe_import_source",
           "SAFE_REDIRECTS", "SAFE_IMPORT_HOSTS"]
