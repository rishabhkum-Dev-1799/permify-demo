"""billing-service: a Python (FastAPI) API whose authorization is delegated to Permify."""

from __future__ import annotations

import logging
import secrets
import threading

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from .authz import Authz, AuthzError

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("billing")

app = FastAPI(title="billing-service (Permify POC)")
az = Authz.from_env()

# In-memory "database" to keep the POC small; swap for your real DB.
_invoices: dict[str, dict] = {}
_lock = threading.Lock()


# --------------------------------------------------------------------------
# Authentication + authorization dependencies
# --------------------------------------------------------------------------

def current_user(x_user_id: str | None = Header(default=None)) -> str:
    """Stand-in for real authentication: trust the X-User-ID header.
    In production, verify a JWT here and return its `sub` claim."""
    if not x_user_id:
        raise HTTPException(status_code=401, detail="missing X-User-ID header")
    return x_user_id


def require(entity_type: str, path_param: str, permission: str):
    """FastAPI dependency: 403 unless the user has `permission` on the entity
    whose ID is in the path parameter `path_param`.

        @app.post("/invoices/{invoice_id}/pay",
                  dependencies=[Depends(require("invoice", "invoice_id", "pay"))])
    """
    def dependency(request: Request, user: str = Depends(current_user)) -> str:
        entity_id = request.path_params[path_param]
        try:
            allowed = az.check(entity_type, entity_id, permission, user)
        except AuthzError as exc:
            log.error("permission check failed: %s", exc)
            raise HTTPException(status_code=503, detail="authorization service unavailable")  # fail closed
        if not allowed:
            log.info("access denied user=%s entity=%s:%s permission=%s", user, entity_type, entity_id, permission)
            raise HTTPException(status_code=403, detail="forbidden")
        return user

    return dependency


# --------------------------------------------------------------------------
# Endpoints
# --------------------------------------------------------------------------

class InvoiceIn(BaseModel):
    amount: int = Field(gt=0, le=2_000_000_000)  # Permify integer attributes are int32
    description: str = ""


@app.get("/healthz")
def healthz() -> str:
    return "ok"


@app.post("/orgs/{org_id}/invoices", status_code=201)
def create_invoice(org_id: str, body: InvoiceIn,
                   user: str = Depends(require("organization", "org_id", "manage_billing"))) -> dict:
    inv = {"id": f"inv-{secrets.token_hex(6)}", "org_id": org_id, "amount": body.amount,
           "description": body.description, "status": "open", "created_by": user}
    with _lock:
        _invoices[inv["id"]] = inv
    try:
        # Link the invoice to its org and store the amount used by the payment rule.
        az.write(
            relationships=[("invoice", inv["id"], "org", "organization", org_id)],
            attributes=[("invoice", inv["id"], "amount", body.amount)],
        )
    except AuthzError as exc:
        with _lock:
            _invoices.pop(inv["id"], None)  # keep app data and Permify consistent
        log.error("write failed: %s", exc)
        raise HTTPException(status_code=502, detail="authorization service error")
    return inv


@app.get("/invoices")
def list_invoices(user: str = Depends(current_user)) -> list[dict]:
    try:
        ids = az.lookup("invoice", "view", user)
    except AuthzError as exc:
        log.error("lookup failed: %s", exc)
        raise HTTPException(status_code=503, detail="authorization service unavailable")
    with _lock:
        return sorted((_invoices[i] for i in ids if i in _invoices), key=lambda i: i["id"])


@app.get("/invoices/{invoice_id}", dependencies=[Depends(require("invoice", "invoice_id", "view"))])
def get_invoice(invoice_id: str) -> dict:
    with _lock:
        inv = _invoices.get(invoice_id)
    if not inv:
        raise HTTPException(status_code=404, detail="not found")
    return inv


@app.post("/invoices/{invoice_id}/pay")
def pay_invoice(invoice_id: str, user: str = Depends(require("invoice", "invoice_id", "pay"))) -> dict:
    with _lock:
        inv = _invoices.get(invoice_id)
        if not inv:
            raise HTTPException(status_code=404, detail="not found")
        inv["status"] = "paid"
        inv["paid_by"] = user
        return inv


@app.delete("/invoices/{invoice_id}", status_code=204,
            dependencies=[Depends(require("invoice", "invoice_id", "pay"))])
def delete_invoice(invoice_id: str) -> None:
    with _lock:
        if _invoices.pop(invoice_id, None) is None:
            raise HTTPException(status_code=404, detail="not found")
    try:
        az.delete_entity("invoice", invoice_id)
    except AuthzError as exc:
        log.error("delete failed: %s", exc)
        raise HTTPException(status_code=502, detail="authorization service error")
