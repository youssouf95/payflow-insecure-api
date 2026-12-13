import hashlib
import re

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()

# Nom d'hote RFC 1123 : lettres, chiffres, tirets et points, 253 caracteres max.
HOSTNAME_PATTERN = re.compile(
    r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


class WebhookConfigPayload(BaseModel):
    config_yaml: str


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    # Requete parametree : merchant_id est envoye comme donnee, jamais comme SQL.
    cursor.execute(
        "SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = ?",
        (merchant_id,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    # Plus de shell : le "echo" ne faisait que recopier le texte, on le construit
    # en Python. Le nom d'hote est aussi valide (liste blanche RFC 1123).
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise HTTPException(status_code=400, detail="Invalid host name")
    return {"host": host, "status": "checked", "detail": f"Host check queued for {host}"}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    # safe_load ne construit que des types simples (dict, list, str, int...) :
    # une balise !!python/object ne peut plus executer de code.
    try:
        parsed = yaml.safe_load(payload.config_yaml)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=400, detail="Invalid YAML mapping") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Invalid YAML mapping")
    return {"status": "parsed", "config": parsed}


@app.get("/invoices/{invoice_id}/etag")
def get_invoice_cache_etag(invoice_id: str):
    """
    Computes a public HTTP cache ETag for an invoice header.
    Note: Used strictly for HTTP caching/deduplication, NOT for passwords or cryptographic integrity.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT invoice_id, amount, currency FROM invoices WHERE invoice_id = ?",
        (invoice_id,),
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_cache_key = f"{row['invoice_id']}:{row['amount']}:{row['currency']}"
    # Faux positif assume : l'ETag sert au cache HTTP, pas a la securite (pas de
    # mot de passe, pas de signature). Le CDN impose 32 caracteres hexadecimaux.
    # Valide par Youssouf et Dayen le 14/12/2026, a revoir le 14/06/2027.
    etag = hashlib.md5(raw_cache_key.encode("utf-8"), usedforsecurity=False).hexdigest()  # nosemgrep: python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5
    return {"invoice_id": invoice_id, "etag": etag}
