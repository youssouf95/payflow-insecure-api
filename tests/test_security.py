"""Tests de non-regression C2 : les attaques corrigees ne doivent plus fonctionner."""
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_sql_injection_returns_no_foreign_rows():
    # Avant : WHERE merchant_id = '' OR '1'='1' renvoyait les 3 transactions.
    response = client.get("/transactions/' OR '1'='1")
    assert response.status_code == 200
    assert response.json()["count"] == 0


def test_command_injection_is_rejected():
    # Avant : le shell executait "id" apres le point-virgule.
    response = client.get("/diagnostics/check-host", params={"host": "x; id"})
    assert response.status_code == 400


def test_command_substitution_is_rejected():
    response = client.get("/diagnostics/check-host", params={"host": "$(whoami)"})
    assert response.status_code == 400


def test_yaml_python_object_is_rejected():
    # Avant : yaml.Loader executait la commande et renvoyait sa sortie (200).
    # On utilise check_output dans un dict : avec os.system, le code renvoie 0
    # (pas un dict), l'ancienne API repondait donc 400 APRES avoir execute la commande.
    payload = "cmd: !!python/object/apply:subprocess.check_output [['echo', 'pwned']]"
    response = client.post("/webhooks/parse-config", json={"config_yaml": payload})
    assert response.status_code == 400
    assert "pwned" not in response.text