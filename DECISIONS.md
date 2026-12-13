# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *(Your Name(s))*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** *(list cleaned files/commits in `.env` and `app/config.py`)*
* **TruffleHog active verification proof (temporary live secret + revocation):** *(document the temporary zero-privilege secret tested, verified detection, immediate revocation, return to `0 verified`, and why revocation always takes priority over history rewriting)*
* **`.gitleaks.toml` allowlist rationale:** *(justify scoping the allowlist strictly to the test fixture in `tests/test_api.py`)*

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** `GET /invoices/{invoice_id}/etag`, règle officielle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (`app/main.py`).
* **Source → Sink Analysis & Business Rationale:** la source n'est pas un secret : l'empreinte porte sur `invoice_id:amount:currency`, des données déjà renvoyées au client. Le sink `hashlib.md5` produit un ETag de cache HTTP, ni mot de passe, ni signature, ni contrôle d'intégrité. Une collision ferait au pire servir une version en cache. Le contrat CDN (32 caractères hexadécimaux) est imposé par `test_invoice_cache_etag_format` : passer à SHA-256 casserait le test. Décision : `usedforsecurity=False` + `# nosemgrep` limité à cette seule règle, avec justification, validateurs et date de revue (14/06/2027). Les 3 vraies failles (SQL, commande, YAML) sont corrigées et rejouées par `tests/test_security.py`.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** *(e.g. `fastapi` → `starlette`, `requests` → `urllib3`)*
* **Reachability assessment methodology:** *(how to verify whether a vulnerable function is actually reachable at runtime)*

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
