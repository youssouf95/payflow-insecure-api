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
* **Endpoint & Semgrep Rule ID:** `GET /invoices/{invoice_id}/etag` dans `app/main.py`. Règle officielle : `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`.
* **Source → Sink Analysis & Business Rationale:**
  * **Ce que Semgrep signale :** MD5 est un algorithme cassé. On sait créer deux contenus qui donnent la même empreinte (collision).
  * **Pourquoi ce n'est pas une faille ici :** MD5 ne protège rien. Il sert seulement à créer un ETag, une étiquette de cache HTTP qui indique si la facture a changé. Ce n'est ni un mot de passe, ni une signature. Les données hachées (numéro, montant, devise) ne sont pas secrètes.
  * **Risque réel :** une collision ferait au pire afficher une ancienne version en cache. Aucune donnée ne fuit et aucun accès n'est obtenu.
  * **Pourquoi on garde MD5 :** le CDN attend un ETag de 32 caractères, et le test `test_invoice_cache_etag_format` l'impose. Passer à SHA-256 casserait le test.
  * **Ce qu'on a fait :** `# nosemgrep` désactive seulement cette règle, sur cette seule ligne, avec une justification, les validateurs et une date de revue (13/06/2027).
  * **Les 3 vraies failles** (SQL, commande, YAML) sont corrigées, et `tests/test_security.py` vérifie que les attaques ne marchent plus.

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
