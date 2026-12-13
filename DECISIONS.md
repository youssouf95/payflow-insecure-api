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
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:**
  * **Direct vs transitive :** `fastapi` est une dépendance **directe** (on l'écrit dans `requirements.txt`). Elle installe `starlette`, une dépendance **transitive** (on ne l'a pas demandée). Avec `fastapi==0.109.0`, pip installait `starlette 0.35.1`, qui a 3 CVE HIGH (dont CVE-2024-47874).
  * **Le piège :** Trivy ne lit que ce qui est écrit dans le fichier. Starlette n'y était pas, donc le scan de départ ne l'a pas vue. On l'écrit maintenant dans `requirements-prod.txt` (`starlette==1.10.0`).
  * **Autre piège :** Trivy ne lit que `requirements.txt` et ne suit pas `-r`. On ajoute `TRIVY_FILE_PATTERNS` dans `trivy-fs.yml` pour qu'il lise aussi `requirements-prod.txt`.
* **Reachability assessment methodology:**
  * **Question posée :** est-ce que notre code appelle vraiment le paquet vulnérable ?
  * **`urllib3` (7 HIGH) :** c'est une dépendance de `requests`. On a cherché `import requests` dans `app/` : aucun résultat. La faille est donc **inatteignable**, et on a retiré les deux paquets. Même chose pour `python-multipart` et `jinja2` : l'appli ne reçoit et ne renvoie que du JSON.
  * **`starlette` :** **atteignable**, car chaque requête HTTP passe par Starlette. On l'a donc mise à jour.
  * **Résultat :** 28 CVE (12 HIGH) → 0 CVE. Aucune exception n'a été nécessaire dans `.trivyignore`.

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
