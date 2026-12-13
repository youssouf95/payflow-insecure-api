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
* **Concrete example from this repository:**
  * **Direct vs transitive :** `fastapi` est une dépendance **directe** (on l'écrit dans `requirements.txt`). Elle installe `starlette`, une dépendance **transitive** (on ne l'a pas demandée). Avec `fastapi==0.109.0`, pip installait `starlette 0.35.1`, qui a 3 CVE HIGH (dont CVE-2024-47874).
  * **Le piège :** Trivy ne lit que ce qui est écrit dans le fichier. Starlette n'y était pas, donc le scan de départ ne l'a pas vue. On l'écrit maintenant dans `requirements-prod.txt` (`starlette==1.10.0`).
  * **Autre piège :** Trivy ne lit que `requirements.txt` et ne suit pas `-r`. On ajoute `TRIVY_FILE_PATTERNS` dans `trivy-fs.yml` pour qu'il lise aussi `requirements-prod.txt`.
* **Reachability assessment methodology:**
  * **Question posée :** est-ce que notre code appelle vraiment le paquet vulnérable ?
  * **`urllib3` (7 HIGH) :** c'est une dépendance de `requests`. On a cherché `import requests` dans `app/` : aucun résultat. La faille est donc **inatteignable**, et on a retiré les deux paquets. Même chose pour `python-multipart` et `jinja2` : l'appli ne reçoit et ne renvoie que du JSON.
  * **`starlette` :** **atteignable**, car chaque requête HTTP passe par Starlette. On l'a donc mise à jour.
    * **Piège des frameworks (Log4Shell) :** une appli peut utiliser une bibliothèque sans l'importer elle-même, via son framework. Ici, Starlette sait utiliser `python-multipart` (formulaires) et `jinja2` (pages HTML), mais en import optionnel. Nos routes n'ont ni formulaire (`Form`, `File`) ni page HTML, et ces deux paquets ne sont plus installés (absents des 15 paquets de l'image).
  * **Code Drift :** cette analyse n'est vraie qu'aujourd'hui. Si quelqu'un ajoute un formulaire, FastAPI exigera `python-multipart` : le paquet reviendra dans `requirements-prod.txt`, Trivy fs le scannera, et il faudra refaire l'analyse.
  * **Résultat :** 28 CVE (12 HIGH) → 0 CVE. Aucune exception n'a été nécessaire dans `.trivyignore`.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1235 | 168 |
| **Runtime User (`UID`)** | `root (0)` | `65532` |
| **Shell / `curl` / `nc` Present** | Yes | No |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 497 / 5 (183 corrigeables) | 47 / 0 (**0 corrigeable**) |

* **Choix :** `python:3.12-slim` durcie, car c'est la version de Python testée par `tests.yml`. Lors de notre essai, la distroless Debian 12 utilisait Python 3.11 et gardait 48 HIGH corrigeables.
* **Sans shell :** une injection avec `shell=True` échoue (`FileNotFoundError`).
* **Limites :** 47 HIGH n'ont pas encore de correctif Debian. Le shell reste dans une couche inférieure de l'image, mais il est inaccessible dans le conteneur.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
