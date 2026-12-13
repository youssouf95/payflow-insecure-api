# Triage des vulnérabilités P0 à P4 : mock enrichi et Trivy réel

Rapport généré par `triage/prioritize.py`. Ne pas le modifier à la main.

**Score = Contexte de l'actif (1 à 3) × Sévérité (1 à 3) × Exploitabilité réelle (0 à 3)**

## 1. Comparaison

| Priorité | SLA | Mock enrichi (12) | Trivy réel (28) |
|---|---|---|---|
| **P0** | < 24h | 2 | 0 |
| **P1** | 7 jours | 2 | 0 |
| **P2** | 30 jours | 2 | 12 |
| **P3** | 90 jours | 3 | 16 |
| **P4** | Clôturé | 3 | 0 |

### Ce qui manque à un scanner brut

| Métadonnée | Mock enrichi | Trivy brut | Valeur retenue pour Trivy | Conséquence |
|---|---|---|---|---|
| Contexte de l'actif | Fourni | Absent | `INTERNET_FACING_CRITICAL` (3) | Le pire cas est supposé pour toutes les CVE |
| Exploitation (CISA KEV, PoC) | Fournie | Absente | `NO_KNOWN_EXPLOIT` (1) | Score limité à 9 : ni P0 ni P1 possible |
| Atteignabilité (*reachability*) | Fournie | Absente | Non évaluée | Aucun P4 par inatteignabilité |

Zéro P0 côté Trivy ne prouve donc pas l'absence de danger : l'information pour en décider manque.

### Les CVE communes aux deux sources

| CVE | Paquet | Mock : calcul | Mock | Trivy : calcul | Trivy |
|---|---|---|---|---|---|
| CVE-2024-24762 | python-multipart | 3 × 3 × 3 = 27 | **P0** | 3 × 2 × 1 = 6 | **P2** |
| CVE-2024-37891 | urllib3 | 2 × 3 × 2 = 12 | **P1** | 3 × 1 × 1 = 3 | **P3** |
| CVE-2024-34064 | jinja2 | 3 × 2 × 2 = 12 | **P1** | 3 × 1 × 1 = 3 | **P3** |
| CVE-2023-45803 | urllib3 | 2 × 2 × 2 = 8 | **P2** | 3 × 1 × 1 = 3 | **P3** |
| CVE-2024-35195 | requests | 3 × 2 × 1 = 6 | **P2** | 3 × 1 × 1 = 3 | **P3** |
| CVE-2024-22195 | jinja2 | 1 × 2 × 2 = 4 | **P3** | 3 × 1 × 1 = 3 | **P3** |
| CVE-2024-53981 | python-multipart | 2 × 1 × 2 = 4 | **P3** | 3 × 2 × 1 = 6 | **P2** |
| CVE-2023-43804 | urllib3 | 1 × 2 × 1 = 2 | **P3** | 3 × 2 × 1 = 6 | **P2** |
| CVE-2024-47081 | requests | 1 × 1 × 1 = 1 | **P4** | 3 × 1 × 1 = 3 | **P3** |

L'écart vient des trois facteurs : l'actif touché, la sévérité retenue par chaque source et l'exploitation connue.

## 2. Classement du mock enrichi

| Priorité | CVE | Paquet | Actif | Sévérité | CVSS | Contexte × Sévérité × Exploitabilité | SLA | Action |
|---|---|---|---|---|---|---|---|---|
| **P0** | CVE-2024-24762 | python-multipart 0.0.6 | payflow-auth-gateway | CRITICAL | 9.1 | 3 × 3 × 3 = **27** | < 24h | Corriger immédiatement |
| **P0** | CVE-2024-47874 | starlette 0.35.1 | payflow-insecure-api | HIGH | 8.7 | 3 × 2 × 3 = **18** | < 24h | Corriger immédiatement |
| **P1** | CVE-2024-37891 | urllib3 1.26.16 | payflow-backoffice-intranet | CRITICAL | 9.0 | 2 × 3 × 2 = **12** | 7 jours | Corriger dans la semaine |
| **P1** | CVE-2024-34064 | jinja2 3.1.2 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 2 = **12** | 7 jours | Corriger dans la semaine |
| **P2** | CVE-2023-45803 | urllib3 1.26.16 | payflow-backoffice-intranet | HIGH | 7.1 | 2 × 2 × 2 = **8** | 30 jours | Planifier la correction |
| **P2** | CVE-2024-35195 | requests 2.31.0 | payflow-insecure-api | HIGH | 7.4 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P3** | CVE-2024-22195 | jinja2 3.1.2 | payflow-billing-batch | HIGH | 7.2 | 1 × 2 × 2 = **4** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-53981 | python-multipart 0.0.6 | payflow-backoffice-intranet | MEDIUM | 5.3 | 2 × 1 × 2 = **4** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2023-43804 | urllib3 1.26.16 | payflow-billing-batch | HIGH | 7.5 | 1 × 2 × 1 = **2** | 90 jours | Corriger à la prochaine mise à jour |
| **P4** | CVE-2024-47081 | requests 2.31.0 | payflow-billing-batch | LOW | 3.7 | 1 × 1 × 1 = **1** | Clôturé | Aucune action : risque négligeable |
| **P4** | CVE-2024-3094 | xz-utils 5.6.0 | payflow-insecure-api | CRITICAL | 10.0 | 3 × 3 × 0 = **0** | Clôturé | Aucune action : inatteignable. À réévaluer si le code utilise la fonction vulnérable |
| **P4** | CVE-2023-35116 | jackson-databind 2.14.0 | payflow-backoffice-intranet | CRITICAL | 9.8 | 2 × 3 × 0 = **0** | Clôturé | Aucune action : inatteignable. À réévaluer si le code utilise la fonction vulnérable |

## 3. Classement du scan Trivy réel

| Priorité | CVE | Paquet | Actif | Sévérité | CVSS | Contexte × Sévérité × Exploitabilité | SLA | Action |
|---|---|---|---|---|---|---|---|---|
| **P2** | CVE-2023-43804 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 8.1 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-97687 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 8.1 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2024-24762 | python-multipart 0.0.6 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2024-53981 | python-multipart 0.0.6 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-24486 | python-multipart 0.0.6 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-42561 | python-multipart 0.0.6 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-53539 | python-multipart 0.0.6 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2025-66418 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2025-66471 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-21441 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-97689 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 7.5 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P2** | CVE-2026-44431 | urllib3 1.26.16 | payflow-insecure-api | HIGH | 5.3 | 3 × 2 × 1 = **6** | 30 jours | Planifier la correction |
| **P3** | CVE-2024-56201 | jinja2 3.1.2 | payflow-insecure-api | MEDIUM | 8.8 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2025-27516 | jinja2 3.1.2 | payflow-insecure-api | MEDIUM | 8.8 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-56326 | jinja2 3.1.2 | payflow-insecure-api | MEDIUM | 7.8 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2025-71176 | pytest 8.0.0 | payflow-insecure-api | MEDIUM | 6.8 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-37891 | urllib3 1.26.16 | payflow-insecure-api | MEDIUM | 6.5 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-22195 | jinja2 3.1.2 | payflow-insecure-api | MEDIUM | 6.1 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2025-50181 | urllib3 1.26.16 | payflow-insecure-api | MEDIUM | 6.1 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-35195 | requests 2.31.0 | payflow-insecure-api | MEDIUM | 5.6 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2026-25645 | requests 2.31.0 | payflow-insecure-api | MEDIUM | 5.5 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-34064 | jinja2 3.1.2 | payflow-insecure-api | MEDIUM | 5.4 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2026-40347 | python-multipart 0.0.6 | payflow-insecure-api | MEDIUM | 5.3 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2026-53537 | python-multipart 0.0.6 | payflow-insecure-api | LOW | 5.3 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2024-47081 | requests 2.31.0 | payflow-insecure-api | MEDIUM | 5.3 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2023-45803 | urllib3 1.26.16 | payflow-insecure-api | MEDIUM | 4.2 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2026-53538 | python-multipart 0.0.6 | payflow-insecure-api | LOW | 3.7 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |
| **P3** | CVE-2026-53540 | python-multipart 0.0.6 | payflow-insecure-api | LOW | 3.7 | 3 × 1 × 1 = **3** | 90 jours | Corriger à la prochaine mise à jour |

## 4. Limites

- **CVSS brut :** il mesure la gravité théorique, pas le risque. Un CVSS de 10.0 inatteignable sort en P4.
- **Niveau de sévérité :** on suit celui du scanner. Il peut venir du CVSS v4 alors que la colonne CVSS affiche le v3.
- **Dépendances transitives :** Trivy lit `requirements.txt`. Starlette, installée par FastAPI, n'y figure pas et n'apparaît donc pas dans le scan réel.
- **Mock et sources officielles (vérifié le 13/12/2026) :** CVE-2024-24762 et CVE-2024-47874 sont marquées CISA KEV dans le mock, mais absentes du catalogue CISA 2026.12.11. CVE-2023-35116 est notée 9.8 dans le mock, contre 4.7 au NVD, où elle est contestée. Le mock est conservé tel quel, car il sert de scénario.
