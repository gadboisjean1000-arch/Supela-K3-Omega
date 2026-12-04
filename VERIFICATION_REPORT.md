# Rapport de Vérification Normative — `Supela-K3-Omega`

> **Date :** `2026-12-04`  
> **Principe $Q$ :** `Q(x) ∈ {ETABLI, REFUTE, INCONNU}` · `INCONNU != PASS` · aucune affirmation fausse ou obsolète n'est effacée ; les textes retirés sont conservés verbatim dans [`quarantine/`](quarantine/README.md).  
> **Statut global :** Cohérent, techniquement vérifié sur OPA Rego v1 (`13/13`), CI supply-chain durcie par SHA, **`scellement_final: interdit`** (TPM 2.0 matériel et audit ISO externe absents).

## Tableau de Vérification

| ID | Affirmation | Emplacement | Statut | Preuve / Détail |
|---|---|---|---|---|
| K3-01 | La politique `policies/gds_invariants.rego` passe `opa fmt --diff`, `opa check --strict` et les 13 tests de réfutation (`tests/gds_invariants_test.rego`). | `policies/gds_invariants.rego`, `tests/gds_invariants_test.rego` | `DEMONTRE` | Exécution locale vérifiée (`PASS: 13/13`, exit code 0) et CI `.github/workflows/opa-gds-ci.yml`. |
| K3-02 | Le script `runtime/init_gds_pipeline.ps1` maintient un manifeste stable entre deux passes et un journal append-only. | `runtime/init_gds_pipeline.ps1`, `tests/init_gds_pipeline.Tests.ps1` | `DEMONTRE` | Exécuté et vérifié en CI Windows (`opa-gds-ci.yml`, `powershell-idempotence`). |
| K3-03 | Les binaires CI `opa v1.22.4`, `cosign v3.1.4`, `trivy v0.76.2` et les GitHub Actions sont épinglés par empreinte SHA-256 / commit SHA 40 caractères. | `.github/workflows/ci.yml`, `.github/workflows/opa-gds-ci.yml` | `DEMONTRE` | Inspection directe des workflows et résolution via API GitHub (`gh api`). |
| K3-04 | Le manifeste SHA-256 `MANIFEST_K3.sha256.json` couvre de façon déterministe les artefacts suivis du dépôt. | `scripts/seal_k3_manifest.py`, `MANIFEST_K3.sha256.json` | `DEMONTRE` | `python scripts/seal_k3_manifest.py --verify` (`MANIFEST OK`, exit code 0). |
| K3-05 | Les 13 tests OPA Rego démontrent la conformité à ISO/IEC 27001 / 42001 ou NIST AI RMF. | `INSTITUTIONAL_STANDARDS.md` (texte antérieur) | `FONCTIONNEL_NON_PROUVE` | Mis en quarantaine dans [`quarantine/K3-Q-001.md`](quarantine/K3-Q-001.md). Les invariants Rego sont un contrôle technique, pas une certification ISO/NIST. |
| K3-06 | Le CI réside dans `ci/opa-gds-ci.yml` et n'utilise qu'une clé cosign jetable. | `README.md` (texte antérieur) | `FAUX` | Mis en quarantaine dans [`quarantine/K3-Q-002.md`](quarantine/K3-Q-002.md). Les workflows réels incluent Fulcio/OIDC + Rekor dans `.github/workflows/`. |
| K3-07 | Le workflow CI utilise `Trivy @0.28.0`. | `NOTICE-HDR-ISO-Monolithe-Probant.md` §7 | `FAUX` | Mis en quarantaine dans [`quarantine/K3-Q-003.md`](quarantine/K3-Q-003.md). Le workflow utilise `trivy v0.76.2` épinglé SHA-256. |
| K3-08 | Le socle est ancré sur silicium TPM 2.0 (`tpm2_quote` / `tpm2_checkquote`). | `monolithe.ps1`, `Makefile` (`attest`) | `NON_VERIFIABLE` | `tpm2_quote` absent ; aucune quote matérielle vérifiée n'est présente (`scellement_final: interdit`). |
| K3-09 | L'identité Sigstore Fulcio/OIDC en production ou un audit ISO externe ont validé le système de management. | `INSTITUTIONAL_STANDARDS.md` | `CONJECTURE` | Relève du corpus gouvernance [`supela-aims-audit`](https://github.com/gadboisjean1000-arch/supela-aims-audit) (`0 COMPLIANT`, portes humaines `AUD-7.2` / `AUD-9.2` ouvertes). |

## Décomptes

- `DEMONTRE` : 4
- `FONCTIONNEL_NON_PROUVE` : 1
- `CONJECTURE` : 1
- `FAUX` : 2
- `NON_VERIFIABLE` : 1
- **Total :** 9
