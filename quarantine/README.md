# Quarantaine Non Destructive — `Supela-K3-Omega`

> **Principe $Q$ & Monotonie $K_t \subseteq K_{t+1}$ :** Aucun énoncé retiré ou corrigé d'un document vivant de `Supela-K3-Omega` n'est effacé. Le texte exact d'origine est archivé ici verbatim, et le document vivant conserve un pointeur explicite.

| ID | Origine | Statut | Motif succinct |
|---|---|---|---|
| [K3-Q-001](K3-Q-001.md) | `INSTITUTIONAL_STANDARDS.md` (ligne 12) | `FONCTIONNEL_NON_PROUVE` / `EXCES_NORMATIF` | Le passage des 13 tests OPA Rego démontre les invariants locaux du fichier `gds_invariants.rego`, pas la conformité ISO/IEC 27001 / 42001 ni NIST AI RMF. |
| [K3-Q-002](K3-Q-002.md) | `README.md` (lignes 96–98) | `FAUX` (obsolète) | Citait l'ancien chemin `ci/opa-gds-ci.yml` et réduisait la CI à une « clé cosign jetable » avant l'ajout de Sigstore Fulcio/OIDC + Rekor dans `.github/workflows/`. |
| [K3-Q-003](K3-Q-003.md) | `NOTICE-HDR-ISO-Monolithe-Probant.md` (section 7, ligne 68) | `FAUX` (obsolète) | Citait `Trivy versionné @0.28.0` alors que `.github/workflows/ci.yml` (commit `61cb595b`) utilise `trivy v0.76.2` vérifié par empreinte SHA-256. |
