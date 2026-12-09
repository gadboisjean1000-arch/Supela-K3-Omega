# Politique de Sécurité & Divulgation Coordonnée (`SECURITY.md`)

> **Références d'ingénierie (objectif seulement, « en convergence vers ») :** RFC 9116 (CVD), NIST SP 800-218 (SSDF), ISO/IEC 27001 / 42001.  
> **Aucune certification.** Ce dépôt, ses workflows et ses documents ne sont pas une certification ISO/IEC 27001, ITSG-33, SOC 2, ni une accréditation délivrée par un tiers.  
> **Discipline Supela :** Ce dépôt **mesure** sa validité sans jamais la proclamer.

---

## 1. Signalement d'une Vulnérabilité

1. Une faille exploitable ou une fuite de clé **ne doit pas** être ouverte en issue publique.
2. Elle **doit** être signalée par **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) sur `gadboisjean1000-arch/Supela-K3-Omega`.
3. Le signalement **doit** inclure le commit SHA exact, un cas de réfutation minimal (`opa test`, Pester ou Dockerfile) et l'invariant GDS impacté (`D`, `O`, `A`, `γ*`).

Mainteneur unique. Un signalement privé **doit** recevoir un **accusé de réception sous 7 jours**. Le mainteneur **ne doit pas** s'engager sur un délai de correction : il dépend de la gravité et de la disponibilité. Ce délai n'est pas un engagement contractuel.

## 2. Versions prises en charge

- **Prise en charge :** la branche `main` uniquement.
- **Pas de rétroportage :** les étiquettes déjà publiées (`v4.1.0`, `v2026.10.19-delta-level3`, `v2026.10.19-epsilon-level4-prep`).

---

## 3. Contrôles Vérifiés vs Hors Périmètre CI

### Vérifiés mécaniquement en CI
- **OPA Rego v1 (`policies/gds_invariants.rego`)** : 13 tests de réfutation (commit direct interdit, branche `main`, intégrité WORM, anti-rejeu 15 min, hash artefact, quorum recalculé hors révoqués/doublons, cloisonnement Zero-Trust inter-tenant).
- **Chaîne d'approvisionnement CI** : binaires `opa` (`v1.22.4`), `cosign` (`v3.1.4`) et `trivy` (`v0.76.2`) vérifiés par empreinte **SHA-256** avant exécution ; scan de configuration du `Dockerfile` par ce binaire Trivy. Les actions GitHub des workflows sont épinglées sur un commit SHA (tag de version en commentaire).
- **Idempotence & WORM logique** : double exécution PowerShell vérifiant la stabilité SHA-256 du manifeste (`IsReadOnly`) et la croissance append-only du ledger (`tests/init_gds_pipeline.Tests.ps1`).
- **Hygiène des secrets** : aucune clé `cosign.key` n'est versionnée ; le CI emploie une clé jetable pour prouver le mécanisme `--bundle`.
- **Rejeu dans le temps** : `opa-gds-ci.yml` est aussi planifié chaque semaine. Une exécution planifiée qui passe rejoue des tests ; elle ne supervise pas un service déployé.

### Limites explicites (déclaratif / hors périmètre CI)
- **Ancrage silicium TPM / TEE** : `make attest` et `.\monolithe.ps1 -Task Attest` exigent un TPM matériel (`tpm2_quote`) et échouent honnêtement en son absence.
- **Identité production** : le scellement de production exige **Fulcio/OIDC keyless** ou un **HSM/KMS** dédié. Le job CI keyless prouve le mécanisme, pas une identité de production.
- **Dépendances applicatives** : pas de manifeste Python, Rust ou npm. Dependabot hebdomadaire couvre `github-actions` et le `Dockerfile`. L'absence d'alerte sur pip, Cargo ou npm n'est pas un constat « zéro vulnérabilité ».
- **Aucune certification.** L'objectif d'ingénierie (« en convergence vers » ISO/IEC 27001, ITSG-33, NIST, NIS2, DORA, Loi 25) n'est pas une conformité démontrée et ne constitue pas une certification délivrée par un tiers accrédité.

## 4. Règles normatives

- Ce dépôt **ne doit pas** être présenté comme certifié ISO/IEC 27001, ITSG-33, FIPS, SOC 2, ni comme conforme à ces référentiels. « En convergence vers » **ne doit** désigner qu'un objectif.
- La gestion des clés **doit** suivre [`KEY_MANAGEMENT.md`](KEY_MANAGEMENT.md). Une clé privée **ne doit pas** être versionnée ni servir d'identité de production.
- La sauvegarde **doit** suivre [`BACKUP.md`](BACKUP.md). L'artefact du job `Backup bundle and restore test` **ne doit pas** être présenté comme une copie chiffrée hors site.
- `.github/CODEOWNERS` **ne doit pas** être présenté comme une restriction effective. L'application **doit** rester un réglage de protection de branche du propriétaire.

Voir également la politique sœur du moteur exécutable : [`omega-zero-4d/SECURITY.md`](https://github.com/gadboisjean1000-arch/omega-zero-4d/blob/main/SECURITY.md).
