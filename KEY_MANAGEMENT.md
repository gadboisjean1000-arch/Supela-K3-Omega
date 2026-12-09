# Gestion des clés

> **Objectif seulement (« en convergence vers ») :** ISO/IEC 27001:2022 A.8.24 et ITSG-33 / NIST SP 800-53 SC-12.  
> **Aucune certification.** Aucune approbation humaine et aucune signature de personne ne sont inscrites ici.

## Règles

- Une clé privée (`cosign.key`, `*.key`, `*.pem`) **ne doit pas** être versionnée. `.gitignore` exclut déjà `cosign.key`, `*.key` et `*.pem`.
- Le job CI à clé jetable **doit** générer sa paire dans le runner, uniquement pour prouver `cosign sign-blob --bundle`. Cette clé **ne doit pas** être réutilisée comme identité de production.
- Le job keyless Fulcio/OIDC + Rekor **doit** rester une preuve de mécanisme en CI. Il **ne doit pas** être présenté comme un scellement de production.
- Le scellement de production **doit** reposer sur une politique Fulcio/OIDC de production ou sur un HSM/KMS dédié. Ce dépôt **ne doit pas** simuler cet ancrage, ni un TPM, ni un module FIPS.
- Les empreintes SHA-256 des binaires `opa`, `cosign` et `trivy` **ne doivent pas** être modifiées par un texte de politique.
- Le dépôt **ne doit pas** inventer une approbation, une signature ou un procès-verbal de cérémonie de clés.

## Écart

Aucun job de ce dépôt ne prouve une gestion de clés de production. L'écart est au propriétaire : Jean-François Gadbois (`gadboisjean1000-arch`).
