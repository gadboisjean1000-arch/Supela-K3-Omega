# Sauvegarde du dépôt

> **Objectif seulement (« en convergence vers ») :** ISO/IEC 27001:2022 A.8.13 et ITSG-33 / NIST SP 800-53 CP-9.  
> **Aucune certification.** Ce document ne constate pas une conformité.

## Règles

- Le workflow `.github/workflows/backup.yml` **doit** produire un `git bundle` de toutes les références présentes dans le clone (`git bundle create --all`).
- Le workflow **doit** calculer l'empreinte SHA-256 du bundle sous son seul nom de fichier, puis **doit** la vérifier dans le même job (`sha256sum -c`). Le fichier d'empreinte **ne doit pas** contenir un chemin absolu du runner.
- Le workflow **doit** exécuter un essai de restauration dans le même job : `git bundle verify`, `git clone` depuis le bundle, extraction explicite du SHA d'origine, puis comparaison.
- Le SHA de `HEAD` restauré **doit** être identique au SHA de `HEAD` du dépôt d'origine, y compris lorsqu'il s'agit d'un commit de fusion de pull request. Sinon le job **doit** échouer.
- Le bundle et son fichier SHA-256 **doivent** être déposés comme artefact GitHub avec `retention-days: 90`. Cette valeur est une demande. La durée effective **ne doit pas** être présentée comme garantie : GitHub applique le plus petit plafond entre cette demande et le réglage du dépôt ou de l'organisation. Ce dépôt **ne doit pas** modifier ce réglage.
- Le job `Backup bundle and restore test` **doit** tourner sur les pull requests, chaque semaine (dimanche 04:23 UTC) et à la demande (`workflow_dispatch`).
- Cette copie **ne doit pas** être présentée comme une sauvegarde chiffrée hors site. Elle reste sur l'infrastructure GitHub, le même fournisseur que le dépôt.
- Une copie hors site, chiffrée, sous le contrôle du propriétaire, **doit** rester un écart ouvert. Ce dépôt **ne doit pas** la simuler.

## Ce que le job prouve

Le job prouve que le bundle est intègre (SHA-256), que `git bundle verify` l'accepte, et qu'un clone depuis ce bundle retrouve le même `HEAD`.

## Ce que le job ne prouve pas

Il ne prouve pas une copie chez un autre fournisseur, un chiffrement de cette copie, ni une reprise d'activité. Il ne prouve pas non plus que l'artefact reste disponible 90 jours : le plafond réel est un réglage du dépôt, non modifié ici. L'écart est au propriétaire : Jean-François Gadbois (`gadboisjean1000-arch`).
