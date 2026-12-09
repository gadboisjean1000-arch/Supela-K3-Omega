# Sauvegarde du dépôt

> **Objectif seulement (« en convergence vers ») :** ISO/IEC 27001:2022 A.8.13 et ITSG-33 / NIST SP 800-53 CP-9.  
> **Aucune certification.** Ce document ne constate pas une conformité.

## Règles

- Le workflow `.github/workflows/backup.yml` **doit** produire un `git bundle` de toutes les références présentes dans le clone (`git bundle create --all`).
- Le workflow **doit** calculer l'empreinte SHA-256 de ce bundle et **doit** la vérifier dans le même job (`sha256sum -c`).
- Le workflow **doit** exécuter un essai de restauration dans le même job : `git bundle verify`, `git clone` depuis le bundle, puis comparaison du SHA de `HEAD`.
- Le SHA de `HEAD` restauré **doit** être identique au SHA de `HEAD` du dépôt cloné. Sinon le job **doit** échouer.
- Le bundle et son fichier SHA-256 **doivent** être déposés comme artefact GitHub, conservation 90 jours.
- Le job `Backup bundle and restore test` **doit** tourner sur les pull requests, chaque semaine (dimanche 04:23 UTC) et à la demande (`workflow_dispatch`).
- Cette copie **ne doit pas** être présentée comme une sauvegarde chiffrée hors site. Elle reste sur l'infrastructure GitHub, le même fournisseur que le dépôt.
- Une copie hors site, chiffrée, sous le contrôle du propriétaire, **doit** rester un écart ouvert. Ce dépôt **ne doit pas** la simuler.

## Ce que le job prouve

Le job prouve que le bundle est intègre (SHA-256), que `git bundle verify` l'accepte, et qu'un clone depuis ce bundle retrouve le même `HEAD`.

## Ce que le job ne prouve pas

Il ne prouve pas une copie chez un autre fournisseur, un chiffrement de cette copie, ni une reprise d'activité. L'écart est au propriétaire : Jean-François Gadbois (`gadboisjean1000-arch`).
