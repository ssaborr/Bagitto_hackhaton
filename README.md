# Équipe Bagitto — Chronique de confiance

> Ce dossier a été créé à partir du socle de l'organisation. Remplacez chaque « TODO » avant la remise :
> `preflight-submission.py --stage final` refuse un dossier qui en contient encore.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

TODO : autres commandes nécessaires (aucune intervention manuelle ne doit être requise au démarrage).

## Notre architecture

TODO : 5 à 10 lignes. Ce qui se passe entre la réception d'un lot et son archivage ; les services ajoutés ; les tâches de fond.

## Nos choix de vie privée

TODO : quels champs gardés, lesquels supprimés et pourquoi ; comment les secrets sont détectés ; comment fonctionne le chiffrement par sujet ; la limite d'export choisie.

## Nos choix techniques

TODO : 2 ou 3 choix argumentés (avec une mesure si possible) et les alternatives écartées.

## Limites connues

TODO : ce qui ne marche pas ou pas encore, ce qui pourrait casser sous charge.

## Outils d'assistance et licences

Une assistance par IA a été utilisée pour une partie du code. L'équipe reste responsable de l'ensemble du code livré et peut en expliquer chaque partie.

Le point de départ est le socle fourni par l'organisation (squelette d'API, `docker-compose.yml`, tableaux de bord) ; le code métier, les migrations complémentaires et les tests ont été écrits par l'équipe.

Bibliothèques ajoutées, embarquées sous forme de roues Linux dans `vendor/wheels/` :

- FastAPI — MIT
- Uvicorn — BSD-3-Clause
- psycopg et psycopg-pool — LGPL-3.0
- MinIO — Apache-2.0
- cryptography — Apache-2.0 ou BSD-3-Clause
- prometheus-client — Apache-2.0

Les dépendances transitives (Starlette, Pydantic, AnyIO, etc.) sont distribuées sous licences permissives (MIT/BSD/Apache-2.0). Les images Docker du socle sont fournies par l'organisation avec leurs licences.
