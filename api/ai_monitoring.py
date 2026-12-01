
"""
Module de supervision du moteur IA.

Ce module appartient au projet smart-firewall-starter.
Il lit en lecture seule la base SQLite du projet intelligent-firewall.
"""

import os
import sqlite3
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query


router = APIRouter(
    prefix="/ai",
    tags=["AI Monitoring"]
)


# ---------------------------------------------------------
# 1. CHEMIN DE LA BASE DE DONNEES DU MOTEUR IA
# ---------------------------------------------------------

DB_PATH = Path(
    os.getenv(
        "SMART_FW_AI_DB_PATH",
        "/home/faly/intelligent-firewall/data/firewall.db"
    )
).expanduser().resolve()


# ---------------------------------------------------------
# 2. CONNEXION SQLITE EN LECTURE SEULE
# ---------------------------------------------------------

def get_connection():
    if not DB_PATH.is_file():
        raise FileNotFoundError(
            f"Base SQLite introuvable : {DB_PATH}"
        )

    connection = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


# ---------------------------------------------------------
# 3. VERIFICATION DES TABLES
# ---------------------------------------------------------

def verify_tables(connection):
    tables = {
        row["name"]
        for row in connection.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
        """).fetchall()
    }

    if "events" not in tables:
        raise RuntimeError(
            "La table events est absente de la base."
        )

    if "event_feedback" not in tables:
        raise RuntimeError(
            "La table event_feedback est absente de la base."
        )


# ---------------------------------------------------------
# 4. SUPERVISION GENERALE DU MOTEUR IA
# ---------------------------------------------------------

@router.get("/monitoring")
def get_ai_monitoring():

    connection = None

    try:
        connection = get_connection()
        verify_tables(connection)

        total_events = connection.execute("""
            SELECT COUNT(*)
            FROM events
        """).fetchone()[0]

        validated_events = connection.execute("""
            SELECT COUNT(*)
            FROM event_feedback
        """).fetchone()[0]

        pending_events = connection.execute("""
            SELECT COUNT(*)
            FROM events e
            LEFT JOIN event_feedback f
                ON e.id = f.event_id
            WHERE f.event_id IS NULL
        """).fetchone()[0]

        tables = {
            row["name"] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        training = {"status": "not_instrumented", "last_run": None}
        learning_progress = {"status": "unknown", "new_usable_examples": 0, "minimum_examples": 60}
        if "learning_state" in tables:
            state = {
                row["name"]: row["value"] for row in connection.execute(
                    "SELECT name, value FROM learning_state"
                )
            }
            learning_progress = {
                "status": state.get("service_status", "waiting"),
                "new_usable_examples": int(state.get("new_usable_examples", 0)),
                "minimum_examples": int(state.get("minimum_examples", 60)),
            }
        if "training_runs" in tables:
            last_run = connection.execute(
                "SELECT * FROM training_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            training = {
                "status": last_run["status"] if last_run else "waiting",
                "last_run": dict(last_run) if last_run else None,
            }

        return {
            "success": True,
            "database": str(DB_PATH),
            "total_events": total_events,
            "validated_events": validated_events,
            "pending_validation": pending_events,
            "training": training,
            "learning_progress": learning_progress,
        }

    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error))

    except (sqlite3.Error, RuntimeError) as error:
        raise HTTPException(
            status_code=500,
            detail=f"Erreur de lecture SQLite : {error}"
        )

    finally:
        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# 5. RECUPERATION DES EVENEMENTS
# ---------------------------------------------------------

@router.get("/events")
def get_ai_events(
    limit: int = Query(default=50, ge=1, le=200)
):

    connection = None

    try:
        connection = get_connection()
        verify_tables(connection)

        rows = connection.execute("""
            SELECT
                e.id,
                e.ts,
                e.src_ip,
                e.dst_ip,
                e.decision,
                e.rf_label,
                e.anomaly_score,
                e.risk_score,
                e.risk_reason,
                e.detection_type,
                f.validated_label,
                f.comment,
                f.validated_at

            FROM events e

            LEFT JOIN event_feedback f
                ON e.id = f.event_id

            ORDER BY e.id DESC

            LIMIT ?
        """, (limit,)).fetchall()

        events = [dict(row) for row in rows]

        return {
            "success": True,
            "count": len(events),
            "events": events
        }

    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error))

    except (sqlite3.Error, RuntimeError) as error:
        raise HTTPException(
            status_code=500,
            detail=f"Erreur de lecture des événements : {error}"
        )

    finally:
        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# 6. STATISTIQUES DES DECISIONS
# ---------------------------------------------------------

@router.get("/statistics")
def get_ai_statistics():

    connection = None

    try:
        connection = get_connection()
        verify_tables(connection)

        total_events = connection.execute("""
            SELECT COUNT(*)
            FROM events
        """).fetchone()[0]

        validated_events = connection.execute("""
            SELECT COUNT(*)
            FROM event_feedback
        """).fetchone()[0]

        decisions = connection.execute("""
            SELECT
                COALESCE(decision, 'UNKNOWN') AS decision,
                COUNT(*) AS total

            FROM events

            GROUP BY decision
        """).fetchall()

        predictions = connection.execute("""
            SELECT
                COALESCE(rf_label, 'UNKNOWN') AS label,
                COUNT(*) AS total

            FROM events

            GROUP BY rf_label
        """).fetchall()

        detections = connection.execute("""
            SELECT
                COALESCE(detection_type, 'UNKNOWN') AS type,
                COUNT(*) AS total

            FROM events

            GROUP BY detection_type
        """).fetchall()

        return {
            "success": True,
            "total_events": total_events,
            "validated_events": validated_events,
            "decisions": [
                dict(row) for row in decisions
            ],
            "predictions": [
                dict(row) for row in predictions
            ],
            "detections": [
                dict(row) for row in detections
            ]
        }

    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error))

    except (sqlite3.Error, RuntimeError) as error:
        raise HTTPException(
            status_code=500,
            detail=f"Erreur de lecture des statistiques : {error}"
        )

    finally:
        if connection is not None:
            connection.close()
