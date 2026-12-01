
import os
import json
import sqlite3
import secrets

from pathlib import Path
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address

from typing import Optional

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException
)

from pydantic import BaseModel, Field


# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parent.parent

DB_PATH = Path(
    os.getenv(
        "AI_ALERT_DB",
        str(PROJECT_DIR / "data" / "ai_alerts.db")
    )
)

API_KEY = os.getenv("SMART_FW_API_KEY", "")

RISK_THRESHOLD = 80

PROTECTED_IPS = {
    ip.strip()
    for ip in os.getenv(
        "PROTECTED_IPS",
        "127.0.0.1,192.168.20.1,192.168.30.1"
    ).split(",")
    if ip.strip()
}

router = APIRouter(
    prefix="/ai",
    tags=["AI Approval"]
)


# ============================================================
# BASE DE DONNEES
# ============================================================

def get_connection():

    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    return conn


def init_ai_database():

    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                ip_address TEXT NOT NULL,

                risk_score INTEGER NOT NULL,

                attack_type TEXT NOT NULL,

                reason TEXT,

                features TEXT,

                source TEXT,

                status TEXT NOT NULL DEFAULT 'pending',

                created_at TEXT NOT NULL,

                reviewed_at TEXT,

                reviewed_by TEXT,

                confirmed_label TEXT,

                firewall_result TEXT

            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_security_alerts_status
            ON security_alerts(status)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS learning_feedback (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                alert_id INTEGER NOT NULL,

                ip_address TEXT NOT NULL,

                predicted_label TEXT,

                confirmed_label TEXT NOT NULL,

                features TEXT,

                admin TEXT,

                created_at TEXT NOT NULL,

                FOREIGN KEY(alert_id)
                REFERENCES security_alerts(id)

            )
        """)


# ============================================================
# AUTHENTIFICATION
# ============================================================

def verify_api_key(
    x_api_key: Optional[str] = Header(default=None)
):

    if not API_KEY:
        raise HTTPException(
            status_code=503,
            detail="Clé API non configurée"
        )

    if not x_api_key or not secrets.compare_digest(
        x_api_key,
        API_KEY
    ):
        raise HTTPException(
            status_code=401,
            detail="Clé API invalide"
        )

    return True


# ============================================================
# MODELES
# ============================================================

class AlertInput(BaseModel):

    ip_address: IPv4Address

    risk_score: int = Field(
        ge=0,
        le=100
    )

    attack_type: str = Field(
        min_length=2,
        max_length=100
    )

    reason: str = Field(
        default="Comportement suspect",
        max_length=1000
    )

    features: dict = Field(
        default_factory=dict
    )

    source: str = Field(
        default="intelligent-firewall",
        max_length=100
    )


class FeedbackInput(BaseModel):

    confirmed_label: str = Field(
        min_length=2,
        max_length=100
    )

    comment: str = Field(
        default="",
        max_length=1000
    )


# ============================================================
# PROTECTION DES IP
# ============================================================

def is_protected_ip(ip):

    address = ip_address(ip)

    return (
        str(address) in PROTECTED_IPS
        or address.is_loopback
        or address.is_unspecified
        or address.is_multicast
    )


# ============================================================
# RECEVOIR UNE ALERTE IA
# ============================================================

@router.post(
    "/alerts",
    dependencies=[Depends(verify_api_key)]
)
def receive_alert(data: AlertInput):

    ip = str(data.ip_address)

    if is_protected_ip(ip):
        raise HTTPException(
            status_code=403,
            detail="Adresse IP protégée"
        )

    if data.risk_score < RISK_THRESHOLD:
        raise HTTPException(
            status_code=400,
            detail="Risque insuffisant"
        )

    if data.attack_type.upper() in (
        "BENIGN",
        "NORMAL",
        "UNKNOWN"
    ):
        raise HTTPException(
            status_code=400,
            detail="Détection non suspecte"
        )

    now = datetime.now(
        timezone.utc
    ).isoformat()

    with get_connection() as conn:

        # Eviter les doublons en attente pour la même IP.
        existing = conn.execute("""
            SELECT id
            FROM security_alerts
            WHERE ip_address = ?
            AND attack_type = ?
            AND status = 'pending'
            AND created_at >= datetime('now', '-10 minutes')
            ORDER BY id DESC
            LIMIT 1
        """, (ip, data.attack_type)).fetchone()

        if existing:

            return {
                "message": "Alerte déjà en attente",
                "id": existing["id"],
                "status": "pending"
            }

        cursor = conn.execute("""
            INSERT INTO security_alerts (

                ip_address,
                risk_score,
                attack_type,
                reason,
                features,
                source,
                status,
                created_at

            )
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
        """, (
            ip,
            data.risk_score,
            data.attack_type,
            data.reason,
            json.dumps(data.features),
            data.source,
            now
        ))

        alert_id = cursor.lastrowid

    return {
        "message": "Proposition de blocage enregistrée",
        "id": alert_id,
        "status": "pending"
    }


# ============================================================
# CONSULTER LES ALERTES
# ============================================================

@router.get(
    "/alerts",
    dependencies=[Depends(verify_api_key)]
)
def list_alerts(status: Optional[str] = "pending"):

    allowed = {
        "pending",
        "approved",
        "rejected",
        "blocked",
        "all"
    }

    if status not in allowed:
        raise HTTPException(
            status_code=400,
            detail="Statut invalide"
        )

    with get_connection() as conn:

        if status == "all":

            rows = conn.execute("""
                SELECT *
                FROM security_alerts
                ORDER BY id DESC
            """).fetchall()

        else:

            rows = conn.execute("""
                SELECT *
                FROM security_alerts
                WHERE status = ?
                ORDER BY id DESC
            """, (status,)).fetchall()

    result = []

    for row in rows:

        item = dict(row)

        item["features"] = json.loads(
            item["features"] or "{}"
        )

        result.append(item)

    return result


# ============================================================
# VALIDATION ADMINISTRATEUR
# ============================================================

@router.post(
    "/alerts/{alert_id}/approve",
    dependencies=[Depends(verify_api_key)]
)
def approve_alert(
    alert_id: int,
    admin: str = "administrator"
):

    with get_connection() as conn:

        row = conn.execute("""
            SELECT *
            FROM security_alerts
            WHERE id = ?
        """, (alert_id,)).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="Alerte introuvable"
            )

        if row["status"] != "pending":
            raise HTTPException(
                status_code=409,
                detail="Cette alerte a déjà été traitée"
            )

        ip = row["ip_address"]

        if is_protected_ip(ip):
            raise HTTPException(
                status_code=403,
                detail="IP protégée : blocage interdit"
            )

        # Réservation atomique de l'alerte.
        cursor = conn.execute("""
            UPDATE security_alerts
            SET status = 'processing'
            WHERE id = ?
            AND status = 'pending'
        """, (alert_id,))

        if cursor.rowcount != 1:
            raise HTTPException(
                status_code=409,
                detail="Alerte déjà traitée"
            )

    # Le blocage réel est effectué après validation.
    try:

        from firewall import firewall_engine_2

        firewall_engine_2.bloquer_ip(ip)

        with get_connection() as conn:

            conn.execute("""
                UPDATE security_alerts

                SET status = 'blocked',
                    confirmed_label = 'MALICIOUS',
                    reviewed_at = ?,
                    reviewed_by = ?,
                    firewall_result = 'success'

                WHERE id = ?
                AND status = 'processing'
            """, (
                datetime.now(timezone.utc).isoformat(),
                admin,
                alert_id
            ))

            conn.execute("""
                INSERT INTO learning_feedback (

                    alert_id,
                    ip_address,
                    predicted_label,
                    confirmed_label,
                    features,
                    admin,
                    created_at

                )
                SELECT
                    id,
                    ip_address,
                    attack_type,
                    'MALICIOUS',
                    features,
                    ?,
                    ?

                FROM security_alerts
                WHERE id = ?
            """, (
                admin,
                datetime.now(timezone.utc).isoformat(),
                alert_id
            ))

        return {
            "message": "Adresse IP bloquée avec succès",
            "ip_address": ip,
            "status": "blocked"
        }

    except Exception as exc:

        with get_connection() as conn:

            conn.execute("""
                UPDATE security_alerts
                SET status = 'pending',
                    firewall_result = ?
                WHERE id = ?
                AND status = 'processing'
            """, (
                str(exc)[:500],
                alert_id
            ))

        raise HTTPException(
            status_code=500,
            detail="Echec du blocage : " + str(exc)
        )


# ============================================================
# REJET / FAUX POSITIF
# ============================================================

@router.post(
    "/alerts/{alert_id}/reject",
    dependencies=[Depends(verify_api_key)]
)
def reject_alert(
    alert_id: int,
    feedback: FeedbackInput,
    admin: str = "administrator"
):

    label = feedback.confirmed_label.upper()

    if label not in ("BENIGN", "MALICIOUS"):
        raise HTTPException(
            status_code=400,
            detail="Utiliser BENIGN ou MALICIOUS"
        )

    with get_connection() as conn:

        row = conn.execute("""
            SELECT *
            FROM security_alerts
            WHERE id = ?
        """, (alert_id,)).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="Alerte introuvable"
            )

        if row["status"] != "pending":
            raise HTTPException(
                status_code=409,
                detail="Alerte déjà traitée"
            )

        now = datetime.now(
            timezone.utc
        ).isoformat()

        conn.execute("""
            UPDATE security_alerts

            SET status = 'rejected',
                confirmed_label = ?,
                reviewed_at = ?,
                reviewed_by = ?,
                firewall_result = ?

            WHERE id = ?
            AND status = 'pending'
        """, (
            label,
            now,
            admin,
            feedback.comment,
            alert_id
        ))

        conn.execute("""
            INSERT INTO learning_feedback (

                alert_id,
                ip_address,
                predicted_label,
                confirmed_label,
                features,
                admin,
                created_at

            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_id,
            row["ip_address"],
            row["attack_type"],
            label,
            row["features"],
            admin,
            now
        ))

    return {
        "message": "Décision enregistrée",
        "confirmed_label": label,
        "status": "rejected"
    }


# ============================================================
# RECUPERER LES DONNEES D'APPRENTISSAGE
# ============================================================

@router.get(
    "/learning/feedback",
    dependencies=[Depends(verify_api_key)]
)
def get_learning_feedback():

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT *
            FROM learning_feedback
            ORDER BY id ASC
        """).fetchall()

    result = []

    for row in rows:

        item = dict(row)

        item["features"] = json.loads(
            item["features"] or "{}"
        )

        result.append(item)

    return result


# Initialisation de la base
init_ai_database()
