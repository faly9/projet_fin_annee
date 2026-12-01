
import os
import json
import sqlite3
import secrets
from contextlib import contextmanager

from pathlib import Path
from datetime import datetime, timezone
from ipaddress import ip_address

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

TRAINING_LABELS = {
    "BENIGN", "BOTNET", "BRUTE_FORCE", "DDOS", "DOS", "FTP_BRUTE_FORCE",
    "INFILTRATION", "PORTSCAN", "SSH_BRUTE_FORCE", "WEB_ATTACK",
}

router = APIRouter(
    prefix="/ai",
    tags=["AI Approval"]
)


# ============================================================
# BASE DE DONNEES
# ============================================================

@contextmanager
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

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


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

                firewall_result TEXT,
                blockable INTEGER NOT NULL DEFAULT 1

            )
        """)

        alert_columns = {row["name"] for row in conn.execute("PRAGMA table_info(security_alerts)")}
        if "blockable" not in alert_columns:
            conn.execute("ALTER TABLE security_alerts ADD COLUMN blockable INTEGER NOT NULL DEFAULT 1")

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
                comment TEXT,

                FOREIGN KEY(alert_id)
                REFERENCES security_alerts(id)

            )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(learning_feedback)")}
        if "comment" not in columns:
            conn.execute("ALTER TABLE learning_feedback ADD COLUMN comment TEXT")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_automation_settings (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                learning_enabled INTEGER NOT NULL DEFAULT 1,
                learning_threshold INTEGER NOT NULL DEFAULT 60,
                learning_window_minutes INTEGER NOT NULL DEFAULT 15,
                auto_block_threshold INTEGER NOT NULL DEFAULT 5,
                auto_block_duration INTEGER NOT NULL DEFAULT 600
            )
        """)
        conn.execute("INSERT OR IGNORE INTO ai_automation_settings(id) VALUES(1)")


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

    ip_address: str = Field(min_length=1, max_length=45)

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

    blockable: bool = True


class FeedbackInput(BaseModel):

    confirmed_label: str = Field(
        min_length=2,
        max_length=100
    )

    comment: str = Field(
        default="",
        max_length=1000
    )


class AutomationInput(BaseModel):
    learning_enabled: bool = True
    learning_threshold: int = Field(default=60, ge=1, le=100)
    learning_window_minutes: int = Field(default=15, ge=1, le=1440)
    auto_block_enabled: bool = False
    auto_block_threshold: int = Field(default=5, ge=1, le=1000)
    auto_block_duration: int = Field(default=600, ge=1, le=604800)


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

    submitted_ip = str(data.ip_address).strip()
    collective = submitted_ip.upper() == "MULTIPLE"
    if collective:
        if data.attack_type.strip().upper() != "DDOS" or data.blockable:
            raise HTTPException(status_code=400, detail="MULTIPLE is reserved for non-blockable collective DDoS alerts")
        ip = "MULTIPLE"
    else:
        try:
            parsed_ip = ip_address(submitted_ip)
        except ValueError:
            raise HTTPException(status_code=400, detail="Adresse IPv4 invalide")
        if parsed_ip.version != 4:
            raise HTTPException(status_code=400, detail="IPv4 uniquement")
        ip = str(parsed_ip)

    if not collective and is_protected_ip(ip):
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
                blockable,
                status,
                created_at

            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
        """, (
            ip,
            data.risk_score,
            data.attack_type,
            data.reason,
            json.dumps(data.features),
            data.source,
            int(data.blockable and not collective),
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
                LIMIT 200
            """).fetchall()

        else:

            rows = conn.execute("""
                SELECT *
                FROM security_alerts
                WHERE status = ?
                ORDER BY id DESC
                LIMIT 200
            """, (status,)).fetchall()

    result = []

    for row in rows:

        item = dict(row)

        try:
            item["features"] = json.loads(item["features"] or "{}")
        except (TypeError, json.JSONDecodeError):
            item["features"] = {}

        result.append(item)

    return result


# ============================================================
# VALIDATION ADMINISTRATEUR
# ============================================================

@router.post(
    "/alerts/{alert_id}/approve",
    dependencies=[Depends(verify_api_key)]
)
def approve_alert(alert_id: int, admin: str = "administrator"):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM security_alerts WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Alerte introuvable")
        if row["status"] != "pending":
            raise HTTPException(status_code=409, detail="Cette alerte a déjà été traitée")
        ip = row["ip_address"]
        if not row["blockable"] or str(ip).upper() == "MULTIPLE":
            raise HTTPException(status_code=409, detail="Une alerte collective ne peut pas bloquer une IP individuelle")
        if is_protected_ip(ip):
            raise HTTPException(status_code=403, detail="IP protégée : blocage interdit")
        label = str(row["attack_type"]).strip().upper()
        if label == "PORTSCAN_BEHAVIOR":
            label = "PORTSCAN"
        if label not in TRAINING_LABELS - {"BENIGN"}:
            label = "MALICIOUS"
        cursor = conn.execute(
            "UPDATE security_alerts SET status='processing' WHERE id=? AND status='pending'",
            (alert_id,),
        )
        if cursor.rowcount != 1:
            raise HTTPException(status_code=409, detail="Alerte déjà traitée")
        reviewed_at = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            UPDATE security_alerts
            SET status='approved', confirmed_label=?, reviewed_at=?, reviewed_by=?,
                firewall_result='approved; blocage en cours'
            WHERE id=? AND status='processing'
        """, (label, reviewed_at, admin, alert_id))
        conn.execute("""
            INSERT INTO learning_feedback (
                alert_id, ip_address, predicted_label, confirmed_label,
                features, admin, created_at, comment
            ) VALUES (?, ?, ?, ?, ?, ?, ?, '')
        """, (alert_id, ip, row["attack_type"], label, row["features"], admin, reviewed_at))

    try:
        from firewall import firewall_engine_2
        firewall_engine_2.bloquer_ip(ip)
        with get_connection() as conn:
            conn.execute("UPDATE security_alerts SET status='blocked', firewall_result='success' WHERE id=? AND status='approved'", (alert_id,))
        return {"message": "Adresse IP bloquée avec succès", "ip_address": ip, "status": "blocked"}
    except Exception as exc:
        with get_connection() as conn:
            conn.execute("UPDATE security_alerts SET firewall_result=? WHERE id=? AND status='approved'", ("Echec du blocage : " + str(exc)[:450], alert_id))
        raise HTTPException(status_code=500, detail="Echec du blocage : " + str(exc))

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

        if label == "MALICIOUS":
            label = str(row["attack_type"]).strip().upper()
            if label == "PORTSCAN_BEHAVIOR":
                label = "PORTSCAN"
            if label not in TRAINING_LABELS - {"BENIGN"}:
                label = "MALICIOUS"

        now = datetime.now(
            timezone.utc
        ).isoformat()

        cursor = conn.execute("""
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

        if cursor.rowcount != 1:
            raise HTTPException(status_code=409, detail="Alerte déjà traitée")

        conn.execute("""
            INSERT INTO learning_feedback (

                alert_id,
                ip_address,
                predicted_label,
                confirmed_label,
                features,
                admin,
                created_at,
                comment

            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_id,
            row["ip_address"],
            row["attack_type"],
            label,
            row["features"],
            admin,
            now,
            feedback.comment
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
            SELECT f.*, a.source, a.status AS alert_status
            FROM learning_feedback f
            JOIN security_alerts a ON a.id = f.alert_id
            WHERE LOWER(COALESCE(a.source, '')) NOT LIKE '%test%'
              AND LOWER(COALESCE(a.source, '')) NOT LIKE '%demo%'
            ORDER BY f.id ASC
        """).fetchall()

    result = []

    for row in rows:

        item = dict(row)

        try:
            item["features"] = json.loads(item["features"] or "{}")
        except (TypeError, json.JSONDecodeError):
            item["features"] = {}

        result.append(item)

    return result


@router.get("/automation", dependencies=[Depends(verify_api_key)])
def get_automation_settings():
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM ai_automation_settings WHERE id = 1").fetchone()
    return {
        "settings": {
            "learning_enabled": bool(row["learning_enabled"]),
            "learning_threshold": row["learning_threshold"],
            "learning_window_minutes": row["learning_window_minutes"],
            "auto_block_enabled": False,
            "auto_block_threshold": row["auto_block_threshold"],
            "auto_block_duration": row["auto_block_duration"],
        }
    }


@router.put("/automation", dependencies=[Depends(verify_api_key)])
def save_automation_settings(settings: AutomationInput):
    if settings.auto_block_enabled:
        raise HTTPException(status_code=400, detail="Le blocage automatique est désactivé ; approuvez une alerte pour bloquer une IP.")
    with get_connection() as conn:
        conn.execute("""
            UPDATE ai_automation_settings
            SET learning_enabled = ?, learning_threshold = ?,
                learning_window_minutes = ?, auto_block_threshold = ?,
                auto_block_duration = ?
            WHERE id = 1
        """, (
            int(settings.learning_enabled), settings.learning_threshold,
            settings.learning_window_minutes, settings.auto_block_threshold,
            settings.auto_block_duration,
        ))
    return {"message": "Options enregistrées. Le blocage automatique reste désactivé.", "settings": get_automation_settings()["settings"]}


# Initialisation de la base
init_ai_database()
