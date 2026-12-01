
import os
import json
import sqlite3
import secrets
import logging
import math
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
logger = logging.getLogger(__name__)

RISK_THRESHOLD = 80
DEFAULT_LEARNING_THRESHOLD = 5
LEARNING_FEATURES = (
    "Destination Port", "Flow Duration", "Total Fwd Packets",
    "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "FIN Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Packet Length Mean",
    "Fwd Packet Length Max", "Bwd Packet Length Max", "Flow IAT Mean",
    "Flow IAT Std", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward",
)
LEARNING_LABELS = {
    "BOTNET", "DDOS", "DOS", "FTP_BRUTE_FORCE", "INFILTRATION",
    "PORTSCAN", "SSH_BRUTE_FORCE", "WEB_ATTACK",
}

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
                blockable INTEGER NOT NULL DEFAULT 1,
                event_id INTEGER

            )
        """)

        alert_columns = {row["name"] for row in conn.execute("PRAGMA table_info(security_alerts)")}
        if "blockable" not in alert_columns:
            conn.execute("ALTER TABLE security_alerts ADD COLUMN blockable INTEGER NOT NULL DEFAULT 1")
        if "event_id" not in alert_columns:
            conn.execute("ALTER TABLE security_alerts ADD COLUMN event_id INTEGER")
        if "previously_blocked" not in alert_columns:
            conn.execute("ALTER TABLE security_alerts ADD COLUMN previously_blocked INTEGER NOT NULL DEFAULT 0")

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
            CREATE TABLE IF NOT EXISTS successful_blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL UNIQUE,
                event_id INTEGER NOT NULL UNIQUE,
                source_ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                risk_score REAL NOT NULL,
                features TEXT NOT NULL,
                block_type TEXT NOT NULL CHECK(block_type IN ('AUTO', 'MANUAL')),
                block_status TEXT NOT NULL CHECK(block_status = 'SUCCESS'),
                blocked_at TEXT NOT NULL,
                block_reference TEXT NOT NULL UNIQUE,
                FOREIGN KEY(alert_id) REFERENCES security_alerts(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                name TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_automation_settings (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                learning_enabled INTEGER NOT NULL DEFAULT 1,
                learning_threshold INTEGER NOT NULL DEFAULT 5,
                learning_window_minutes INTEGER NOT NULL DEFAULT 15,
                auto_block_threshold INTEGER NOT NULL DEFAULT 5,
                auto_block_duration INTEGER NOT NULL DEFAULT 600,
                auto_block_enabled INTEGER NOT NULL DEFAULT 0
            )
        """)
        automation_columns = {row["name"] for row in conn.execute("PRAGMA table_info(ai_automation_settings)")}
        if "auto_block_enabled" not in automation_columns:
            conn.execute("ALTER TABLE ai_automation_settings ADD COLUMN auto_block_enabled INTEGER NOT NULL DEFAULT 0")
        conn.execute("INSERT OR IGNORE INTO ai_automation_settings(id) VALUES(1)")
        threshold_migration = "blocked_learning_threshold_5"
        if not conn.execute("SELECT 1 FROM schema_migrations WHERE name=?", (threshold_migration,)).fetchone():
            conn.execute(
                "UPDATE ai_automation_settings SET learning_threshold=? WHERE id=1 AND learning_threshold=60",
                (DEFAULT_LEARNING_THRESHOLD,),
            )
            conn.execute(
                "INSERT INTO schema_migrations(name, applied_at) VALUES(?, ?)",
                (threshold_migration, datetime.now(timezone.utc).isoformat()),
            )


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

    event_id: Optional[int] = Field(default=None, ge=1)

    previously_blocked: bool = False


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
    learning_threshold: int = Field(default=DEFAULT_LEARNING_THRESHOLD, ge=1, le=100)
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


def _validated_learning_payload(alert):
    """Return the complete model payload, or log why it cannot be trained."""
    event_id = alert["event_id"]
    if not event_id:
        logger.warning("Blocage réussi sans event_id: alerte=%s exclue de l’apprentissage", alert["id"])
        return None
    label = str(alert["attack_type"] or "").strip().upper()
    if label == "PORTSCAN_BEHAVIOR":
        label = "PORTSCAN"
    if label not in LEARNING_LABELS:
        logger.warning("Type d’attaque non pris en charge: alerte=%s label=%r", alert["id"], label)
        return None
    try:
        features = alert["features"]
        features = json.loads(features) if isinstance(features, str) else features
        if not isinstance(features, dict):
            raise ValueError("les caractéristiques ne sont pas un objet")
        missing = [name for name in LEARNING_FEATURES if name not in features]
        if missing:
            raise ValueError("caractéristiques manquantes: " + ", ".join(missing))
        clean = {}
        for name in LEARNING_FEATURES:
            if isinstance(features[name], bool) or not isinstance(features[name], (int, float)):
                raise ValueError(f"valeur non numérique: {name}")
            value = float(features[name])
            if not math.isfinite(value):
                raise ValueError(f"valeur non finie: {name}")
            if value < 0 and not (name in {"Init_Win_bytes_forward", "Init_Win_bytes_backward"} and value == -1):
                raise ValueError(f"valeur négative invalide: {name}")
            clean[name] = value
        risk_score = float(alert["risk_score"])
        if not math.isfinite(risk_score) or not 0 <= risk_score <= 100:
            raise ValueError("score de risque invalide")
        source_ip = str(ip_address(alert["ip_address"]))
        if ip_address(source_ip).version != 4:
            raise ValueError("adresse source non IPv4")
        return {
            "event_id": int(event_id), "source_ip": source_ip,
            "attack_type": label, "risk_score": risk_score,
            "features": clean,
        }
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        logger.warning("Données de blocage inexploitables: alerte=%s: %s", alert["id"], exc)
        return None


def _record_successful_block(alert, block_type):
    """Record only complete, supported examples after iptables confirms the DROP rule."""
    payload = _validated_learning_payload(alert)
    if payload is None:
        return False
    blocked_at = datetime.now(timezone.utc).isoformat()
    reference = f"sentinel-alert:{alert['id']}:event:{payload['event_id']}"
    try:
        with get_connection() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO successful_blocks (
                    alert_id, event_id, source_ip, attack_type, risk_score,
                    features, block_type, block_status, blocked_at, block_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'SUCCESS', ?, ?)
            """, (
                alert["id"], payload["event_id"], payload["source_ip"],
                payload["attack_type"], payload["risk_score"],
                json.dumps(payload["features"], allow_nan=False),
                block_type, blocked_at, reference,
            ))
            inserted = conn.execute("SELECT changes()").fetchone()[0] == 1
    except sqlite3.Error:
        logger.exception("Blocage réel non ajouté au registre d'apprentissage: alerte=%s", alert["id"])
        return False
    if not inserted:
        logger.info("Blocage déjà enregistré ou référence dupliquée: alerte=%s event=%s", alert["id"], payload["event_id"])
    return inserted


def _apply_automatic_block(alert_id, ip):
    """Block only after the configured number of recent AI alerts for one IP."""
    with get_connection() as conn:
        alert = conn.execute(
            "SELECT * FROM security_alerts WHERE id=? AND status='pending'",
            (alert_id,),
        ).fetchone()
        if not alert:
            return False
        settings = conn.execute(
            "SELECT auto_block_enabled, auto_block_threshold, auto_block_duration FROM ai_automation_settings WHERE id = 1"
        ).fetchone()
        if not settings or not settings["auto_block_enabled"]:
            return False
        attempts = conn.execute("""
            SELECT COUNT(*) FROM security_alerts
            WHERE ip_address = ?
              AND blockable = 1
              AND status IN ('pending', 'blocked')
              AND LOWER(COALESCE(source, '')) NOT LIKE '%test%'
              AND LOWER(COALESCE(source, '')) NOT LIKE '%demo%'
              AND julianday(created_at) >= julianday('now', '-15 minutes')
        """, (ip,)).fetchone()[0]
        if attempts < settings["auto_block_threshold"] and not bool(alert["previously_blocked"]):
            return False
        cursor = conn.execute(
            "UPDATE security_alerts SET status='processing' WHERE id=? AND status='pending'",
            (alert_id,),
        )
        if cursor.rowcount != 1:
            return False
        duration = settings["auto_block_duration"]

    try:
        from firewall import firewall_engine_2
        firewall_engine_2.bloquer_ip(ip, duration=duration, scope="both")
        if not firewall_engine_2.verifier_blocage_ip(ip, scope="both"):
            raise RuntimeError("iptables ne confirme pas la règle DROP pour cette IP")
    except Exception as exc:
        logger.exception("Blocage automatique échoué pour l'alerte %s", alert_id)
        with get_connection() as conn:
            conn.execute(
                "UPDATE security_alerts SET status='pending', firewall_result=? WHERE id=? AND status='processing'",
                ("Echec du blocage automatique : " + str(exc)[:400], alert_id),
            )
        return False

    with get_connection() as conn:
        conn.execute("""
            UPDATE security_alerts
            SET status='blocked', reviewed_at=?, reviewed_by='automatic_policy',
                firewall_result=?
            WHERE id=? AND status='processing'
        """, (datetime.now(timezone.utc).isoformat(), f"Blocage automatique appliqué ({duration}s; {attempts} alertes/15 min)", alert_id))
    _record_successful_block(dict(alert), "AUTO")
    return True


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

        settings = conn.execute(
            "SELECT auto_block_enabled FROM ai_automation_settings WHERE id = 1"
        ).fetchone()
        auto_block_enabled = bool(settings and settings["auto_block_enabled"])
        test_source = any(marker in str(data.source).lower() for marker in ("test", "demo"))
        auto_block_requested = auto_block_enabled and not test_source

        # Eviter les doublons en attente pour la même IP.
        existing = None if auto_block_requested else conn.execute("""
            SELECT id, previously_blocked
            FROM security_alerts
            WHERE ip_address = ?
            AND attack_type = ?
            AND status = 'pending'
            AND created_at >= datetime('now', '-10 minutes')
            ORDER BY id DESC
            LIMIT 1
        """, (ip, data.attack_type)).fetchone()

        if existing:
            if data.previously_blocked and not bool(existing["previously_blocked"]):
                conn.execute("""
                    UPDATE security_alerts
                    SET previously_blocked=1,
                        reason=COALESCE(reason, '') || ' | IP déjà bloquée auparavant'
                    WHERE id=?
                """, (existing["id"],))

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
                event_id,
                blockable,
                previously_blocked,
                status,
                created_at

            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
        """, (
            ip,
            data.risk_score,
            data.attack_type,
            data.reason,
            json.dumps(data.features),
            data.source,
            data.event_id,
            int(data.blockable and not collective),
            int(data.previously_blocked and not collective),
            now
        ))

        alert_id = cursor.lastrowid

    if not collective and data.blockable and auto_block_requested:
        _apply_automatic_block(alert_id, ip)
        with get_connection() as conn:
            state = conn.execute("SELECT status, firewall_result FROM security_alerts WHERE id=?", (alert_id,)).fetchone()
        return {
            "message": state["firewall_result"] or "Alerte enregistrée; blocage en attente du nombre configuré d'alertes.",
            "id": alert_id,
            "status": state["status"],
        }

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
        alert_for_learning = dict(row)

    try:
        from firewall import firewall_engine_2
        firewall_engine_2.bloquer_ip(ip)
        if not firewall_engine_2.verifier_blocage_ip(ip):
            raise RuntimeError("iptables ne confirme pas la règle DROP pour cette IP")
        with get_connection() as conn:
            conn.execute("UPDATE security_alerts SET status='blocked', firewall_result='success' WHERE id=? AND status='approved'", (alert_id,))
        _record_successful_block(alert_for_learning, "MANUAL")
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
            SELECT b.*, b.source_ip AS ip_address, a.source,
                   a.status AS alert_status,
                   b.attack_type AS predicted_label,
                   b.attack_type AS confirmed_label,
                   b.alert_id AS external_alert_id
            FROM successful_blocks b
            JOIN security_alerts a ON a.id = b.alert_id
            WHERE b.block_status = 'SUCCESS'
              AND a.status = 'blocked'
            ORDER BY b.id ASC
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


@router.get(
    "/learning/blocked-ips",
    dependencies=[Depends(verify_api_key)]
)
def get_blocked_ip_history():
    """Return block history for the parallel IP-memory path, without features."""
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT id AS external_alert_id, ip_address, attack_type,
                   COALESCE(reviewed_at, created_at) AS blocked_at,
                   firewall_result AS block_result
            FROM security_alerts
            WHERE status='blocked'
              AND (
                    LOWER(COALESCE(firewall_result, ''))='success'
                    OR firewall_result LIKE 'Blocage automatique appliqué%'
              )
            ORDER BY id ASC
        """).fetchall()
    return [dict(row) for row in rows]


@router.get("/automation", dependencies=[Depends(verify_api_key)])
def get_automation_settings():
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM ai_automation_settings WHERE id = 1").fetchone()
    return {
        "settings": {
            "learning_enabled": bool(row["learning_enabled"]),
            "learning_threshold": row["learning_threshold"],
            "learning_window_minutes": row["learning_window_minutes"],
            "auto_block_enabled": bool(row["auto_block_enabled"]),
            "auto_block_threshold": row["auto_block_threshold"],
            "auto_block_duration": row["auto_block_duration"],
        }
    }


@router.put("/automation", dependencies=[Depends(verify_api_key)])
def save_automation_settings(settings: AutomationInput):
    with get_connection() as conn:
        conn.execute("""
            UPDATE ai_automation_settings
            SET learning_enabled = ?, learning_threshold = ?,
                learning_window_minutes = ?, auto_block_threshold = ?,
                auto_block_duration = ?, auto_block_enabled = ?
            WHERE id = 1
        """, (
            int(settings.learning_enabled), settings.learning_threshold,
            settings.learning_window_minutes, settings.auto_block_threshold,
            settings.auto_block_duration, int(settings.auto_block_enabled),
        ))
    mode = "Blocage automatique activé." if settings.auto_block_enabled else "Les alertes attendent une validation administrateur avant blocage."
    return {"message": f"Options enregistrées. {mode}", "settings": get_automation_settings()["settings"]}


# Initialisation de la base
init_ai_database()
