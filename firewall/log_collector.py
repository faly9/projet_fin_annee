"""Collecte des journaux iptables et apprentissage comportemental simple.

Le learner compte les événements SMART_FW BLOCK_PORT par IP source dans une
fenêtre glissante. Une source qui dépasse le seuil peut être bloquée
temporairement par le moteur du projet. Les adresses privées/réservées sont
ignorées afin d'éviter de bloquer les machines du laboratoire.
"""

import ipaddress
import json
import os
import re
import subprocess
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path(os.getenv("SMART_FW_LOG_DIR", Path.home() / ".smart-firewall-starter"))
LOG_FILE = LOG_DIR / "firewall.jsonl"
DEFAULT_WINDOW_SECONDS = int(os.getenv("SMART_FW_LEARN_WINDOW_SECONDS", "60"))
DEFAULT_THRESHOLD = int(os.getenv("SMART_FW_LEARN_THRESHOLD", "10"))
DEFAULT_BLOCK_SECONDS = int(os.getenv("SMART_FW_LEARN_BLOCK_SECONDS", "900"))

_KERNEL_EVENT = re.compile(r"SMART_FW\s+(BLOCK_PORT)\s+.*?SRC=(\S+)(?:\s+.*?DPT=(\d+))?")


def initialiser_logs():
    """Crée le dossier de journaux JSONL s'il n'existe pas."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    LOG_FILE.touch(exist_ok=True)


def enregistrer_evenement(source_ip, event_type, destination_port=None,
                          protocol=None, risk_level="normal", details=""):
    """Ajoute un événement au journal local au format JSON Lines."""
    initialiser_logs()
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": str(source_ip),
        "event_type": str(event_type),
        "destination_port": destination_port,
        "protocol": protocol,
        "risk_level": str(risk_level),
        "details": str(details),
    }
    with LOG_FILE.open("a", encoding="utf-8") as logfile:
        logfile.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event


def lire_evenements():
    """Lit les événements valides, en sautant les lignes JSON corrompues."""
    initialiser_logs()
    events = []
    with LOG_FILE.open("r", encoding="utf-8") as logfile:
        for line in logfile:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                events.append(event)
    return events


def afficher_evenements():
    events = lire_evenements()
    print("\n========== JOURNAUX FIREWALL ==========")
    if not events:
        print("Aucun événement enregistré.")
        return
    for event in events:
        print("[{timestamp}] IP {source_ip} | {event_type} | risque {risk_level}".format(
            timestamp=event.get("timestamp", "?"),
            source_ip=event.get("source_ip", "?"),
            event_type=event.get("event_type", "?"),
            risk_level=event.get("risk_level", "?"),
        ))


def analyser_ligne_noyau(line):
    """Extrait les événements BLOCK_PORT portant le préfixe SMART_FW."""
    match = _KERNEL_EVENT.search(line)
    if not match:
        return None
    try:
        source = str(ipaddress.ip_address(match.group(2)))
    except ValueError:
        return None
    return {
        "event_type": match.group(1),
        "source_ip": source,
        "destination_port": int(match.group(3)) if match.group(3) else None,
        "details": line.strip(),
    }


class ApprentissageLogs:
    """Apprentissage par fréquence d'événements dans une fenêtre temporelle."""

    def __init__(self, window_seconds=DEFAULT_WINDOW_SECONDS,
                 threshold=DEFAULT_THRESHOLD, block_seconds=DEFAULT_BLOCK_SECONDS,
                 clock=time.monotonic, block_ip=None):
        self.window_seconds = int(window_seconds)
        self.threshold = int(threshold)
        self.block_seconds = int(block_seconds)
        if self.window_seconds < 1 or self.threshold < 1 or self.block_seconds < 1:
            raise ValueError("Fenêtre, seuil et durée doivent être positifs.")
        self._clock = clock
        self._events = defaultdict(deque)
        self._blocked = set()
        self._block_ip = block_ip

    def traiter_ligne(self, line):
        """Apprend du journal. Retourne le résultat ou None si ligne ignorée."""
        event = analyser_ligne_noyau(line)
        if not event:
            return None
        now = self._clock()
        source = event["source_ip"]
        bucket = self._events[source]
        bucket.append(now)
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
        # Évite de conserver indéfiniment les IP qui ne génèrent plus d'événements.
        if len(self._events) > 1000:
            for stale_ip, stale_events in list(self._events.items()):
                while stale_events and now - stale_events[0] > self.window_seconds:
                    stale_events.popleft()
                if not stale_events:
                    self._events.pop(stale_ip, None)

        risk = min(100, int(len(bucket) * 100 / self.threshold))
        result = {**event, "events_in_window": len(bucket), "risk_score": risk,
                  "threshold": self.threshold, "blocked": False}
        enregistrer_evenement(
            source, event["event_type"], event["destination_port"],
            risk_level="suspect" if len(bucket) >= self.threshold else "observe",
            details=f"{len(bucket)} événement(s) sur {self.window_seconds}s; {event['details']}",
        )

        if len(bucket) < self.threshold or source in self._blocked:
            return result
        address = ipaddress.ip_address(source)
        if not address.is_global:
            result["decision"] = "ignored_protected_or_non_global"
            return result
        if self._block_ip is None:
            from firewall.firewall_engine_2 import bloquer_ip
            block = bloquer_ip
        else:
            block = self._block_ip
        try:
            block(source, duration=self.block_seconds, scope="both")
        except Exception as exc:
            result["decision"] = "block_failed"
            result["error"] = str(exc)
            return result
        self._blocked.add(source)
        result["blocked"] = True
        result["decision"] = "blocked_temporarily"
        return result


def suivre_journal_noyau(learner=None):
    """Suit les logs noyau Linux avec journalctl et applique l'apprentissage."""
    learner = learner or ApprentissageLogs()
    command = ["journalctl", "-k", "-f", "-n", "0", "-o", "cat"]
    print("Apprentissage actif sur les logs SMART_FW (Ctrl+C pour arrêter).")
    try:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, bufsize=1) as process:
            for line in process.stdout:
                result = learner.traiter_ligne(line)
                if result:
                    print("Observation:", result)
    except FileNotFoundError as exc:
        raise RuntimeError("journalctl est introuvable sur ce système Linux.") from exc

