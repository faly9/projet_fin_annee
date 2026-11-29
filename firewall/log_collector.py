import json
import os
from datetime import datetime, timezone

LOG_DIR = os.path.expanduser(~smart-firewall-starterlogs)
LOG_FILE = os.path.join(LOG_DIR, firewall.log)


def initialiser_logs()
    Crée le dossier et le fichier de logs si nécessaire.
    os.makedirs(LOG_DIR, exist_ok=True)

    if not os.path.exists(LOG_FILE)
        with open(LOG_FILE, a, encoding=utf-8)
            pass


def enregistrer_evenement(
    source_ip,
    event_type,
    destination_port=None,
    protocol=None,
    risk_level=normal,
    details=
)
    Enregistre un événement au format JSON.

    initialiser_logs()

    evenement = {
        timestamp datetime.now(timezone.utc).isoformat(),
        source_ip source_ip,
        event_type event_type,
        destination_port destination_port,
        protocol protocol,
        risk_level risk_level,
        details details
    }

    with open(LOG_FILE, a, encoding=utf-8) as fichier
        fichier.write(json.dumps(evenement) + n)

    print(Événement enregistré , source_ip)


def lire_evenements()
    Lit les événements enregistrés.

    initialiser_logs()
    evenements = []

    with open(LOG_FILE, r, encoding=utf-8) as fichier
        for ligne in fichier
            try
                evenements.append(json.loads(ligne))
            except json.JSONDecodeError
                continue

    return evenements


def afficher_evenements()
    Affiche les événements enregistrés.

    evenements = lire_evenements()

    print(n========== JOURNAUX FIREWALL ==========)

    if not evenements
        print(Aucun événement enregistré.)
        return

    for evenement in evenements
        print(
            f[{evenement['timestamp']}] 
            fIP {evenement['source_ip']}  
            fType {evenement['event_type']}  
            fRisque {evenement['risk_level']}
        )
