# Moteur iptables du projet Smart Firewall.

# Utiliser uniquement dans une VM/laboratoire autorisé.
# Le programme ne vide jamais les règles iptables et ne change pas les politiques
# INPUT/OUTPUT/FORWARD. Il utilise une chaîne dédiée SMART_FIREWALL.
import ipaddress
import os
import subprocess

CHAIN = "SMART_FIREWALL"
IPTABLES = "/usr/sbin/iptables"


class FirewallError(RuntimeError):
    pass


def _run(args, check=True):
    # """Exécute iptables sans shell. Le programme doit être lancé en root."""
    if os.geteuid() != 0:
        raise FirewallError(
            "Droits insuffisants. Lance le programme avec : sudo python3 main.py"
        )

    result = subprocess.run(
        [IPTABLES, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and result.returncode != 0:
        message = result.stderr.strip() or result.stdout.strip()
        raise FirewallError(message or "La commande iptables a échoué.")
    return result


def _validate_ipv4(address):
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError as exc:
        raise ValueError("Adresse IP invalide.") from exc
    if parsed.version != 4:
        raise ValueError("Cette première version prend uniquement IPv4 en charge.")
    return str(parsed)


def _validate_port(port):
    try:
        value = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Le port doit être un nombre.") from exc
    if not 1 <= value <= 65535:
        raise ValueError("Le port doit être compris entre 1 et 65535.")
    return str(value)


def _validate_protocol(protocol):
    protocol = protocol.lower().strip()
    if protocol not in ("tcp", "udp"):
        raise ValueError("Protocole accepté : tcp ou udp.")
    return protocol


def _exists(rule):
    return _run(["-C", CHAIN, *rule], check=False).returncode == 0


def initialiser():
    """Crée la chaîne dédiée et attache à input sans toucher aux autres règles"""
    if _run(["-L", CHAIN], check=False).returncode != 0:
        _run(["-N", CHAIN])

    if _run(["-C", "INPUT", "-j", CHAIN], check=False).returncode != 0:
        _run(["-I", "INPUT", "1", "-j", CHAIN])

    print(f"Chaîne {CHAIN} prête.")


def bloquer_ip(address):
    ip = _validate_ipv4(address)
    log_rule = [
        "-s", ip, "-m", "limit", "--limit", "5/min",
        "--limit-burst", "10", "-j", "LOG",
        "--log-prefix", "SMART_FW BLOCK_IP ", "--log-level", "4",
    ]
    drop_rule = ["-s", ip, "-j", "DROP"]

    if not _exists(drop_rule):
        if not _exists(log_rule):
            _run(["-A", CHAIN, *log_rule])
        _run(["-A", CHAIN, *drop_rule])
        print(f"{ip} : blocage ajouté.")
    else:
        print(f"{ip} est déjà bloquée.")


def debloquer_ip(address):
    ip = _validate_ipv4(address)
    drop_rule = ["-s", ip, "-j", "DROP"]
    log_rule = [
        "-s", ip, "-m", "limit", "--limit", "5/min",
        "--limit-burst", "10", "-j", "LOG",
        "--log-prefix", "SMART_FW BLOCK_IP ", "--log-level", "4",
    ]
    removed = False
    for rule in (drop_rule, log_rule):
        while _exists(rule):
            _run(["-D", CHAIN, *rule])
            removed = True
    print(f"Règles de blocage de {ip} supprimées." if removed
          else f"Aucune règle de blocage trouvée pour {ip}.")


def autoriser_ip(address):
    # """Ajoute une exception ACCEPT en tête de la chaîne du projet."""
    ip = _validate_ipv4(address)
    rule = ["-s", ip, "-j", "ACCEPT"]
    if not _exists(rule):
        _run(["-I", CHAIN, "1", *rule])
    print(f"Exception d'autorisation ajoutée pour {ip}.")


def retirer_autorisation_ip(address):
    ip = _validate_ipv4(address)
    rule = ["-s", ip, "-j", "ACCEPT"]
    removed = False
    while _exists(rule):
        _run(["-D", CHAIN, *rule])
        removed = True
    print("Autorisation supprimée." if removed else "Aucune autorisation trouvée.")


def bloquer_port(port, protocol="tcp"):
    p = _validate_port(port)
    proto = _validate_protocol(protocol)
    log_rule = [
        "-p", proto, "--dport", p, "-m", "limit",
        "--limit", "5/min", "--limit-burst", "10",
        "-j", "LOG", "--log-prefix", "SMART_FW BLOCK_PORT ",
        "--log-level", "4",
    ]
    drop_rule = ["-p", proto, "--dport", p, "-j", "DROP"]
    if not _exists(drop_rule):
        if not _exists(log_rule):
            _run(["-A", CHAIN, *log_rule])
        _run(["-A", CHAIN, *drop_rule])
        print(f"Port {p}/{proto} : blocage ajouté.")
    else:
        print(f"Port {p}/{proto} déjà bloqué.")


def debloquer_port(port, protocol="tcp"):
    p = _validate_port(port)
    proto = _validate_protocol(protocol)
    drop_rule = ["-p", proto, "--dport", p, "-j", "DROP"]
    log_rule = [
        "-p", proto, "--dport", p, "-m", "limit",
        "--limit", "5/min", "--limit-burst", "10",
        "-j", "LOG", "--log-prefix", "SMART_FW BLOCK_PORT ",
        "--log-level", "4",
    ]
    removed = False
    for rule in (drop_rule, log_rule):
        while _exists(rule):
            _run(["-D", CHAIN, *rule])
            removed = True
    print("Règles de blocage du port supprimées." if removed
          else "Aucune règle de blocage trouvée.")


def autoriser_port(port, protocol="tcp"):
    # """Ajoute une exception ACCEPT pour le port dans la chaîne du projet."""
    p = _validate_port(port)
    proto = _validate_protocol(protocol)
    rule = ["-p", proto, "--dport", p, "-j", "ACCEPT"]
    if not _exists(rule):
        _run(["-I", CHAIN, "1", *rule])
    print(f"Exception d'autorisation ajoutée pour {p}/{proto}.")


def retirer_autorisation_port(port, protocol="tcp"):
    p = _validate_port(port)
    proto = _validate_protocol(protocol)
    rule = ["-p", proto, "--dport", p, "-j", "ACCEPT"]
    removed = False
    while _exists(rule):
        _run(["-D", CHAIN, *rule])
        removed = True
    print("Autorisation du port supprimée." if removed
          else "Aucune autorisation trouvée.")


def afficher_regles():
    result = _run(["-L", CHAIN, "-n", "-v", "--line-numbers"], check=False)
    if result.returncode != 0:
        print(f"La chaîne {CHAIN} n'existe pas encore. Lance d'abord l'initialisation.")
        return
    print(result.stdout)


def afficher_toutes_regles():
    result = _run(["-L", "-n", "-v", "--line-numbers"])
    print(result.stdout)


def reinitialiser_chaine_projet():
    # """Supprime uniquement les règles de la chaîne du projet, pas les autres."""
    if _run(["-L", CHAIN], check=False).returncode != 0:
        print("La chaîne du projet n'existe pas.")
        return
    _run(["-F", CHAIN])
    print(f"Règles de {CHAIN} supprimées. Le branchement INPUT est conservé.")
