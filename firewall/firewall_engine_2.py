
"""
Moteur iptables du projet Smart Firewall.

Fonctionnalités :
- Chaînes dédiées INPUT et FORWARD.
- Blocage et autorisation IPv4 et ports TCP/UDP.
- Blocage/autorisation d'un port pour une IP source précise.
- Filtrage par interface d'entrée (-i) et de sortie (-o).
- Contextes INPUT, FORWARD et BOTH.
- Persistance JSON et restauration des règles.
- Expiration automatique des blocages temporaires.
- Ne modifie pas les politiques globales INPUT/FORWARD/OUTPUT.
- Ne vide jamais les chaînes qui ne sont pas celles du projet.

À utiliser uniquement dans une VM ou un laboratoire autorisé.
"""

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time

from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

CHAIN_INPUT = "SMART_FW_INPUT"
CHAIN_FORWARD = "SMART_FW_FORWARD"

IPTABLES = (
    os.environ.get("SMART_FW_IPTABLES")
    or shutil.which("iptables")
    or "/usr/sbin/iptables"
)

STATE_FILE = Path(
    os.environ.get(
        "SMART_FW_STATE_FILE",
        "/var/lib/smart-firewall/rules.json"
    )
)

MAX_DURATION = 604800  # 7 jours

_state_lock = threading.RLock()
_expiration_thread = None
_expiration_stop = threading.Event()


# ============================================================
# EXCEPTION
# ============================================================

class FirewallError(RuntimeError):
    """Erreur contrôlée du moteur firewall."""


# ============================================================
# EXECUTION IPTABLES
# ============================================================

def _run(args, check=True):
    if os.geteuid() != 0:
        raise FirewallError(
            "Droits insuffisants. Lance le programme avec sudo."
        )

    if not os.path.isfile(IPTABLES):
        raise FirewallError(
            f"iptables introuvable : {IPTABLES}"
        )

    result = subprocess.run(
        [IPTABLES, *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
    )

    if check and result.returncode != 0:
        message = (
            result.stderr.strip()
            or result.stdout.strip()
        )
        raise FirewallError(
            message or "Échec de la commande iptables."
        )

    return result


def _chain_exists(chain):
    return (
        _run(["-S", chain], check=False).returncode == 0
    )


def _ensure_chain(chain):
    if not _chain_exists(chain):
        _run(["-N", chain])


def _ensure_hook(parent, child):
    result = _run(
        ["-C", parent, "-j", child],
        check=False
    )

    if result.returncode != 0:
        _run(["-I", parent, "1", "-j", child])


def _rule_exists(chain, rule):
    return (
        _run(
            ["-C", chain, *rule],
            check=False
        ).returncode == 0
    )


def _add_rule(chain, rule, priority=False):
    if _rule_exists(chain, rule):
        return False

    if priority:
        _run(["-I", chain, "1", *rule])
    else:
        _run(["-A", chain, *rule])

    return True


def _delete_rule(chain, rule):
    removed = False

    while _rule_exists(chain, rule):
        _run(["-D", chain, *rule])
        removed = True

    return removed


# ============================================================
# VALIDATION
# ============================================================

def _validate_ipv4(value):
    try:
        address = ipaddress.ip_address(
            str(value).strip()
        )
    except ValueError as exc:
        raise ValueError(
            "Adresse IPv4 invalide."
        ) from exc

    if address.version != 4:
        raise ValueError(
            "Seules les adresses IPv4 sont acceptées."
        )

    return str(address)


def _validate_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Le port doit être un nombre."
        ) from exc

    if not 1 <= port <= 65535:
        raise ValueError(
            "Le port doit être compris entre 1 et 65535."
        )

    return str(port)


def _validate_protocol(value):
    protocol = str(
        value or "tcp"
    ).strip().lower()

    if protocol not in ("tcp", "udp"):
        raise ValueError(
            "Les protocoles acceptés sont tcp et udp."
        )

    return protocol


def _validate_interface(value):
    if value is None or str(value).strip() == "":
        return None

    name = str(value).strip()

    if len(name) > 15 or not re.fullmatch(
        r"[A-Za-z0-9_.:-]+", name
    ):
        raise ValueError(
            "Nom d'interface invalide."
        )

    available = {
        interface_name
        for _, interface_name in socket.if_nameindex()
    }

    if name not in available:
        raise ValueError(
            f"L'interface {name} n'existe pas."
        )

    return name


def _validate_duration(value):
    if value is None or str(value).strip() == "":
        return None

    try:
        duration = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "La durée doit être exprimée en secondes."
        ) from exc

    if not 1 <= duration <= MAX_DURATION:
        raise ValueError(
            f"La durée doit être entre 1 et {MAX_DURATION} secondes."
        )

    return duration


def _validate_scope(scope):
    scope = str(
        scope or "forward"
    ).strip().lower()

    if scope not in ("input", "forward", "both"):
        raise ValueError(
            "Contexte accepté : input, forward ou both."
        )

    return scope


# ============================================================
# GESTION DES INTERFACES
# ============================================================

def lister_interfaces():
    """Retourne les interfaces Linux et leurs adresses."""

    try:
        output = subprocess.run(
            ["ip", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            check=True
        ).stdout

        links = subprocess.run(
            ["ip", "-o", "link", "show"],
            capture_output=True,
            text=True,
            check=True
        ).stdout

    except (
        OSError,
        subprocess.CalledProcessError
    ) as exc:
        raise FirewallError(
            f"Impossible de détecter les interfaces : {exc}"
        ) from exc

    info = {}

    for line in links.splitlines():
        match = re.match(
            r"\d+:\s+([^:@]+)",
            line
        )

        if match:
            name = match.group(1)

            info[name] = {
                "name": name,
                "state": "UNKNOWN",
                "addresses": []
            }

            state_match = re.search(
                r"\bstate\s+(\S+)",
                line
            )

            if state_match:
                info[name]["state"] = state_match.group(1)

    for line in output.splitlines():
        match = re.match(
            r"\d+:\s+(\S+)\s+inet6?\s+(\S+)",
            line
        )

        if match:
            name = match.group(1).split("@")[0]

            info.setdefault(
                name,
                {
                    "name": name,
                    "state": "UNKNOWN",
                    "addresses": []
                }
            )

            info[name]["addresses"].append(
                match.group(2)
            )

    return list(info.values())


def afficher_interfaces():
    interfaces = lister_interfaces()

    print("\n========== INTERFACES RÉSEAU ==========")

    if not interfaces:
        print("Aucune interface détectée.")
        return

    for item in interfaces:
        addresses = (
            ", ".join(item["addresses"])
            or "aucune adresse IP"
        )

        print(
            f'{item["name"]:<16} '
            f'état={item["state"]:<10} '
            f'{addresses}'
        )


# ============================================================
# CONSTRUCTION DES RÈGLES
# ============================================================

def _chains_for_scope(scope):
    scope = _validate_scope(scope)

    if scope == "input":
        return [CHAIN_INPUT]

    if scope == "forward":
        return [CHAIN_FORWARD]

    return [
        CHAIN_INPUT,
        CHAIN_FORWARD
    ]


def _make_match(
    ip=None,
    port=None,
    protocol=None,
    interface_in=None,
    interface_out=None
):
    args = []

    if interface_in:
        args += ["-i", interface_in]

    if interface_out:
        args += ["-o", interface_out]

    if ip:
        args += ["-s", ip]

    if port:
        args += [
            "-p",
            protocol,
            "--dport",
            port
        ]

    return args


def _log_rule(match, prefix):
    return match + [
        "-m",
        "limit",
        "--limit",
        "5/min",
        "--limit-burst",
        "10",
        "-j",
        "LOG",
        "--log-prefix",
        prefix,
        "--log-level",
        "4"
    ]


def _drop_rule(match):
    return match + ["-j", "DROP"]


def _accept_rule(match):
    return match + ["-j", "ACCEPT"]


# ============================================================
# PERSISTANCE JSON
# ============================================================

def _load_state():
    if not STATE_FILE.exists():
        return []

    try:
        data = json.loads(
            STATE_FILE.read_text(
                encoding="utf-8"
            )
        )

    except (
        OSError,
        json.JSONDecodeError
    ) as exc:
        raise FirewallError(
            f"État JSON illisible ({STATE_FILE}) : {exc}"
        ) from exc

    if not isinstance(data, list):
        raise FirewallError(
            "Le fichier d'état doit contenir une liste JSON."
        )

    for entry in data:
        if (
            not isinstance(entry, dict)
            or entry.get("chain") not in (
                CHAIN_INPUT,
                CHAIN_FORWARD
            )
        ):
            raise FirewallError(
                "Entrée invalide dans le fichier d'état."
            )

        if not isinstance(
            entry.get("rules"),
            list
        ):
            raise FirewallError(
                "Liste de règles invalide dans le fichier d'état."
            )

    return data


def _save_state(entries):
    try:
        STATE_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temp = STATE_FILE.with_suffix(".tmp")

        temp.write_text(
            json.dumps(
                entries,
                indent=2
            ),
            encoding="utf-8"
        )

        os.chmod(temp, 0o600)

        os.replace(
            temp,
            STATE_FILE
        )

    except OSError as exc:
        raise FirewallError(
            f"Impossible d'enregistrer l'état : {exc}"
        ) from exc


def _apply_entry(entry):
    chain = entry["chain"]
    priority = bool(
        entry.get("priority", False)
    )

    for rule in entry["rules"]:
        _add_rule(
            chain,
            rule,
            priority=priority
        )


def _remove_entry_rules(entry):
    for rule in entry.get("rules", []):
        _delete_rule(
            entry["chain"],
            rule
        )


def _restore_state():
    now = time.time()

    with _state_lock:
        entries = _load_state()
        active = []

        for entry in entries:
            expires_at = entry.get("expires_at")

            if (
                expires_at is not None
                and float(expires_at) <= now
            ):
                continue

            active.append(entry)

        # Ces chaînes sont réservées au projet.
        # On les reconstruit depuis le fichier d'état.
        _run(["-F", CHAIN_INPUT])
        _run(["-F", CHAIN_FORWARD])

        for entry in active:
            _apply_entry(entry)

        if len(active) != len(entries):
            _save_state(active)


# ============================================================
# INITIALISATION
# ============================================================

def initialiser():
    """Crée les chaînes, les branche sur INPUT/FORWARD et restaure l'état."""

    global _expiration_thread

    _ensure_chain(CHAIN_INPUT)
    _ensure_chain(CHAIN_FORWARD)

    _ensure_hook(
        "INPUT",
        CHAIN_INPUT
    )

    _ensure_hook(
        "FORWARD",
        CHAIN_FORWARD
    )

    _restore_state()

    if (
        _expiration_thread is None
        or not _expiration_thread.is_alive()
    ):
        _expiration_stop.clear()

        _expiration_thread = threading.Thread(
            target=_expiration_loop,
            name="smart-fw-expiration",
            daemon=True
        )

        _expiration_thread.start()

    print(
        "Smart Firewall initialisé : "
        "chaînes INPUT et FORWARD prêtes."
    )


# ============================================================
# ENREGISTREMENT ET SUPPRESSION DES GROUPES
# ============================================================

def _register_group(
    chain,
    rules,
    description,
    duration=None,
    priority=False
):
    duration = _validate_duration(duration)

    entry = {
        "chain": chain,
        "rules": rules,
        "description": description,
        "expires_at": (
            time.time() + duration
            if duration
            else None
        ),
        "priority": bool(priority),
    }

    with _state_lock:
        entries = _load_state()

        # Évite les doublons exacts.
        if any(
            e.get("chain") == chain
            and e.get("rules") == rules
            for e in entries
        ):
            return False

        applied = []

        try:
            for rule in rules:
                if _add_rule(
                    chain,
                    rule,
                    priority=priority
                ):
                    applied.append(rule)

            entries.append(entry)
            _save_state(entries)

        except Exception:
            for rule in applied:
                _delete_rule(chain, rule)

            raise

    return True


def _remove_group(chain, rules):
    with _state_lock:
        entries = _load_state()
        removed = False

        for rule in rules:
            removed = (
                _delete_rule(chain, rule)
                or removed
            )

        filtered = [
            entry
            for entry in entries
            if not (
                entry.get("chain") == chain
                and entry.get("rules") == rules
            )
        ]

        if len(filtered) != len(entries):
            _save_state(filtered)
            removed = True

    return removed


# ============================================================
# CRÉATION DES BLOCAGES
# ============================================================

def _create_block_entries(
    kind,
    value,
    protocol,
    interface_in,
    interface_out,
    scope,
    duration,
    ip_source=None
):
    chains = _chains_for_scope(scope)

    if interface_out and CHAIN_INPUT in chains:
        raise ValueError(
            "Une interface de sortie (-o) "
            "ne s'applique qu'au trafic FORWARD."
        )

    if interface_out and scope == "both":
        raise ValueError(
            "Choisis FORWARD lorsque tu renseignes "
            "une interface de sortie."
        )

    # Nouvelle option :
    # IP source facultative pour les règles de port.
    if kind == "port" and ip_source is not None:
        ip_source = _validate_ipv4(ip_source)

    created = []

    for chain in chains:
        # L'interface de sortie est réservée à FORWARD.
        out_if = (
            interface_out
            if chain == CHAIN_FORWARD
            else None
        )

        if kind == "ip":
            source_ip = value
            prefix = "SMART_FW BLOCK_IP "
            description = f"IP {value}"

        elif kind == "port":
            source_ip = ip_source
            prefix = "SMART_FW BLOCK_PORT "

            description = (
                f"Port {value}/{protocol}"
            )

            if ip_source:
                description += (
                    f" depuis {ip_source}"
                )

        else:
            raise ValueError(
                "Type de blocage inconnu."
            )

        match = _make_match(
            ip=source_ip,
            port=(
                value
                if kind == "port"
                else None
            ),
            protocol=protocol,
            interface_in=interface_in,
            interface_out=out_if
        )

        rules = [
            _log_rule(match, prefix),
            _drop_rule(match)
        ]

        created.append(
            _register_group(
                chain,
                rules,
                description,
                duration
            )
        )

    return any(created)


# ============================================================
# BLOCAGE ET DÉBLOCAGE IP
# ============================================================

def bloquer_ip(
    address,
    interface_entree=None,
    interface_sortie=None,
    duration=None,
    scope="forward"
):
    ip = _validate_ipv4(address)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    created = _create_block_entries(
        "ip",
        ip,
        None,
        in_if,
        out_if,
        scope,
        duration
    )

    print(
        f"Blocage IP {ip} "
        f"{'créé' if created else 'déjà présent'}."
    )


def verifier_blocage_ip(
    address,
    interface_entree=None,
    interface_sortie=None,
    scope="forward",
):
    """Confirme que les règles DROP existent et sont branchées dans iptables."""
    ip = _validate_ipv4(address)
    in_if = _validate_interface(interface_entree)
    out_if = _validate_interface(interface_sortie)
    chains = _chains_for_scope(scope)

    for chain in chains:
        if out_if and chain == CHAIN_INPUT:
            continue
        if not _chain_exists(chain):
            return False
        parent = "INPUT" if chain == CHAIN_INPUT else "FORWARD"
        if not _rule_exists(parent, ["-j", chain]):
            return False
        match = _make_match(
            ip=ip,
            interface_in=in_if,
            interface_out=out_if if chain == CHAIN_FORWARD else None,
        )
        if not _rule_exists(chain, _drop_rule(match)):
            return False
    return bool(chains)


def debloquer_ip(
    address,
    interface_entree=None,
    interface_sortie=None,
    scope="forward"
):
    ip = _validate_ipv4(address)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    chains = _chains_for_scope(scope)

    if out_if and scope != "forward":
        raise ValueError(
            "L'interface de sortie est réservée "
            "au contexte FORWARD."
        )

    removed = False

    for chain in chains:
        out = (
            out_if
            if chain == CHAIN_FORWARD
            else None
        )

        match = _make_match(
            ip=ip,
            interface_in=in_if,
            interface_out=out
        )

        rules = [
            _log_rule(
                match,
                "SMART_FW BLOCK_IP "
            ),
            _drop_rule(match)
        ]

        removed = (
            _remove_group(chain, rules)
            or removed
        )

    print(
        "Règles de blocage supprimées."
        if removed
        else "Aucune règle correspondante trouvée."
    )


# ============================================================
# AUTORISATION ET RETRAIT AUTORISATION IP
# ============================================================

def autoriser_ip(
    address,
    interface_entree=None,
    interface_sortie=None,
    duration=None,
    scope="forward"
):
    ip = _validate_ipv4(address)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    chains = _chains_for_scope(scope)

    if out_if and scope != "forward":
        raise ValueError(
            "L'interface de sortie est réservée "
            "au contexte FORWARD."
        )

    changed = False

    for chain in chains:
        out = (
            out_if
            if chain == CHAIN_FORWARD
            else None
        )

        match = _make_match(
            ip=ip,
            interface_in=in_if,
            interface_out=out
        )

        changed = _register_group(
            chain,
            [_accept_rule(match)],
            f"Autorisation IP {ip}",
            duration=duration,
            priority=True
        ) or changed

    print(
        "Exception IP ajoutée."
        if changed
        else "Exception IP déjà présente."
    )


def retirer_autorisation_ip(
    address,
    interface_entree=None,
    interface_sortie=None,
    scope="forward"
):
    ip = _validate_ipv4(address)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    chains = _chains_for_scope(scope)

    if out_if and scope != "forward":
        raise ValueError(
            "L'interface de sortie est réservée "
            "au contexte FORWARD."
        )

    removed = False

    for chain in chains:
        out = (
            out_if
            if chain == CHAIN_FORWARD
            else None
        )

        match = _make_match(
            ip=ip,
            interface_in=in_if,
            interface_out=out
        )

        removed = _remove_group(
            chain,
            [_accept_rule(match)]
        ) or removed

    print(
        "Autorisation IP supprimée."
        if removed
        else "Aucune autorisation correspondante."
    )


# ============================================================
# BLOCAGE PORT
# ============================================================

def bloquer_port(
    port,
    protocol="tcp",
    interface_entree=None,
    interface_sortie=None,
    duration=None,
    scope="forward",
    ip_source=None
):
    """
    Bloque un port TCP/UDP.

    ip_source :
        None              -> bloque le port sans restriction d'IP.
        "192.168.20.10"   -> bloque ce port uniquement pour cette IP.
    """

    p = _validate_port(port)
    proto = _validate_protocol(protocol)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    source = (
        _validate_ipv4(ip_source)
        if ip_source is not None
        and str(ip_source).strip() != ""
        else None
    )

    created = _create_block_entries(
        "port",
        p,
        proto,
        in_if,
        out_if,
        scope,
        duration,
        ip_source=source
    )

    if source:
        print(
            f"Blocage du port {p}/{proto} "
            f"pour {source} "
            f"{'créé' if created else 'déjà présent'}."
        )
    else:
        print(
            f"Blocage du port {p}/{proto} "
            f"{'créé' if created else 'déjà présent'}."
        )


# ============================================================
# DÉBLOCAGE PORT
# ============================================================

def debloquer_port(
    port,
    protocol="tcp",
    interface_entree=None,
    interface_sortie=None,
    scope="forward",
    ip_source=None
):
    """
    Supprime un blocage de port.

    ip_source=None :
        Supprime le blocage global du port.

    ip_source renseignée :
        Supprime uniquement le blocage correspondant
        à cette IP source.
    """

    p = _validate_port(port)
    proto = _validate_protocol(protocol)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    source = (
        _validate_ipv4(ip_source)
        if ip_source is not None
        and str(ip_source).strip() != ""
        else None
    )

    chains = _chains_for_scope(scope)

    if out_if and scope != "forward":
        raise ValueError(
            "L'interface de sortie est réservée "
            "au contexte FORWARD."
        )

    removed = False

    for chain in chains:
        out = (
            out_if
            if chain == CHAIN_FORWARD
            else None
        )

        match = _make_match(
            ip=source,
            port=p,
            protocol=proto,
            interface_in=in_if,
            interface_out=out
        )

        rules = [
            _log_rule(
                match,
                "SMART_FW BLOCK_PORT "
            ),
            _drop_rule(match)
        ]

        removed = (
            _remove_group(chain, rules)
            or removed
        )

    if source:
        print(
            f"Blocage du port {p}/{proto} "
            f"pour {source} "
            f"{'supprimé' if removed else 'introuvable'}."
        )
    else:
        print(
            "Blocage du port supprimé."
            if removed
            else "Aucun blocage correspondant."
        )


# ============================================================
# AUTORISATION PORT
# ============================================================

def autoriser_port(
    port,
    protocol="tcp",
    interface_entree=None,
    interface_sortie=None,
    scope="forward",
    ip_source=None,
    duration=None
):
    """
    Autorise un port TCP/UDP.

    ip_source=None :
        Autorise le port sans restriction d'IP.

    ip_source renseignée :
        Autorise uniquement cette IP source pour ce port.
    """

    p = _validate_port(port)
    proto = _validate_protocol(protocol)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    source = (
        _validate_ipv4(ip_source)
        if ip_source is not None
        and str(ip_source).strip() != ""
        else None
    )

    chains = _chains_for_scope(scope)

    if out_if and scope != "forward":
        raise ValueError(
            "L'interface de sortie est réservée "
            "au contexte FORWARD."
        )

    changed = False

    for chain in chains:
        out = (
            out_if
            if chain == CHAIN_FORWARD
            else None
        )

        match = _make_match(
            ip=source,
            port=p,
            protocol=proto,
            interface_in=in_if,
            interface_out=out
        )

        description = (
            f"Autorisation port {p}/{proto}"
        )

        if source:
            description += f" pour {source}"

        changed = _register_group(
            chain,
            [_accept_rule(match)],
            description,
            duration=duration,
            priority=True
        ) or changed

    if source:
        print(
            f"Autorisation du port {p}/{proto} "
            f"pour {source} "
            f"{'ajoutée' if changed else 'déjà présente'}."
        )
    else:
        print(
            "Exception de port ajoutée."
            if changed
            else "Exception déjà présente."
        )


# ============================================================
# RETRAIT AUTORISATION PORT
# ============================================================

def retirer_autorisation_port(
    port,
    protocol="tcp",
    interface_entree=None,
    interface_sortie=None,
    scope="forward",
    ip_source=None
):
    """
    Retire une autorisation de port.

    ip_source=None :
        Retire l'autorisation globale.

    ip_source renseignée :
        Retire uniquement l'autorisation pour cette IP.
    """

    p = _validate_port(port)
    proto = _validate_protocol(protocol)

    in_if = _validate_interface(
        interface_entree
    )

    out_if = _validate_interface(
        interface_sortie
    )

    source = (
        _validate_ipv4(ip_source)
        if ip_source is not None
        and str(ip_source).strip() != ""
        else None
    )

    chains = _chains_for_scope(scope)

    if out_if and scope != "forward":
        raise ValueError(
            "L'interface de sortie est réservée "
            "au contexte FORWARD."
        )

    removed = False

    for chain in chains:
        out = (
            out_if
            if chain == CHAIN_FORWARD
            else None
        )

        match = _make_match(
            ip=source,
            port=p,
            protocol=proto,
            interface_in=in_if,
            interface_out=out
        )

        removed = _remove_group(
            chain,
            [_accept_rule(match)]
        ) or removed

    if source:
        print(
            f"Autorisation du port {p}/{proto} "
            f"pour {source} "
            f"{'supprimée' if removed else 'introuvable'}."
        )
    else:
        print(
            "Autorisation de port supprimée."
            if removed
            else "Aucune autorisation correspondante."
        )


# ============================================================
# EXPIRATION AUTOMATIQUE
# ============================================================

def _expire_due():
    now = time.time()

    with _state_lock:
        entries = _load_state()
        remaining = []

        for entry in entries:
            expires_at = entry.get("expires_at")

            if (
                expires_at is not None
                and float(expires_at) <= now
            ):
                _remove_entry_rules(entry)

                print(
                    "Règle expirée : "
                    f"{entry.get('description', 'règle')}"
                )

            else:
                remaining.append(entry)

        if len(remaining) != len(entries):
            _save_state(remaining)


def _expiration_loop():
    while not _expiration_stop.wait(1):
        try:
            _expire_due()

        except (
            FirewallError,
            OSError,
            ValueError
        ) as exc:
            print(
                f"Erreur expiration : {exc}"
            )


# ============================================================
# AFFICHAGE DES RÈGLES
# ============================================================

def afficher_regles():
    for chain in (
        CHAIN_INPUT,
        CHAIN_FORWARD
    ):
        print(
            f"\n========== {chain} =========="
        )

        if not _chain_exists(chain):
            print("Chaîne absente.")
            continue

        result = _run(
            [
                "-L",
                chain,
                "-n",
                "-v",
                "--line-numbers"
            ]
        )

        print(result.stdout)


def afficher_expirations():
    entries = _load_state()

    temporary = [
        entry
        for entry in entries
        if entry.get("expires_at") is not None
    ]

    if not temporary:
        print(
            "Aucun blocage temporaire enregistré."
        )
        return

    now = time.time()

    print(
        "\n========== RÈGLES TEMPORAIRES =========="
    )

    for entry in temporary:
        remaining = max(
            0,
            int(
                float(entry["expires_at"]) - now
            )
        )

        print(
            f'{entry.get("description", "Règle")} '
            f'| {entry["chain"]} '
            f'| reste {remaining}s'
        )


# ============================================================
# RÉINITIALISATION DES CHAÎNES DU PROJET
# ============================================================

def reinitialiser_chaine_projet():
    """
    Vide uniquement les deux chaînes appartenant à Smart Firewall.
    Les branchements vers INPUT et FORWARD sont conservés.
    """

    for chain in (
        CHAIN_INPUT,
        CHAIN_FORWARD
    ):
        if _chain_exists(chain):
            _run(["-F", chain])

    with _state_lock:
        _save_state([])

    print(
        "Règles du Smart Firewall supprimées. "
        "Les branchements sont conservés."
    )


# ============================================================
# ARRÊT DU GESTIONNAIRE D'EXPIRATION
# ============================================================

def arreter_gestionnaire_expiration():
    _expiration_stop.set()

    if (
        _expiration_thread
        and _expiration_thread.is_alive()
    ):
        _expiration_thread.join(timeout=2)
