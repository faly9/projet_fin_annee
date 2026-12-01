# manager = r'''"""Interface en ligne de commande du Smart Firewall."""

from firewall.firewall_engine_2 import (
    initialiser,
    lister_interfaces,
    afficher_interfaces,
    bloquer_ip,
    debloquer_ip,
    autoriser_ip,
    retirer_autorisation_ip,
    bloquer_port,
    debloquer_port,
    autoriser_port,
    retirer_autorisation_port,
    afficher_regles,
    afficher_expirations,
    reinitialiser_chaine_projet,
    arreter_gestionnaire_expiration,
    FirewallError,
)
from firewall.log_collector import afficher_evenements, suivre_journal_noyau


def demander_scope():
    print("\nContexte du filtrage :")
    print("1. INPUT   : trafic destiné au firewall")
    print("2. FORWARD : trafic traversant le firewall")
    print("3. BOTH    : INPUT et FORWARD")
    choice = input("Choix [2] : ").strip() or "2"
    mapping = {"1": "input", "2": "forward", "3": "both"}
    if choice not in mapping:
        raise ValueError("Choix de contexte invalide.")
    return mapping[choice]


def demander_interface_entree():
    value = input("Interface entrante -i (vide = toutes) : ").strip()
    return value or None


def demander_interface_sortie(scope):
    if scope != "forward":
        return None
    value = input("Interface sortante -o (vide = toutes) : ").strip()
    return value or None


def demander_interfaces(scope):
    interface_in = demander_interface_entree()
    interface_out = demander_interface_sortie(scope)
    return interface_in, interface_out


def demander_duree():
    value = input("Durée en secondes (vide = permanent) : ").strip()
    return value or None


def demander_ip():
    address = input("Adresse IPv4 : ").strip()
    scope = demander_scope()
    interface_in, interface_out = demander_interfaces(scope)
    return address, scope, interface_in, interface_out


def demander_port_et_protocole():
    port = input("Port (1-65535) : ").strip()
    protocol = input("Protocole (tcp/udp) [tcp] : ").strip() or "tcp"
    scope = demander_scope()
    interface_in, interface_out = demander_interfaces(scope)
    return port, protocol, scope, interface_in, interface_out


def menu():
    try:
        initialiser()
        while True:
            print("""
========== SMART FIREWALL ==========

1. Bloquer une adresse IPv4
2. Débloquer une adresse IPv4
3. Autoriser une adresse IPv4
4. Retirer l'autorisation d'une IPv4

5. Bloquer un port TCP/UDP
6. Débloquer un port TCP/UDP
7. Autoriser un port TCP/UDP
8. Retirer l'autorisation d'un port

9. Afficher les règles du projet
10. Réinitialiser les règles du projet
11. Afficher les règles temporaires
12. Détecter les interfaces réseau
13. Démarrer l'auto-apprentissage depuis les logs noyau
14. Afficher les événements appris

0. Quitter
""")
            choice = input("Choix : ").strip()
            try:
                if choice == "1":
                    address, scope, in_if, out_if = demander_ip()
                    duration = demander_duree()
                    bloquer_ip(
                        address,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        duration=duration,
                        scope=scope,
                    )

                elif choice == "2":
                    address, scope, in_if, out_if = demander_ip()
                    debloquer_ip(
                        address,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        scope=scope,
                    )

                elif choice == "3":
                    address, scope, in_if, out_if = demander_ip()
                    autoriser_ip(
                        address,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        scope=scope,
                    )

                elif choice == "4":
                    address, scope, in_if, out_if = demander_ip()
                    retirer_autorisation_ip(
                        address,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        scope=scope,
                    )

                elif choice == "5":
                    port, protocol, scope, in_if, out_if = demander_port_et_protocole()
                    duration = demander_duree()
                    bloquer_port(
                        port, protocol,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        duration=duration,
                        scope=scope,
                    )

                elif choice == "6":
                    port, protocol, scope, in_if, out_if = demander_port_et_protocole()
                    debloquer_port(
                        port, protocol,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        scope=scope,
                    )

                elif choice == "7":
                    port, protocol, scope, in_if, out_if = demander_port_et_protocole()
                    autoriser_port(
                        port, protocol,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        scope=scope,
                    )

                elif choice == "8":
                    port, protocol, scope, in_if, out_if = demander_port_et_protocole()
                    retirer_autorisation_port(
                        port, protocol,
                        interface_entree=in_if,
                        interface_sortie=out_if,
                        scope=scope,
                    )

                elif choice == "9":
                    afficher_regles()

                elif choice == "10":
                    confirmation = input(
                        "Supprimer toutes les règles des chaînes SMART_FW_INPUT "
                        "et SMART_FW_FORWARD ? (oui/non) : "
                    ).strip().lower()
                    if confirmation == "oui":
                        reinitialiser_chaine_projet()
                    else:
                        print("Opération annulée.")

                elif choice == "11":
                    afficher_expirations()

                elif choice == "12":
                    afficher_interfaces()

                elif choice == "13":
                    try:
                        suivre_journal_noyau()
                    except KeyboardInterrupt:
                        print("\nAuto-apprentissage arrêté.")
                    except RuntimeError as exc:
                        print(f"Erreur de collecte : {exc}")

                elif choice == "14":
                    afficher_evenements()

                elif choice == "0":
                    print("Fin du programme.")
                    break

                else:
                    print("Choix invalide.")

            except (ValueError, FirewallError) as exc:
                print(f"Erreur : {exc}")

    except FirewallError as exc:
        print(f"Erreur du pare-feu : {exc}")
    finally:
        arreter_gestionnaire_expiration()
