# Smart Firewall — version de départ

## Contenu
- `firewall/firewall_engine.py` : règles iptables IPv4, TCP/UDP, IP et ports.
- `firewall/rules_manager.py` : menu interactif.
- `firewall/log_collector.py` : lecture/export des événements noyau `SMART_FW`.
- `main.py` : lancement du menu.

## Installation sur Ubuntu Server
```bash
sudo apt update
sudo apt install -y python3 iptables
```

## Lancement
Depuis le dossier `smart-firewall` :
```bash
sudo python3 main.py
```

Le programme doit être lancé avec `sudo` car il appelle directement iptables.
Ne configurez pas sudo sans mot de passe pour ce projet.

## Sécurité et limites
- À utiliser uniquement dans une VM/laboratoire ou sur un système que vous administrez.
- Le programme crée une chaîne `SMART_FIREWALL` et l'attache à INPUT.
- Il ne vide pas les chaînes système et ne change pas les politiques par défaut.
- Les règles sont en mémoire et peuvent disparaître au redémarrage. La persistance sera ajoutée séparément.
- Les règles `ACCEPT` sont des exceptions dans la chaîne du projet ; les autres règles du système continuent de s'appliquer.
- Le filtrage actuel concerne le trafic IPv4 entrant (INPUT), pas le routage FORWARD ni IPv6.
- Le journal noyau doit être consulté avec les droits adaptés.
- Ne bloquez pas l'adresse IP depuis laquelle vous administrez le serveur en SSH.
