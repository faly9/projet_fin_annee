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

## Auto-apprentissage à partir des journaux

Dans le menu, choisir `13` pour suivre les journaux noyau `SMART_FW` (arrêt avec
`Ctrl+C`). Le learner compte les événements `SMART_FW BLOCK_PORT` par adresse
source sur une fenêtre glissante. À partir de 10 événements en 60 secondes,
il demande au moteur de bloquer l'IP en `INPUT` et `FORWARD` pour 15 minutes.
Les adresses non publiques (loopback, privées, link-local, multicast et réservées)
sont ignorées. Chaque observation et son score sont enregistrés en JSON Lines
dans `~/.smart-firewall-starter/firewall.jsonl`; le choix `14` affiche l'historique.

Les paramètres peuvent être adaptés avant le lancement :

```bash
SMART_FW_LEARN_WINDOW_SECONDS=60 \\
SMART_FW_LEARN_THRESHOLD=10 \\
SMART_FW_LEARN_BLOCK_SECONDS=900 \\
sudo --preserve-env=SMART_FW_LEARN_WINDOW_SECONDS,SMART_FW_LEARN_THRESHOLD,SMART_FW_LEARN_BLOCK_SECONDS python3 main.py
```

Le mécanisme utilise une règle comportementale transparente (fréquence dans le
temps), pas un réentraînement statistique du modèle. Les logs `BLOCK_PORT`
doivent être émis par une règle iptables déjà configurée; ils indiquent donc des
tentatives correspondant à un port que l'administrateur a choisi de bloquer.
La consultation de `journalctl -k` peut nécessiter les droits root.
