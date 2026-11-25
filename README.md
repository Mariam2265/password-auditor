Auditeur de robustesse des mots de passe

Mini-projet « Python pour la Cybersécurité » — TEK-UP, semestre 1, AU 2026/2027 Classe : ING-4-S-SSIR-A — Mariam Chikhaoui, Malek Mallek

Outil d'audit défensif, en ligne de commande, qui évalue la robustesse de mots de passe, vérifie s'ils ont fuité sans jamais les transmettre, et produit un rapport de conformité à une politique de sécurité configurable.

Cadre éthique et sécurité
L'outil est testé uniquement avec des comptes et des mots de passe fictifs.
Le mot de passe n'est jamais écrit dans les journaux ni dans les rapports (il est masqué : P*******).
Vérification de fuite par k-anonymat : seuls les 5 premiers caractères du hash SHA-1 sont envoyés à l'API Have I Been Pwned, en HTTPS avec vérification du certificat. La comparaison du suffixe se fait en local.
--password est réservé aux tests (l'argument reste visible dans l'historique du terminal). Pour un usage normal, le mot de passe est saisi de façon masquée.
Fonctionnalités
Code	Fonctionnalité	Module
F1	Saisie masquée, argument de test, ou fichier de comptes	audit.py, batch.py
F2	Score 0-100, entropie, niveau de robustesse	score.py
F3	Détection des motifs faibles	patterns.py
F4	Vérification de fuite (HIBP, k-anonymat, cache, mode hors ligne)	leak.py
F5	Politique de sécurité configurable (JSON)	policy.py, policy.json
F6	Audit en lot, détection des réutilisations, statistiques	batch.py
F7	Rapport console, JSON et HTML avec recommandations	report.py
F8	Interface en ligne de commande (argparse)	audit.py
Installation

Prérequis : Python 3.10 ou supérieur.

python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux
pip install -r requirements.txt
Utilisation

Un mot de passe (saisie masquée) :

python audit.py

Un mot de passe pour un test, avec identifiant et politique :

python audit.py --password "P@ssw0rd" --user mariam --policy policy.json

Mode hors ligne (sans vérification de fuite) :

python audit.py --password "P@ssw0rd" --offline

Audit en lot avec rapport HTML ou JSON :

python audit.py --file accounts.csv --policy policy.json --output rapport.html --format html
python audit.py --file accounts.csv --policy policy.json --output rapport.json
Option	Rôle
--password	mot de passe à auditer (tests uniquement)
--file	fichier de comptes, une ligne identifiant;mot_de_passe
--user	identifiant du compte (audit d'un seul mot de passe)
--policy	fichier JSON de politique de sécurité
--output	fichier de rapport à écrire (audit en lot)
--format	json (défaut) ou html
--offline	désactive la vérification de fuite
--help	affiche l'aide
Politique de sécurité (policy.json)
json
{
  "min_length": 12,
  "require_lower": true,
  "require_upper": true,
  "require_digit": true,
  "require_symbol": true,
  "forbidden_words": ["password", "motdepasse", "tekup"],
  "forbid_username": true,
  "forbid_leaked": true
}

Toutes les règles sont facultatives. Un fichier absent, mal formé ou avec des types invalides produit un message d'erreur clair, sans arrêt brutal.

Barème du score

Entropie : H = L × log2(N), où L est la longueur et N la taille de l'alphabet utilisé : minuscules (26), majuscules (26), chiffres (10), symboles (32).

Score de base : min(100, H / 80 × 100). Une entropie de 80 bits ou plus donne 100 points (valeur de référence TARGET_ENTROPY).

Pénalités (soustraites du score de base, score final borné à 0) :

Motif détecté	Pénalité
Mot de passe courant (dictionnaire, y compris variantes « leet »)	60
Contient l'identifiant du compte	30
Suite clavier (azerty, qwerty…)	20
Séquence (abc, 1234…)	15
Répétition (aaa)	10
Année (1900-2099)	10

Niveaux : 0-19 très faible, 20-39 faible, 40-59 moyen, 60-79 fort, 80-100 très fort.

Justification : l'entropie mesure la force théorique, mais un mot de passe prévisible comme Azerty123! est bien plus faible que son entropie ne le suggère ; les pénalités corrigent cet écart.

Structure du projet
audit.py               point d'entrée en ligne de commande
score.py               entropie, score et niveau
patterns.py            détection des motifs faibles
leak.py                API Have I Been Pwned (k-anonymat, cache, débit limité)
policy.py              chargement et vérification de la politique
batch.py               audit en lot, réutilisations, statistiques
report.py              rapport JSON / HTML et recommandations
common_passwords.txt   dictionnaire modifiable
policy.json            exemple de politique
accounts.csv           exemple de comptes fictifs
demo_cache.py          démonstration du cache
test_*.py              tests unitaires
Tests
python -m unittest -v
Limites et améliorations possibles
Le dictionnaire fourni est court : il est à compléter (la vérification HIBP couvre en pratique les mots de passe courants).
Seules les années sont détectées, pas les dates complètes.
Le cache des réponses de l'API existe pendant une exécution et n'est pas sauvegardé entre deux exécutions.
Pas d'export CSV (JSON et HTML uniquement).