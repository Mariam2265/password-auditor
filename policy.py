"""Politique de sécurité configurable (fichier JSON) - besoin F5."""
import json
import string


def load_policy(path):
    """Charge la politique depuis un fichier JSON.
    Lève ValueError avec un message clair si le fichier est absent ou invalide."""
    try:
        with open(path, encoding="utf-8") as f:
            policy = json.load(f)
    except FileNotFoundError:
        raise ValueError(f"Fichier de politique introuvable : {path}")
    except json.JSONDecodeError as e:
        raise ValueError(f"Fichier de politique invalide : {e}")
    if not isinstance(policy, dict):
        raise ValueError("La politique doit être un objet JSON")
    validate_policy(policy)
    return policy


def validate_policy(policy):
    """Vérifie les types des règles. Lève ValueError si une règle est invalide."""
    min_len = policy.get("min_length", 0)
    if isinstance(min_len, bool) or not isinstance(min_len, int) or min_len < 0:
        raise ValueError("'min_length' doit être un entier positif")
    for key in ("require_lower", "require_upper", "require_digit",
                "require_symbol", "forbid_username", "forbid_leaked"):
        if key in policy and not isinstance(policy[key], bool):
            raise ValueError(f"'{key}' doit être true ou false")
    words = policy.get("forbidden_words", [])
    if not isinstance(words, list) or not all(isinstance(w, str) for w in words):
        raise ValueError("'forbidden_words' doit être une liste de textes")


def check_policy(pw, policy, username="", leak_count=None):
    """Retourne la liste des règles NON respectées (liste vide = conforme)."""
    violations = []
    min_len = policy.get("min_length", 0)
    if len(pw) < min_len:
        violations.append(f"Longueur inférieure à {min_len} caractères")
    if policy.get("require_lower") and not any(c in string.ascii_lowercase for c in pw):
        violations.append("Aucune minuscule")
    if policy.get("require_upper") and not any(c in string.ascii_uppercase for c in pw):
        violations.append("Aucune majuscule")
    if policy.get("require_digit") and not any(c in string.digits for c in pw):
        violations.append("Aucun chiffre")
    if policy.get("require_symbol") and not any(not c.isalnum() for c in pw):
        violations.append("Aucun symbole")
    for word in policy.get("forbidden_words", []):
        if word.lower() in pw.lower():
            violations.append(f"Contient un mot interdit : {word}")
    if policy.get("forbid_username") and len(username) >= 3 \
            and username.lower() in pw.lower():
        violations.append("Contient l'identifiant du compte")
    if policy.get("forbid_leaked") and leak_count:
        violations.append("Mot de passe présent dans des fuites connues")
    return violations
