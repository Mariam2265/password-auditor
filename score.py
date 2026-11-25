"""Calcul du score de robustesse (0-100) et du niveau associé."""
import math
import string
from patterns import analyze

# Barème : score minimum -> niveau
LEVELS = [(80, "très fort"), (60, "fort"), (40, "moyen"),
          (20, "faible"), (0, "très faible")]
TARGET_ENTROPY = 80  # bits : une entropie de 80 bits donne 100 points


def alphabet_size(pw):
    """Taille N de l'alphabet utilisé selon les classes de caractères."""
    n = 0
    if any(c in string.ascii_lowercase for c in pw):
        n += 26
    if any(c in string.ascii_uppercase for c in pw):
        n += 26
    if any(c in string.digits for c in pw):
        n += 10
    if any(not c.isalnum() for c in pw):
        n += 32
    return n


def entropy(pw):
    """Entropie estimée : H = L x log2(N)."""
    n = alphabet_size(pw)
    return len(pw) * math.log2(n) if n else 0.0


def level_of(score):
    for minimum, name in LEVELS:
        if score >= minimum:
            return name


def evaluate(pw, common, username=""):
    """Évalue un mot de passe. Retourne un dictionnaire de résultats."""
    h = entropy(pw)
    base = min(100, h / TARGET_ENTROPY * 100)
    issues = analyze(pw, common, username)
    score = max(0, round(base - sum(p for _, p in issues)))
    return {"length": len(pw), "entropy": round(h, 1), "score": score,
            "level": level_of(score), "issues": [d for d, _ in issues]}


def entropy(pw):
    """Entropie estimée : H = L x log2(N)."""
    n = alphabet_size(pw)
    return len(pw) * math.log2(n) if n else 0.0


def level_of(score):
    for minimum, name in LEVELS:
        if score >= minimum:
            return name


def evaluate(pw, common, username=""):
    """Évalue un mot de passe. Retourne un dictionnaire de résultats."""
    h = entropy(pw)
    base = min(100, h / TARGET_ENTROPY * 100)
    issues = analyze(pw, common, username)
    score = max(0, round(base - sum(p for _, p in issues)))
    return {"length": len(pw), "entropy": round(h, 1), "score": score,
            "level": level_of(score), "issues": [d for d, _ in issues]}