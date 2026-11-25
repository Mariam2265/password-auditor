"""Détection des motifs faibles dans un mot de passe."""
import re

KEYBOARD_ROWS = ["azertyuiop", "qsdfghjklm", "wxcvbn", "qwertyuiop",
                 "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e",
                      "$": "s", "5": "s", "7": "t", "!": "i"})


def load_common(path="common_passwords.txt"):
    """Charge la liste des mots de passe courants (un par ligne)."""
    try:
        with open(path, encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


def has_sequence(pw, size=3):
    """Vrai si le mot de passe contient abc, 123, cba, 321..."""
    for i in range(len(pw) - size + 1):
        codes = [ord(c) for c in pw[i:i + size].lower()]
        steps = {codes[j + 1] - codes[j] for j in range(size - 1)}
        if steps == {1} or steps == {-1}:
            return True
    return False


def has_keyboard_run(pw, size=4):
    """Vrai si le mot de passe contient une suite clavier (azer, qwer...)."""
    low = pw.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - size + 1):
            part = row[i:i + size]
            if part in low or part[::-1] in low:
                return True
    return False


def has_repeat(pw, size=3):
    """Vrai si un caractère se répète 'size' fois de suite (aaa)."""
    return re.search(r"(.)\1{%d,}" % (size - 1), pw) is not None


def has_year(pw):
    """Vrai si le mot de passe contient une année (1900-2099)."""
    return re.search(r"(19|20)\d{2}", pw) is not None


def is_common(pw, common):
    """Vrai si le mot de passe (ou sa version 'leet') est dans la liste."""
    low = pw.lower()
    return low in common or low.translate(LEET) in common


def contains_username(pw, username):
    """Vrai si le mot de passe contient l'identifiant (3 caractères min)."""
    return len(username) >= 3 and username.lower() in pw.lower()


def analyze(pw, common, username=""):
    """Retourne la liste des (description, pénalité) détectés."""
    found = []
    if is_common(pw, common):
        found.append(("Mot de passe courant (dictionnaire)", 60))
    if has_sequence(pw):
        found.append(("Séquence détectée (abc, 123...)", 15))
    if has_keyboard_run(pw):
        found.append(("Suite clavier détectée (azerty, qwerty...)", 20))
    if has_repeat(pw):
        found.append(("Répétition de caractères (aaa)", 10))
    if has_year(pw):
        found.append(("Année détectée", 10))
    if contains_username(pw, username):
        found.append(("Contient l'identifiant du compte", 30))
    return found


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