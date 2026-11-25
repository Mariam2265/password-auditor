"""Audit en lot d'une liste de comptes fictifs - besoin F6."""
import hashlib
from collections import Counter
from score import evaluate
from leak import check_leak
from policy import check_policy


def mask(pw):
    """Masque le mot de passe pour l'affichage : P*********"""
    return pw[0] + "*" * (len(pw) - 1) if pw else ""


def read_accounts(path):
    """Lit un fichier CSV/TXT au format identifiant;mot_de_passe.
    Retourne (liste de comptes, nombre de lignes ignorées)."""
    accounts, skipped = [], 0
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                user, sep, pw = line.partition(";")
                if not sep or not user.strip() or not pw:
                    skipped += 1
                    continue
                accounts.append((user.strip(), pw))
    except FileNotFoundError:
        raise ValueError(f"Fichier de comptes introuvable : {path}")
    except UnicodeDecodeError:
        raise ValueError("Le fichier doit être encodé en UTF-8")
    return accounts, skipped


def find_reused(accounts):
    """Retourne {identifiant: [autres comptes avec le même mot de passe]}.
    On compare des empreintes SHA-256 en mémoire, jamais les mots de passe."""
    groups = {}
    for user, pw in accounts:
        digest = hashlib.sha256(pw.encode("utf-8")).hexdigest()
        groups.setdefault(digest, []).append(user)
    reused = {}
    for users in groups.values():
        if len(users) > 1:
            for u in users:
                reused[u] = [x for x in users if x != u]
    return reused


def audit_accounts(accounts, common, policy=None, offline=True):
    """Audite chaque compte. Les résultats ne contiennent PAS le mot de passe."""
    reused = find_reused(accounts)
    results = []
    for user, pw in accounts:
        res = evaluate(pw, common, user)
        count = None if offline else check_leak(pw)
        violations = check_policy(pw, policy, user, count) if policy else None
        results.append({
            "user": user, "masked": mask(pw), "score": res["score"], "level": res["level"],
            "issues": res["issues"], "leak_count": count,
            "violations": violations, "reused_with": reused.get(user, []),
        })
    return results


def statistics(results, has_policy=False):
    """Statistiques globales du lot."""
    total = len(results)
    levels = Counter(r["level"] for r in results)
    stats = {
        "total": total,
        "levels": dict(levels),
        "compromised": sum(1 for r in results if r["leak_count"]),
        "reused": sum(1 for r in results if r["reused_with"]),
    }
    if has_policy and total:
        ok = sum(1 for r in results if not r["violations"])
        stats["compliance_rate"] = round(100 * ok / total)
    return stats
