"""Génération du rapport JSON / HTML avec recommandations - besoin F7."""
import html
import json
from datetime import datetime

ISSUE_TIPS = {
    "dictionnaire": "Éviter les mots courants et leurs variantes (p@ssw0rd).",
    "Séquence": "Éviter les suites comme abc ou 1234.",
    "Suite clavier": "Éviter les suites de touches (azerty, qwerty).",
    "Répétition": "Éviter de répéter le même caractère.",
    "Année": "Éviter les années et les dates.",
    "identifiant": "Ne pas inclure l'identifiant du compte dans le mot de passe.",
}


def recommendations(r):
    """Liste de recommandations concrètes pour un compte."""
    recs = []
    if r["leak_count"]:
        recs.append("Changer ce mot de passe immédiatement : il apparaît "
                    "dans des fuites connues.")
    if r["reused_with"]:
        recs.append("Utiliser un mot de passe différent par compte "
                    "(partagé avec : " + ", ".join(r["reused_with"]) + ").")
    for issue in r["issues"]:
        for key, tip in ISSUE_TIPS.items():
            if key in issue and tip not in recs:
                recs.append(tip)
    if r["violations"]:
        recs.append("Respecter la politique : " + " ; ".join(r["violations"]) + ".")
    if r["level"] in ("très faible", "faible", "moyen"):
        recs.append("Allonger le mot de passe (12 caractères ou plus) et "
                    "mélanger minuscules, majuscules, chiffres et symboles.")
    return recs or ["Aucune action nécessaire."]


def build_report(results, stats, skipped):
    """Construit le dictionnaire du rapport (sans aucun mot de passe en clair)."""
    accounts = []
    for r in sorted(results, key=lambda x: x["score"]):  # plus faibles d'abord
        item = dict(r)
        item["recommendations"] = recommendations(r)
        accounts.append(item)
    return {"generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "statistics": stats, "skipped_lines": skipped,
            "accounts": accounts}


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


def _e(value):
    """Échappe une valeur avant de l'insérer dans le HTML (protection XSS)."""
    return html.escape(str(value))


def write_html(report, path):
    s = report["statistics"]
    rows = []
    for a in report["accounts"]:
        leak = "non vérifié" if a["leak_count"] is None else (
            f"{a['leak_count']} fuites" if a["leak_count"] else "aucune")
        pol = "-" if a["violations"] is None else (
            "non conforme" if a["violations"] else "conforme")
        recs = "".join(f"<li>{_e(x)}</li>" for x in a["recommendations"])
        rows.append(
            f"<tr><td>{_e(a['user'])}</td><td>{_e(a['masked'])}</td>"
            f"<td>{_e(a['score'])}/100</td><td>{_e(a['level'])}</td>"
            f"<td>{_e(leak)}</td><td>{_e(pol)}</td>"
            f"<td>{_e(', '.join(a['reused_with']) or '-')}</td>"
            f"<td><ul>{recs}</ul></td></tr>")
    compliance = (f"<li>Taux de conformité : {_e(s['compliance_rate'])} %</li>"
                  if "compliance_rate" in s else "")
    page = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Rapport d'audit des mots de passe</title>
<style>
body{{font-family:Arial,sans-serif;margin:2rem;color:#222}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ccc;padding:6px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} ul{{margin:0;padding-left:1.2rem}}
</style></head><body>
<h1>Rapport d'audit des mots de passe</h1>
<p>Généré le {_e(report['generated'])} (données fictives, mots de passe masqués)</p>
<h2>Statistiques</h2>
<ul>
<li>Comptes audités : {_e(s['total'])} (lignes ignorées : {_e(report['skipped_lines'])})</li>
<li>Répartition par niveau : {_e(s['levels'])}</li>
<li>Mots de passe compromis : {_e(s['compromised'])}</li>
<li>Comptes à mot de passe réutilisé : {_e(s['reused'])}</li>
{compliance}
</ul>
<h2>Détail par compte</h2>
<table>
<tr><th>Compte</th><th>Mot de passe</th><th>Score</th><th>Niveau</th>
<th>Fuite</th><th>Politique</th><th>Réutilisé avec</th><th>Recommandations</th></tr>
{''.join(rows)}
</table></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
