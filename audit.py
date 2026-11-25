"""Auditeur de robustesse des mots de passe - point d'entrée (CLI)."""
import argparse
import getpass
from patterns import load_common
from score import evaluate
from leak import check_leak
from policy import load_policy, check_policy
from batch import read_accounts, audit_accounts, statistics, mask
from report import build_report, write_json, write_html


def run_single(args, policy):
    """Audit d'un mot de passe unique."""
    pw = args.password or getpass.getpass("Mot de passe à auditer : ")
    result = evaluate(pw, load_common(), args.user)

    print(f"\nMot de passe : {mask(pw)}")
    print(f"Longueur     : {result['length']}")
    print(f"Entropie     : {result['entropy']} bits")
    print(f"Score        : {result['score']}/100 ({result['level']})")
    for issue in result["issues"]:
        print(f"  - {issue}")

    count = None
    if args.offline:
        print("Fuite        : non vérifiée (mode hors ligne)")
    else:
        count = check_leak(pw)
        if count is None:
            print("Fuite        : vérification impossible (réseau)")
        elif count:
            print(f"Fuite        : TROUVÉ dans {count} fuites connues")
        else:
            print("Fuite        : aucune fuite connue")

    if policy is not None:
        violations = check_policy(pw, policy, args.user, count)
        if violations:
            print("Politique    : NON CONFORME")
            for v in violations:
                print(f"  - {v}")
        else:
            print("Politique    : CONFORME")
    if args.output:
        print("Note         : --output s'applique uniquement à l'audit en lot (--file)")


def run_batch(args, policy):
    """Audit en lot d'un fichier de comptes."""
    try:
        accounts, skipped = read_accounts(args.file)
    except ValueError as e:
        print(f"Erreur : {e}")
        return
    results = audit_accounts(accounts, load_common(), policy, args.offline)

    print(f"\n{'Compte':<12}{'Score':<9}{'Niveau':<13}{'Fuite':<12}"
          f"{'Politique':<14}Réutilisé avec")
    print("-" * 75)
    for r in results:
        leak = "non vérifié" if r["leak_count"] is None else (
            f"{r['leak_count']}x" if r["leak_count"] else "non")
        pol = "-" if r["violations"] is None else (
            "NON CONFORME" if r["violations"] else "conforme")
        reuse = ", ".join(r["reused_with"]) or "-"
        print(f"{r['user']:<12}{str(r['score']) + '/100':<9}{r['level']:<13}"
              f"{leak:<12}{pol:<14}{reuse}")

    s = statistics(results, policy is not None)
    print("\n=== Statistiques ===")
    print(f"Comptes audités          : {s['total']} (lignes ignorées : {skipped})")
    print(f"Répartition par niveau   : {s['levels']}")
    print(f"Mots de passe compromis  : {s['compromised']}")
    print(f"Mots de passe réutilisés : {s['reused']} comptes concernés")
    if "compliance_rate" in s:
        print(f"Taux de conformité       : {s['compliance_rate']} %")

    if args.output:
        report = build_report(results, s, skipped)
        try:
            if args.format == "html":
                write_html(report, args.output)
            else:
                write_json(report, args.output)
        except OSError as e:
            print(f"Erreur : impossible d'écrire le rapport ({e})")
            return
        print(f"\nRapport {args.format.upper()} écrit dans : {args.output}")


def main():
    parser = argparse.ArgumentParser(
        description="Audit de robustesse de mots de passe (données fictives).")
    parser.add_argument("--password", help="mot de passe (tests uniquement)")
    parser.add_argument("--file", help="fichier de comptes (identifiant;mot_de_passe)")
    parser.add_argument("--user", default="", help="identifiant du compte")
    parser.add_argument("--policy", help="fichier JSON de politique de sécurité")
    parser.add_argument("--output", help="fichier de rapport à écrire (audit en lot)")
    parser.add_argument("--format", choices=["json", "html"], default="json",
                        help="format du rapport (défaut : json)")
    parser.add_argument("--offline", action="store_true",
                        help="désactive la vérification de fuite (HIBP)")
    args = parser.parse_args()

    policy = None
    if args.policy:
        try:
            policy = load_policy(args.policy)
        except ValueError as e:
            print(f"Erreur : {e}")
            return

    if args.file:
        run_batch(args, policy)
    else:
        run_single(args, policy)


if __name__ == "__main__":
    main()
