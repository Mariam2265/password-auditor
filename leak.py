"""Vérification de fuite via Have I Been Pwned (k-anonymat)."""
import hashlib
import time
import requests

API = "https://api.pwnedpasswords.com/range/"
MIN_INTERVAL = 0.2      # secondes minimum entre deux requêtes réelles
_cache = {}             # préfixe de hash -> texte de la réponse de l'API
_last_request = 0.0     # instant de la dernière requête réelle


def split_hash(pw):
    """SHA-1 du mot de passe -> (préfixe de 5 caractères, suffixe)."""
    digest = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def count_in_response(text, suffix):
    """Cherche le suffixe dans la réponse de l'API (lignes SUFFIXE:NOMBRE)."""
    for line in text.splitlines():
        found, _, count = line.partition(":")
        if found.strip() == suffix:
            return int(count)
    return 0


def fetch_range(prefix, timeout=5):
    """Réponse de l'API pour un préfixe, avec cache et limitation de débit.
    Retourne None en cas d'erreur réseau (l'erreur n'est pas mise en cache)."""
    global _last_request
    if prefix in _cache:
        return _cache[prefix]
    wait = MIN_INTERVAL - (time.monotonic() - _last_request)
    if wait > 0:
        time.sleep(wait)
    try:
        r = requests.get(API + prefix, timeout=timeout,
                         headers={"User-Agent": "TEKUP-PasswordAuditor-Student"})
        r.raise_for_status()
    except requests.RequestException:
        return None
    finally:
        _last_request = time.monotonic()
    _cache[prefix] = r.text
    return r.text


def check_leak(pw, timeout=5):
    """Nombre d'apparitions dans des fuites, ou None si erreur réseau.
    Seul le préfixe de 5 caractères du hash quitte la machine."""
    prefix, suffix = split_hash(pw)
    text = fetch_range(prefix, timeout)
    if text is None:
        return None
    return count_in_response(text, suffix)
