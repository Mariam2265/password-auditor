import time
import leak

for essai in (1, 2):
    debut = time.time()
    count = leak.check_leak("P@ssw0rd")
    duree = time.time() - debut
    print(f"Appel {essai} : {count} fuites, {duree:.3f} s")