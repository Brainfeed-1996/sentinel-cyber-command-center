import socket

def analyze(vuln):
    """
    Vérifie si un port est réellement ouvert sur une cible.
    Utilise les informations de l'objet Vulnerability.
    """
    target_host = vuln.asset
    target_port = vuln.port

    if not target_host or not target_port:
        return 0, ["Exposure-Check (Skipped)"], "Données de cible (IP/Port) manquantes."
    
    is_open = False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((target_host, target_port))
        is_open = (result == 0)
        sock.close()
    except socket.gaierror:
        return 0, ["Exposure-Check (Error)"], f"Impossible de résoudre l'hôte : {target_host}"
    except Exception:
        pass # Autres erreurs (timeout, etc.)

    if is_open:
        return 20, ["Exposure-Check (Live)"], f"CONFIRMÉ : Le port {target_port} est ouvert sur {target_host}. L'exposition est réelle."
    else:
        return -10, ["Exposure-Check (Offline)"], f"INFO : Le port {target_port} semble fermé sur {target_host}. Risque réduit."
