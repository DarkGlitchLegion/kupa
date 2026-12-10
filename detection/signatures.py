"""Small, configurable network indicators."""
from config import SUSPICIOUS_PORTS

def suspicious_port(port):
    return port in SUSPICIOUS_PORTS if port is not None else False
