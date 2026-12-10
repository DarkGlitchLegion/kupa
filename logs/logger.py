"""Application logging configuration (separate from security alerts)."""
import logging
from pathlib import Path

def get_logger(name="kupa", level="INFO", log_dir="logs"):
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    if not logger.handlers:
        formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        console = logging.StreamHandler(); console.setFormatter(formatter); logger.addHandler(console)
        try:
            Path(log_dir).mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(Path(log_dir) / "kupa.log"); file_handler.setFormatter(formatter); logger.addHandler(file_handler)
        except OSError: logger.exception("Could not open application log file")
    return logger
