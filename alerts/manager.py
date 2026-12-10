"""Security alert generation and persistence."""
from datetime import datetime, timezone
from uuid import uuid4


class AlertManager:
    def __init__(self, database=None): self.database = database

    def generate(self, alert):
        result = {"alert_id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                  "status": "NEW", **alert}
        if self.database: result["id"] = self.database.insert_alert(result)
        return result

    def recent(self, limit=20, severity=None):
        return self.database.list_alerts(limit, severity) if self.database else []

    def acknowledge(self, alert_id): return self.set_status(alert_id, "ACKNOWLEDGED")
    def resolve(self, alert_id): return self.set_status(alert_id, "RESOLVED")
    def set_status(self, alert_id, status):
        if status not in {"NEW", "ACKNOWLEDGED", "RESOLVED"}: raise ValueError("Invalid alert status")
        return bool(self.database and self.database.update_alert_status(alert_id, status))
