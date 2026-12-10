"""Persistent inventory facade."""


class DeviceInventory:
    def __init__(self, database): self.database = database

    def record_scan(self, subnet, interface, devices):
        return self.database.record_discovery(subnet, interface, devices)

    def devices(self, ip=None): return self.database.list_devices(ip)

    def record_ports(self, ip, results): self.database.record_port_scan(ip, results)
