import ipaddress
import subprocess
import socket


def get_local_networks():
    networks = []
    import psutil
    for _, addrs in psutil.net_if_addrs().items():
        ipv4 = [a.address for a in addrs if a.family.name == "AF_INET"]
        if not ipv4:
            continue
        ip = ipv4[0]
        if ip.startswith("127."):
            continue
        if ip.startswith("169.254."):
            continue
        parts = ip.split(".")
        networks.append(f"{parts[0]}.{parts[1]}.{parts[2]}.0/24")
    return list(dict.fromkeys(networks))


def get_devices_from_arp_cache():
    devices = []
    try:
        output = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return devices

    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 3:
            ip, mac = fields[0], fields[1].lower()
            try:
                ipaddress.ip_address(ip)
                if mac.count("-") == 5 or mac.count(":") == 5:
                    mac = mac.replace("-", ":")
                    if ip.startswith("224.") or ip == "255.255.255.255":
                        continue
                    devices.append({"ip": ip, "mac": mac, "hostname": resolve_hostname(ip)})
            except ValueError:
                continue
    return devices


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def discover_devices():
    """Read the Windows ARP cache. It is passive and does not collect payload data."""
    return get_devices_from_arp_cache()
