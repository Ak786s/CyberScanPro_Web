from flask import Flask, render_template, request, jsonify
import socket
import platform
import subprocess
import re
from concurrent.futures import ThreadPoolExecutor

app = Flask(__name__)

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy"
}

LATEST_VERSIONS = {
    "apache": "2.4",
    "nginx": "1.24",
    "openssh": "9",
    "mysql": "8",
    "iis": "10",
    "php": "8",
    "postgres": "15"
}

# ===============================
# Utility Functions
# ===============================

def is_ip_address(target):
    return re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target) is not None

def detect_target_type(target, open_ports):
    if not is_ip_address(target):
        return "Website / Web Server"

    os_ports = [135, 139, 445, 3389]
    web_ports = [80, 443, 8080]

    if any(p["port"] in os_ports for p in open_ports):
        return "Operating System / Host Machine"

    if any(p["port"] in web_ports for p in open_ports):
        return "Website / Web Server"

    return "Network Device / Unknown"

# ===============================
# Home Page
# ===============================
@app.route("/")
def index():
    return render_template("index.html")

# ===============================
# Scan API
# ===============================
@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    target = data.get("target")
    start_port = int(data.get("start_port"))
    end_port = int(data.get("end_port"))

    try:
        ip = socket.gethostbyname(target)
    except:
        return jsonify({"error": "Invalid Domain or IP"})

    result = {
        "target": target,
        "ip": ip,
        "reachable": False,
        "note": "",
        "os": "Unknown",
        "target_type": "Unknown",
        "open_ports": [],
        "risk": "Low"
    }

    # 1️⃣ Ping (Non-blocking)
    reachable = ping_target(ip)
    result["reachable"] = reachable
    if not reachable:
        result["note"] = "ICMP (Ping) is blocked. Host may still be online. Continuing scan..."

    # 2️⃣ OS Detection ONLY for real IP targets (not websites)
    if is_ip_address(target):
        result["os"] = detect_os(ip)
    else:
        result["os"] = "Unknown (Web Server)"

    # 3️⃣ Port Scan
    open_ports = []

    with ThreadPoolExecutor(max_workers=80) as executor:
        futures = []
        for port in range(start_port, end_port + 1):
            futures.append(executor.submit(scan_port, ip, port))

        for future in futures:
            res = future.result()
            if res:
                open_ports.append(res)

    # 4️⃣ Target Type Detection
    result["target_type"] = detect_target_type(target, open_ports)

    # 5️⃣ Risk Analysis
    risky_ports = [21, 23, 445, 3306, 3389]
    if any(p["port"] in risky_ports for p in open_ports):
        result["risk"] = "High"
    elif len(open_ports) > 2:
        result["risk"] = "Medium"
    else:
        result["risk"] = "Low"

    # 6️⃣ Web Safety Note
    open_port_numbers = [p["port"] for p in open_ports]
    if 80 in open_port_numbers or 443 in open_port_numbers:
        result["note"] += " | Web service detected (80/443). Consider HTTPS hardening."

    result["open_ports"] = open_ports
    return jsonify(result)

# ===============================
# Ping
# ===============================
def ping_target(ip):
    try:
        param = "-n" if platform.system().lower() == "windows" else "-c"
        res = subprocess.run(
            ["ping", param, "1", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        return res.returncode == 0
    except:
        return False

# ===============================
# OS Detection (TTL Based)
# ===============================
def detect_os(ip):
    try:
        param = "-n" if platform.system().lower() == "windows" else "-c"
        res = subprocess.run(
            ["ping", param, "1", ip],
            capture_output=True,
            text=True
        )

        output = res.stdout.lower()

        if "ttl=128" in output or "ttl=127" in output:
            return "Windows"
        elif "ttl=64" in output or "ttl=63" in output:
            return "Linux / Unix"
        elif "ttl=255" in output:
            return "Network Device / Router"
        else:
            return "Unknown (TTL Hidden or Filtered)"
    except:
        return "Unknown"

# ===============================
# Port Scan
# ===============================
def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ip, port))

        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner = banner_grab(ip, port)
            version_info = analyze_version(banner)

            return {
                "port": port,
                "service": service,
                "banner": banner,
                "version_status": version_info
            }
        sock.close()
    except:
        pass
    return None

# ===============================
# Banner Grabbing
# ===============================
def banner_grab(ip, port):
    try:
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((ip, port))

        # Only send HTTP request to web ports
        if port in [80, 8080, 443]:
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")

        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()

        return banner if banner else "No Banner"
    except:
        return "No Banner"

# ===============================
# Version Analysis + Suggestion
# ===============================
def analyze_version(banner):
    banner_lower = banner.lower()

    for service, latest in LATEST_VERSIONS.items():
        if service in banner_lower:
            version = ''.join(c for c in banner if c.isdigit() or c == '.')
            if version:
                try:
                    current_major = version.split('.')[0]
                    latest_major = latest.split('.')[0]
                    if int(current_major) < int(latest_major):
                        return f"Outdated – Upgrade to {service.upper()} {latest}.x recommended"
                    else:
                        return "Up to Date"
                except:
                    pass
    return "Unknown Version"

# ===============================
# Run App
# ===============================
if __name__ == "__main__":
    app.run(debug=True)
