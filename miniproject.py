import socket
from datetime import datetime

# Banner
print("=" * 50)
print("        SIMPLE VULNERABILITY SCANNER")
print("=" * 50)

# Target IP
target = input("Enter Target IP Address: ")

# Common ports to scan
ports = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL"
}

open_ports = []
warnings = []

print("\nScanning started...")
print("-" * 50)

# Scan ports
for port, service in ports.items():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)

    result = s.connect_ex((target, port))

    if result == 0:
        print(f"Port {port} ({service}) --> OPEN")
        open_ports.append((port, service))

        # Weak configuration warnings
        if port == 21:
            warnings.append("FTP service detected. Data may be transmitted without encryption.")

        if port == 23:
            warnings.append("Telnet detected. Telnet is insecure and should be avoided.")

        if port == 80:
            warnings.append("HTTP detected. HTTPS is recommended for secure communication.")

    else:
        print(f"Port {port} ({service}) --> CLOSED")

    s.close()

# Generate report
with open("report.txt", "w") as file:
    file.write("VULNERABILITY SCANNER REPORT\n")
    file.write("=" * 40 + "\n")
    file.write(f"Target IP : {target}\n")
    file.write(f"Scan Time : {datetime.now()}\n\n")

    file.write("OPEN PORTS\n")
    file.write("-" * 20 + "\n")

    if open_ports:
        for port, service in open_ports:
            file.write(f"Port {port} ({service}) is OPEN\n")
    else:
        file.write("No open ports found.\n")

    file.write("\nSECURITY WARNINGS\n")
    file.write("-" * 20 + "\n")

    if warnings:
        for warning in warnings:
            file.write(warning + "\n")
    else:
        file.write("No major warnings detected.\n")

print("\nScan completed.")
print("Report generated successfully as 'report.txt'")