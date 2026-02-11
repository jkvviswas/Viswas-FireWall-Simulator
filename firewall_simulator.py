from datetime import datetime

class Firewall:
    def __init__(self):
        self.blocked_ips = set()
        self.allowed_ports = set()
        self.blocked_ports = set()
        self.blocked_protocols = set()
        self.logs = []

    def log(self, action, packet):
        self.logs.append((datetime.now(), action, packet))

    def check_packet(self, packet):
        if packet["ip"] in self.blocked_ips:
            self.log("BLOCKED_IP", packet)
            return "BLOCKED"

        if packet["protocol"] in self.blocked_protocols:
            self.log("BLOCKED_PROTOCOL", packet)
            return "BLOCKED"

        if packet["port"] in self.blocked_ports:
            self.log("BLOCKED_PORT", packet)
            return "BLOCKED"

        if self.allowed_ports and packet["port"] not in self.allowed_ports:
            self.log("PORT_NOT_ALLOWED", packet)
            return "BLOCKED"

        self.log("ALLOWED", packet)
        return "ALLOWED"

    def show_logs(self):
        for log in self.logs:
            print(f"{log[0]} | {log[1]} | {log[2]}")

def menu():
    print("\n1. Block IP")
    print("2. Allow Port")
    print("3. Block Port")
    print("4. Block Protocol")
    print("5. Test Packet")
    print("6. Show Logs")
    print("7. Exit")

fw = Firewall()

while True:
    menu()
    choice = input("Enter choice: ")

    if choice == "1":
        ip = input("Enter IP to block: ")
        fw.blocked_ips.add(ip)

    elif choice == "2":
        port = int(input("Enter port to allow: "))
        fw.allowed_ports.add(port)

    elif choice == "3":
        port = int(input("Enter port to block: "))
        fw.blocked_ports.add(port)

    elif choice == "4":
        proto = input("Enter protocol (TCP/UDP/ICMP): ").upper()
        fw.blocked_protocols.add(proto)

    elif choice == "5":
        packet = {
            "ip": input("Source IP: "),
            "port": int(input("Port: ")),
            "protocol": input("Protocol: ").upper()
        }
        print("Result:", fw.check_packet(packet))

    elif choice == "6":
        fw.show_logs()

    elif choice == "7":
        break

    else:
        print("Invalid choice")
