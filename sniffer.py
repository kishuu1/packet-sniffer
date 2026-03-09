import socket
import struct

def get_protocol_name(proto):
    if proto == 1:
        return "ICMP"
    elif proto == 6:
        return "TCP"
    elif proto == 17:
        return "UDP"
    else:
        return "OTHER"

def start_sniffer(protocol_filter):

    host = socket.gethostbyname(socket.gethostname())

    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    s.bind((host, 0))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    print("\nSniffer started... Press CTRL+C to stop\n")

    try:
        while True:

            packet, addr = s.recvfrom(65565)

            ip_header = packet[0:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

            version_ihl = iph[0]
            version = version_ihl >> 4
            ttl = iph[5]
            protocol = iph[6]

            src = socket.inet_ntoa(iph[8])
            dst = socket.inet_ntoa(iph[9])

            proto_name = get_protocol_name(protocol)

            if protocol_filter != "ALL" and proto_name != protocol_filter:
                continue

            print("--------------- Packet ---------------")
            print("IP Version:", version)
            print("TTL:", ttl)
            print("Protocol:", proto_name)
            print("Source IP:", src)
            print("Destination IP:", dst)
            print("--------------------------------------")

    except KeyboardInterrupt:
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        print("\nSniffer stopped.")

def menu():

    print("==== BASIC PACKET SNIFFER ====")
    print("1. Capture ALL packets")
    print("2. Capture TCP packets")
    print("3. Capture UDP packets")
    print("4. Capture ICMP packets")
    print("5. Exit")

    choice = input("Select option: ")

    if choice == "1":
        start_sniffer("ALL")

    elif choice == "2":
        start_sniffer("TCP")

    elif choice == "3":
        start_sniffer("UDP")

    elif choice == "4":
        start_sniffer("ICMP")

    elif choice == "5":
        print("Exiting program.")

    else:
        print("Invalid choice")

menu()