from socket import *
import os
import sys
import struct
import time
import select
import binascii

ICMP_ECHO_REQUEST = 8
MAX_HOPS = 30
TIMEOUT = 2.0
TRIES = 2

# ------------------ Checksum Function ------------------
def checksum(string):
    csum = 0
    countTo = (len(string) // 2) * 2
    count = 0

    while count < countTo:
        thisVal = string[count + 1] * 256 + string[count]
        csum += thisVal
        csum &= 0xffffffff
        count += 2

    if countTo < len(string):
        csum += string[len(string) - 1]
        csum &= 0xffffffff

    csum = (csum >> 16) + (csum & 0xffff)
    csum += (csum >> 16)
    answer = ~csum
    answer &= 0xffff
    answer = answer >> 8 | (answer << 8 & 0xff00)
    return answer


# ------------------ Build Packet ------------------
def build_packet():
    myChecksum = 0
    myID = os.getpid() & 0xFFFF

    # Create header with a 0 checksum
    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, myChecksum, myID, 1)
    data = struct.pack("d", time.time())

    # Calculate checksum on the header and data
    myChecksum = checksum(header + data)

    # Repack header with correct checksum
    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, htons(myChecksum), myID, 1)
    packet = header + data
    return packet


# ------------------ Traceroute Function ------------------
def get_route(hostname):
    timeLeft = TIMEOUT
    for ttl in range(1, MAX_HOPS + 1):
        for tries in range(TRIES):
            destAddr = gethostbyname(hostname)

            # Create raw ICMP socket
            icmp = getprotobyname("icmp")
            try:
                mySocket = socket(AF_INET, SOCK_RAW, icmp)
            except PermissionError:
                print("Error: You must run this program with sudo/root privileges.")
                sys.exit()

            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', ttl))
            mySocket.settimeout(TIMEOUT)

            try:
                packet = build_packet()
                mySocket.sendto(packet, (hostname, 0))
                t = time.time()

                startedSelect = time.time()
                whatReady = select.select([mySocket], [], [], timeLeft)
                howLongInSelect = (time.time() - startedSelect)

                if whatReady[0] == []:  # Timeout
                    print(f"{ttl}    *        *        *    Request timed out.")
                    continue

                recvPacket, addr = mySocket.recvfrom(1024)
                timeReceived = time.time()
                timeLeft = timeLeft - howLongInSelect

                if timeLeft <= 0:
                    print(f"{ttl}    *        *        *    Request timed out.")
                    continue

            except timeout:
                continue
            else:
                # Extract ICMP type from IP packet
                icmpHeader = recvPacket[20:28]
                types, code, checksum_recv, packetID, sequence = struct.unpack("bbHHh", icmpHeader)

                if types == 11:  # Time Exceeded
                    print(f"{ttl}    rtt={(timeReceived - t) * 1000:.0f} ms    {addr[0]}")
                elif types == 3:  # Destination Unreachable
                    print(f"{ttl}    rtt={(timeReceived - t) * 1000:.0f} ms    {addr[0]}")
                elif types == 0:  # Echo Reply (Reached destination)
                    print(f"{ttl}    rtt={(timeReceived - t) * 1000:.0f} ms    {addr[0]}")
                    return
                else:
                    print("Error: Unknown ICMP type.")
                    break
            finally:
                mySocket.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: sudo python3 {sys.argv[0]} <hostname>")
        sys.exit()

    target_host = sys.argv[1]
    print(f"Tracing route to {target_host}...\n")
    get_route(target_host)
