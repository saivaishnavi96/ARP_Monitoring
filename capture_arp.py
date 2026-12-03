from scapy.all import sniff, ARP, Ether
from datetime import datetime
from collections import defaultdict, deque
import csv
import os
import time

# --------------------------------
# CONFIGURATION
# --------------------------------

CSV_FILE = "arp_data.csv"

TIME_WINDOW = 10
REQUEST_THRESHOLD = 30
ALERT_COOLDOWN = 60

total_packets = 0
arp_requests = 0
arp_replies = 0

request_history = defaultdict(deque)
ip_mac_mapping = {}
last_alert_time = {}

# # --------------------------------
# CREATE CSV FILE
# --------------------------------

if not os.path.exists(CSV_FILE):
    with open(CSV_FILE, "w", newline="") as file:
        writer = csv.writer(file)

        writer.writerow([
            "Time",
            "Source IP",
            "Source MAC",
            "Destination IP",
            "Destination MAC",
            "Packet Type",
            "Alert"
        ])

# --------------------------------
# ALERT FUNCTION
# --------------------------------

def generate_alert(source_ip, alert_type):

    current_time = time.time()

    alert_key = (source_ip, alert_type)

    if alert_key not in last_alert_time:
        last_alert_time[alert_key] = 0

    if current_time - last_alert_time[alert_key] >= ALERT_COOLDOWN:

        last_alert_time[alert_key] = current_time

        return alert_type

    return ""

# --------------------------------
# PROCESS ARP PACKETS
# --------------------------------

def process_packet(packet):

    global total_packets, arp_requests, arp_replies

    if not packet.haslayer(ARP):
        return

    arp = packet[ARP]

    # Identify packet type

    if arp.op == 1:

        packet_type = "Request"
        arp_requests += 1

    elif arp.op == 2:

        packet_type = "Reply"
        arp_replies += 1

    else:
        return

    total_packets += 1

    # Extract packet information

    source_ip = arp.psrc
    source_mac = arp.hwsrc.lower()

    destination_ip = arp.pdst

    # Get actual Ethernet destination MAC

    if packet.haslayer(Ether):

        destination_mac = packet[Ether].dst.lower()

    else:

        destination_mac = arp.hwdst.lower()

    alert = ""

    current_time = time.time()

    # --------------------------------
    # DETECT HIGH ARP REQUEST ACTIVITY
    # --------------------------------

    if arp.op == 1 and source_ip != "0.0.0.0":

        history = request_history[source_ip]

        history.append(current_time)

        while history and current_time - history[0] > TIME_WINDOW:

            history.popleft()

        if len(history) > REQUEST_THRESHOLD:

            alert = generate_alert(
                source_ip,
                "High ARP request activity"
            )

    # --------------------------------
    # DETECT IP-MAC MAPPING CHANGES
    # --------------------------------

    if source_ip != "0.0.0.0":

        previous_mac = ip_mac_mapping.get(source_ip)

        if previous_mac is not None and previous_mac != source_mac:

            mapping_alert = generate_alert(
                source_ip,
                "Unexpected IP-MAC mapping change"
            )

            if mapping_alert:
                alert = mapping_alert

        ip_mac_mapping[source_ip] = source_mac

    # --------------------------------
    # DISPLAY PACKET INFORMATION
    # --------------------------------

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    print("\n------------------------------")
    print("Time:", timestamp)
    print("Packet Type:", packet_type)
    print("Source IP:", source_ip)
    print("Source MAC:", source_mac)
    print("Destination IP:", destination_ip)
    print("Destination MAC:", destination_mac)

    if alert:

        print("WARNING:", alert)

    print("------------------------------")

    # --------------------------------
    # SAVE DATA TO CSV
    # --------------------------------

    with open(CSV_FILE, "a", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            timestamp,
            source_ip,
            source_mac,
            destination_ip,
            destination_mac,
            packet_type,
            alert
        ])

# --------------------------------
# START MONITORING
# --------------------------------

print("====================================")
print("       ARP TRAFFIC MONITOR")
print("====================================")

print("Live monitoring started...")
print("Monitoring ARP requests and replies...")
print("Detecting unusual ARP activity...")
print("Saving data to:", CSV_FILE)
print("Press CTRL+C to stop.")

try:

    sniff(
        filter="arp",
        prn=process_packet,
        store=False
    )

except KeyboardInterrupt:

    print("\n====================================")
    print("          FINAL REPORT")
    print("====================================")

    print("Total ARP Packets:", total_packets)
    print("ARP Requests:", arp_requests)
    print("ARP Replies:", arp_replies)

    print("Monitoring stopped.")