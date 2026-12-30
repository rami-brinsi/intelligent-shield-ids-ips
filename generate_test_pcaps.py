#!/usr/bin/env python3
"""
Générateur de PCAP de test offline - Compatible FlowTracker 77 features
Génère du trafic BENIGN (MQTT-like) et MALICIOUS (DoS-like) sans internet
"""
from scapy.all import *
import random, time, json

def generate_benign_pcap(filename="test_benign_mqtt.pcap", num_flows=50):
    """Génère du trafic IoT bénin réaliste (simule MQTT periodic)"""
    print(f"[INFO] Génération trafic BÉNIN : {num_flows} flux MQTT...")
    packets = []
    
    for i in range(num_flows):
        src_ip = f"192.168.1.{100 + (i % 5)}"  # IPs sensors
        dst_ip = "192.168.1.5"                   # Broker MQTT
        sport = random.randint(49152, 65535)
        
        # Payload JSON réaliste
        payload = json.dumps({"sensor": f"S{i%5}", "temp": round(random.uniform(20,25),2)})
        
        # Handshake TCP complet + données + FIN (flux IoT typique)
        ip = IP(src=src_ip, dst=dst_ip, ttl=64)
        
        # SYN
        packets.append(ip/TCP(sport=sport, dport=1883, flags="S", seq=1000))
        # SYN-ACK
        packets.append(IP(src=dst_ip, dst=src_ip, ttl=64)/TCP(sport=1883, dport=sport, flags="SA", seq=2000, ack=1001))
        # ACK
        packets.append(ip/TCP(sport=sport, dport=1883, flags="A", seq=1001, ack=2001))
        # PSH+ACK avec payload MQTT
        packets.append(ip/TCP(sport=sport, dport=1883, flags="PA", seq=1001, ack=2001)/Raw(load=payload.encode()))
        # FIN
        packets.append(ip/TCP(sport=sport, dport=1883, flags="FA", seq=1001+len(payload), ack=2001))
        
        # Délai inter-paquets réaliste (IAT variable)
        time.sleep(0.001) 
    
    wrpcap(filename, packets)
    print(f"[OK] {filename} créé : {len(packets)} paquets")

def generate_attack_pcap(filename="test_attack_dos.pcap", num_flows=100):
    """Génère du trafic d'attaque DoS/Mirai (SYN flood + payloads malformés)"""
    print(f"[INFO] Génération trafic ATTAQUE : {num_flows} flux DoS...")
    packets = []
    
    for i in range(num_flows):
        src_ip = f"192.168.1.200"      # Attaquant
        dst_ip = "192.168.1.5"          # Cible
        sport = random.randint(1024, 65535)
        
        ip = IP(src=src_ip, dst=dst_ip, ttl=128)  # TTL différent = feature
        
        # SYN Flood (beaucoup de SYN sans handshake complet)
        packets.append(ip/TCP(sport=sport, dport=1883, flags="S", seq=random.randint(1,99999)))
        
        # Parfois payload malformé/très long (feature Packet Length Max élevée)
        if i % 3 == 0:
            bad_payload = bytes([random.randint(0,255) for _ in range(random.randint(500,1400))])
            packets.append(ip/TCP(sport=sport, dport=1883, flags="PA", seq=1)/Raw(load=bad_payload))
        
        # RST fréquents (caractéristique attack)
        if i % 5 == 0:
            packets.append(ip/TCP(sport=sport, dport=1883, flags="R", seq=0))
    
    wrpcap(filename, packets)
    print(f"[OK] {filename} créé : {len(packets)} paquets")

if __name__ == "__main__":
    generate_benign_pcap()
    generate_attack_pcap()
    print("\n✅ PCAP generated in the current working directory")
    print("   - test_benign_mqtt.pcap  (trafic IoT normal)")
    print("   - test_attack_dos.pcap   (attaque DoS/Mirai)")