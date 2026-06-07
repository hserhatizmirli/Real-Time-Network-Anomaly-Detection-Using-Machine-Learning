#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# pcaptocsv.py - ZAMAN PENCERESİ VE PORT ÇEŞİTLİLİĞİ EKLENMİŞ SÜRÜM

import os
import collections
import pandas as pd
import numpy as np
from scapy.all import PcapReader, IP, TCP, UDP, ARP

def load_labels(label_file):
    labels = []
    if not os.path.exists(label_file):
        print(f"HATA: {label_file} bulunamadı!")
        return labels
    
    with open(label_file, 'r') as f:
        for line in f:
            parts = line.strip().split('|')
            if len(parts) >= 3:
                try:
                    if len(parts) >= 4:
                        labels.append({'start': float(parts[0]), 'end': float(parts[1]), 'label': parts[2]})
                    elif len(parts) == 3:
                        labels.append({'start': float(parts[0]), 'end': float(parts[0]) + 10.0, 'label': parts[1]})
                except ValueError:
                    continue
    
    print(f"[*] {len(labels)} adet saldırı/normal senaryo etiketi başarıyla yüklendi.")
    return labels

def get_label_at_time(t, labels, base_time):
    rel_time = t - base_time
    for lbl in labels:
        if lbl['start'] <= rel_time <= lbl['end']:
            return lbl['label']
    return 'normal'

# Sadece paketler ve protokol parametre olarak kaldi
def extract_flow_features(packets, protocol):
    n = len(packets)
    if n == 0: return None
    
    times = [p['time'] for p in packets]
    sizes = [p['len'] for p in packets]
    
    flow_duration = max(max(times) - min(times), 0.001)
    packet_rate = n / flow_duration
    total_bytes = sum(sizes)
    
    # Farkli hedef portlarinin sayisini bul
    unique_ports = len(set(p.get('dst_port', 0) for p in packets if p.get('dst_port', 0) != 0))
    
    feats = {
        'packet_count': n, 'total_bytes': total_bytes, 'flow_duration': flow_duration,
        'packet_rate': packet_rate, 'byte_rate': total_bytes / flow_duration,
        'avg_packet_size': np.mean(sizes), 'std_packet_size': np.std(sizes) if n > 1 else 0.0,
        'avg_iat': np.mean(np.diff(times)) if n > 1 else 0.0, 'std_iat': np.std(np.diff(times)) if n > 1 else 0.0,
        'unique_dst_ports': unique_ports, 'port_diversity': unique_ports / n if n > 0 else 0.0,
        'syn_count': sum(1 for p in packets if p.get('flags_syn', 0)),
        'fin_count': sum(1 for p in packets if p.get('flags_fin', 0)),
        'rst_count': sum(1 for p in packets if p.get('flags_rst', 0)),
        'push_count': sum(1 for p in packets if p.get('flags_psh', 0)),
        'ack_count': sum(1 for p in packets if p.get('flags_ack', 0)),
        'syn_ack_ratio': sum(1 for p in packets if p.get('flags_syn', 0)) / n if n > 0 else 0.0,
        'urg_flag': sum(1 for p in packets if p.get('flags_urg', 0)),
        'psh_flag': sum(1 for p in packets if p.get('flags_psh', 0)),
        'arp_requests': sum(1 for p in packets if p.get('arp_is_request', 0)),
        'arp_replies': sum(1 for p in packets if p.get('arp_is_reply', 0)),
        'protocol_tcp': 1 if protocol == 'TCP' else 0,
        'protocol_udp': 1 if protocol == 'UDP' else 0,
        'protocol_arp': 1 if protocol == 'ARP' else 0
    }
    return feats

def pcap_to_csv():
    pcap_path, label_path, csv_path = "labeled_traffic.pcap", "traffic_labels.txt", "flow_dataset.csv"
    if not os.path.exists(pcap_path):
        print(f"HATA: {pcap_path} bulunamadı!"); return
        
    labels = load_labels(label_path)
    if not labels:
        print("[UYARI] Etiketler okunamadı! Lütfen custom_traffic.py dosyasını çalıştırdığınızdan emin olun.")
        
    flows = collections.defaultdict(list)
    print("[*] PCAP dosyası okunuyor, paketler ayrıştırılıyor...")
    base_time = None
    
    with PcapReader(pcap_path) as pcap_reader:
        for pkt in pcap_reader:
            t = float(pkt.time)
            if base_time is None: base_time = t
            if not (pkt.haslayer(IP) or pkt.haslayer(ARP)): continue
            
            src_ip, dst_ip, dst_port, protocol = "0.0.0.0", "0.0.0.0", 0, 'OTHER'
            pkt_info = {'time': t, 'len': len(pkt)} # Sözlük hatası giderildi
            
            if pkt.haslayer(IP):
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
                if pkt.haslayer(TCP):
                    protocol, dst_port = 'TCP', pkt[TCP].dport
                    flags = pkt[TCP].flags
                    pkt_info.update({'flags_syn':1 if 'S' in flags else 0, 'flags_fin':1 if 'F' in flags else 0,
                                     'flags_rst':1 if 'R' in flags else 0, 'flags_psh':1 if 'P' in flags else 0,
                                     'flags_ack':1 if 'A' in flags else 0, 'flags_urg':1 if 'U' in flags else 0})
                elif pkt.haslayer(UDP):
                    protocol, dst_port = 'UDP', pkt[UDP].dport
            elif pkt.haslayer(ARP):
                protocol, src_ip, dst_ip = 'ARP', pkt[ARP].psrc, pkt[ARP].pdst
                pkt_info.update({'arp_is_request':1 if pkt[ARP].op==1 else 0, 'arp_is_reply':1 if pkt[ARP].op==2 else 0})

            pkt_info['dst_port'] = dst_port
            
            # --- ZAMAN PENCERESİ MANTIĞI (En kritik yenilik) ---
            # Zamanı 2 saniyelik bloklara böleriz. Böylece etiketler şaşmaz.
            time_window = int((t - base_time) / 2.0)
            
            # Anahtara zaman penceresini de ekliyoruz!
            flows[(src_ip, dst_ip, protocol, time_window)].append(pkt_info)
                
    records = []
    for flow_key, pkts in flows.items():
        # Etiketi paketin zamanına göre alıyoruz
        label = get_label_at_time(pkts[0]['time'], labels, base_time)
        
        # flow_key[2] Protokolü temsil eder
        feats = extract_flow_features(pkts, flow_key[2])
        if feats:
            feats['label'] = label
            records.append(feats)
            
    df = pd.DataFrame(records).replace([np.inf, -np.inf], np.nan).fillna(0)
    df.to_csv(csv_path, index=False)
    print(f"\n[SUCCESS] Temiz Veri Seti Hazır: {csv_path} ({len(df)} Satır)")
    print("[*] Çıkarılan Sınıf Dağılımı:")
    print(df['label'].value_counts())

if __name__ == "__main__":
    pcap_to_csv()
