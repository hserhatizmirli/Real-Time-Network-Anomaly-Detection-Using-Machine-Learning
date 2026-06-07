#!/usr/bin/env python3
import joblib
import pandas as pd
import numpy as np
import time
import threading
from scapy.all import sniff, IP, TCP, UDP, ARP
import collections

# AYARLAR
MODEL = joblib.load("ids_model.pkl")
model = MODEL['model']
cols = MODEL['feature_names']

# Gruplama Anahtarı Sadece IP'ler: Port taramalarını yakalamak için tek havuz
flows = collections.defaultdict(list)
lock = threading.Lock()

def extract_features(pkts):
    n = len(pkts)
    if n == 0: return None
    
    lengths = [p['len'] for p in pkts]
    times = [p['time'] for p in pkts]
    
    # 2 Saniyelik aralıkta kaç FARKLI porta gidildiğini hesapla
    dst_ports = set(p['dst_port'] for p in pkts if p['dst_port'] != 0)
    unique_ports = len(dst_ports)
    
    dur = max(max(times) - min(times), 0.001)
    syn_count = sum(1 for p in pkts if p.get('flags_syn', 0))
    
    return {
        'packet_count': n, 'total_bytes': sum(lengths), 'flow_duration': dur,
        'packet_rate': n/dur, 'byte_rate': sum(lengths)/dur,
        'avg_packet_size': np.mean(lengths), 'std_packet_size': np.std(lengths) if n>1 else 0,
        'avg_iat': np.mean(np.diff(times)) if n>1 else 0, 'std_iat': np.std(np.diff(times)) if n>1 else 0,
        'unique_dst_ports': unique_ports, 
        'port_diversity': unique_ports / n if n > 0 else 0,
        'syn_count': syn_count,
        'fin_count': sum(1 for p in pkts if p.get('flags_fin', 0)),
        'rst_count': sum(1 for p in pkts if p.get('flags_rst', 0)),
        'push_count': sum(1 for p in pkts if p.get('flags_psh', 0)),
        'ack_count': sum(1 for p in pkts if p.get('flags_ack', 0)),
        'syn_ack_ratio': syn_count/n if n>0 else 0,
        'urg_flag': sum(1 for p in pkts if p.get('flags_urg', 0)),
        'psh_flag': sum(1 for p in pkts if p.get('flags_psh', 0)),
        'arp_requests': sum(1 for p in pkts if p.get('arp_is_request', 0)), 
        'arp_replies': sum(1 for p in pkts if p.get('arp_is_reply', 0)),
        'protocol_tcp': 1 if any(p['protocol'] == 'TCP' for p in pkts) else 0,
        'protocol_udp': 1 if any(p['protocol'] == 'UDP' for p in pkts) else 0, 
        'protocol_arp': 1 if any(p['protocol'] == 'ARP' for p in pkts) else 0
    }

def packet_callback(p):
    if not (p.haslayer(IP) or p.haslayer(ARP)): return
    
    t = time.time()
    pkt_info = {'time': t, 'len': len(p), 'dst_port': 0, 'protocol': 'OTHER'}
    src_ip, dst_ip = "0.0.0.0", "0.0.0.0"
    
    if p.haslayer(IP):
        src_ip, dst_ip = p[IP].src, p[IP].dst
        if p.haslayer(TCP):
            pkt_info.update({'protocol': 'TCP', 'dst_port': p[TCP].dport})
            flags = p[TCP].flags
            pkt_info.update({'flags_syn':1 if 'S' in flags else 0, 'flags_fin':1 if 'F' in flags else 0,
                             'flags_rst':1 if 'R' in flags else 0, 'flags_psh':1 if 'P' in flags else 0,
                             'flags_ack':1 if 'A' in flags else 0, 'flags_urg':1 if 'U' in flags else 0})
        elif p.haslayer(UDP):
            pkt_info.update({'protocol': 'UDP', 'dst_port': p[UDP].dport})
    elif p.haslayer(ARP):
        src_ip, dst_ip = p[ARP].psrc, p[ARP].pdst
        pkt_info.update({'protocol': 'ARP', 'arp_is_request':1 if p[ARP].op==1 else 0, 'arp_is_reply':1 if p[ARP].op==2 else 0})
            
    with lock:
        key = (src_ip, dst_ip)
        flows[key].append(pkt_info)

def analyze_traffic_periodically():
    while True:
        time.sleep(2.0) # 2 saniyede bir tetiklenir
        
        with lock:
            current_flows = dict(flows) 
            flows.clear() # Eski veri temizlendi, kilit açıldı
            
        for (src, dst), pkts in current_flows.items():
            if len(pkts) < 2: continue 
            
            feats = extract_features(pkts)
            if feats is None: continue
                
            df = pd.DataFrame([feats])[cols].fillna(0)
            
            pred = model.predict(df)[0]
            prob = np.max(model.predict_proba(df))
            
            if pred != 'normal':
                if pred == 'port_scan':
                    print(f"🚨 [AI - ANOMALİ] {pred.upper()} | Güven: %{prob*100:.1f} | Kaynak: {src} -> Hedef: {dst} | Port Çeşitliliği: {feats['unique_dst_ports']}")
                else:
                    print(f"🚨 [AI - ANOMALİ] {pred.upper()} | Güven: %{prob*100:.1f} | Kaynak: {src} -> Hedef: {dst}")
            else:
                # HATALI OLAN KISIM DÜZELTİLDİ: key[0] yerine src, key[1] yerine dst yazıldı
                print(f"✅ [NORMAL] Trafik akıyor... ({src} -> {dst}) | Paket Sayısı: {len(pkts)}")

print("[*] Canlı Analiz Modu Aktif...")
print("[*] 2 Saniyelik Pencerelerle Dinleniyor...\n")

analyzer_thread = threading.Thread(target=analyze_traffic_periodically, daemon=True)
analyzer_thread.start()

sniff(prn=packet_callback, store=0)
