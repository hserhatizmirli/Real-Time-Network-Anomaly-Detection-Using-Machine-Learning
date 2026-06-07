#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# custom_traffic.py - AZ AMA ÖZ, RASTGELE (DİNAMİK) VE EŞZAMANLI TRAFİK ÜRETİCİ

import time
import os
import subprocess
import random
from mininet.net import Mininet
from mininet.node import Controller, OVSKernelSwitch
from mininet.log import setLogLevel, info

class LabeledTrafficGenerator:
    def __init__(self):
        self.pcap_file = "labeled_traffic.pcap"
        self.label_file = "traffic_labels.txt"
        self.tcpdump_proc = None
        self.start_time = None
        
    def cleanup(self):
        info('[*] Temizlik yapılıyor...\n')
        os.system('mn -c > /dev/null 2>&1')
        os.system('killall -9 hping3 iperf iperf3 nmap masscan nc tcpdump > /dev/null 2>&1')
        time.sleep(2)
        
    def start_capture(self):
        if os.path.exists(self.pcap_file): os.remove(self.pcap_file)
        if os.path.exists(self.label_file): os.remove(self.label_file)
            
        info(f'[*] tcpdump başlatıldı -> {self.pcap_file}\n')
        self.tcpdump_proc = subprocess.Popen(
            ['tcpdump', '-i', 'any', '-w', self.pcap_file],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(2)
        self.start_time = time.time()
        
    def log_scenario(self, label, duration, desc):
        rel_start = time.time() - self.start_time
        info(f"\n[>>>] SENARYO BAŞLIYOR: {desc} ({label}) - {duration}sn\n")
        time.sleep(duration)
        rel_end = time.time() - self.start_time
        with open(self.label_file, 'a') as f:
            f.write(f"{rel_start:.3f}|{rel_end:.3f}|{label}|{desc}\n")
            
    def run_scenarios(self, net):
        h1, h2, h3, h4 = net.get('h1', 'h2', 'h3', 'h4')
        net.pingAll()
        time.sleep(2)
        h1.cmd('iperf3 -s -D ')
        h4.cmd('iperf3 -s -D ')
        h3.cmd('iperf3 -s -D ')
        # --- ARKA PLAN SÜREKLİ NORMAL TRAFİĞİ (GÜRÜLTÜ) ---
        # Hedefte bir sunucu açalım ve diğerleri sürekli ufak ufak veri çeksin
        
        h1.cmd('while true; do curl -s http://10.0.0.1 > /dev/null; sleep 0.5; done &') 
        h1.cmd('ping -i 0.4 10.0.0.5 > /dev/null 2>&1 &')                  
        h1.cmd('python3 -m http.server 80 &')
        h1.cmd('iperf3 -c 127.0.0.4 -t 3')
        self.log_scenario('normal', 40, 'Sadece Normal Arka Plan Trafiği')
        
        # --- 1. DİNAMİK PORT TARAMASI (Arka plan trafiği ile karışık) ---
        # Tek tip tarama yerine 3 farklı hızda NMAP taraması
        h2.cmd('nmap -sS -T5 -p800-1000 10.0.0.1 > /dev/null 2>&1 &')
        h3.cmd('nmap -sS -T5 -p800-1000 10.0.0.4 > /dev/null 2>&1 &')
        h1.cmd('nmap -sS -T5 -p800-1000 10.0.0.6 > /dev/null 2>&1 &')
        h3.cmd('nmap -sS -T5 -p800-1000 10.0.0.2 > /dev/null 2>&1 &')
        self.log_scenario('port_scan', 8, 'Karışık Hızlarda Port Taraması')
        os.system('killall -9 nmap > /dev/null 2>&1')
        self.log_scenario('normal', 5, 'Saldırı Arası Dinlenme')
        
        # --- 2. DİNAMİK VE ÇEŞİTLİ SYN FLOOD (Az ama Öz) ---
        info("    [*] Rastgele boyutlarda ve hızlarda SYN paketleri üretiliyor...\n")
        for _ in range(1): # 2 farklı karakterde SYN saldırısı (Model sadece hızı değil, mantığı öğrensin)
            pkt_size = random.randint(0, 120)  # Rastgele payload boyutu
            interval = random.randint(1000, 5000) # Rastgele hız
            port = random.choice([80, 443, 8080, 22]) # Rastgele port
            h2.cmd(f'hping3 -S -p {port} -d {pkt_size} -i u{interval} -c 300 10.0.0.1 > /dev/null 2>&1 &')
        
        self.log_scenario('syn_flood', 15, 'Rastgele Boyut/Hız Karışık SYN Flood')
        os.system('killall -9 hping3 > /dev/null 2>&1')
        
        self.log_scenario('normal', 5, 'Saldırı Arası Dinlenme')
        
        # --- 3. DİNAMİK UDP FLOOD ---
        info("    [*] Rastgele UDP paket fırtınası başlatılıyor...\n")
        for _ in range(6):
            pkt_size = random.randint(64, 512)
            interval = random.randint(500, 3000)
            h2.cmd(f'hping3 --udp -p 53 -d {pkt_size} -i u{interval} -c 350 10.0.0.1 > /dev/null 2>&1 &')
            
        self.log_scenario('flood_udp_attack', 20, 'Dinamik UDP Flood')
        os.system('killall -9 hping3 > /dev/null 2>&1')
        
        # Kapanış
        
        self.log_scenario('normal', 5, 'Kapanış Temiz Trafik')
        
        info("\n[*] Trafik simülasyonu bitti. Kapatılıyor...\n")
        self.tcpdump_proc.terminate()
        time.sleep(2)

def main():
    gen = LabeledTrafficGenerator()
    gen.cleanup()
    net = Mininet(switch=OVSKernelSwitch, controller=Controller)
    net.addController('c0')
    s1 = net.addSwitch('s1')
    for i in range(1, 5):
        h = net.addHost(f'h{i}', ip=f'10.0.0.{i}/24')
        net.addLink(h, s1)
        
    info('\n[*] Mininet Başlatılıyor...\n')
    net.start()
    try:
        gen.start_capture()
        gen.run_scenarios(net)
    except KeyboardInterrupt:
        pass
    finally:
        net.stop()
        gen.cleanup()
        info("[SUCCESS] Dinamik PCAP ve etiketler oluşturuldu!\n")

if __name__ == '__main__':
    setLogLevel('info')
    main()
