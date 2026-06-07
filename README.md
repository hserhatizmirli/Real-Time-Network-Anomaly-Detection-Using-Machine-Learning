================================================================================
                        README.txt - Yapay Zeka Destekli IDS
================================================================================

NOT: Bu proje tamamen Kali Linux üzerinde geliştirilmiş ve test edilmiştir. 
Mininet, hping3, nmap gibi araçlar diğer işletim sistemlerinde (Windows, macOS) 
çalışmayabilir veya farklı kurulum gerektirebilir.

=========================== TÜRKÇE ===========================

PROJE ADI: Yapay Zeka Destekli Ağ Saldırı Tespit Sistemi (IDS)

AÇIKLAMA:
Bu proje, makine öğrenmesi (Random Forest) kullanarak gerçek zamanlı ağ 
trafiğinde Port Tarama, SYN Flood ve UDP Flood saldırılarını tespit eden 
bir Saldırı Tespit Sistemidir (IDS). Kali Linux üzerinde geliştirilmiştir.

ÖZELLİKLER:
- Gerçek zamanlı ağ trafiği dinleme (Scapy)
- 2 saniyelik zaman pencerelerinde akış analizi
- 22 farklı öznitelik ile saldırı tespiti
- Random Forest sınıflandırıcı (%96 doğruluk)
- Terminal üzerinden anlık uyarılar

DOSYA YAPISI:
| Dosya | Açıklama |
|-------|-----------|
| custom_traffic.py | Mininet üzerinde normal ve saldırı trafiği üretir |
| pcaptocsv.py | PCAP dosyasını CSV öznitelik dosyasına dönüştürür |
| train.py | Random Forest modelini eğitir ve kaydeder |
| live_ids.py | Gerçek zamanlı trafik analizi yapar ve saldırıları tespit eder |
| command.txt | Test komutları (normal, tarama, saldırı) |
| flow_dataset.csv | Eğitimde kullanılan öznitelik veri seti |
| traffic_labels.txt | Zaman damgalı etiket dosyası |
| ids_model.pkl | Eğitilmiş model dosyası |

KURULUM (Kali Linux):

1. Sanal ortam oluşturma ve aktifleştirme:
   python3 -m venv venv
   source venv/bin/activate

2. Gerekli kütüphaneleri yükleme:
   pip install scapy pandas numpy scikit-learn imbalanced-learn joblib

3. Gerekli sistem araçlarını yükleme (Kali Linux):
   sudo apt update
   sudo apt install mininet hping3 nmap masscan iperf3 tcpdump

KULLANIM:

1. Trafik Üretme ve Veri Seti Oluşturma:
   sudo python3 custom_traffic.py
   sudo python3 pcaptocsv.py

2. Model Eğitme:
   python3 train.py

3. Canlı IDS Çalıştırma:
   sudo python3 live_ids.py

4. Test Komutları (command.txt içinden):
   # Normal trafik
   ping -c 5 192.168.31.1
   curl -s https://www.google.com > /dev/null
   
   # Port tarama
   sudo nmap -sS -p 1-1000 192.168.31.1
   
   # SYN Flood saldırısı
   sudo hping3 --flood -S -p 80 192.168.31.1
   
   # UDP Flood saldırısı
   sudo hping3 --flood --udp -p 80 -d 250 192.168.31.1

MODEL BAŞARIMI:
| Saldırı Türü | Precision | Recall |
|--------------|-----------|--------|
| UDP Flood    | %100      | %100   |
| SYN Flood    | %97       | %97    |
| Port Scan    | %96       | %88    |
| Normal       | %96       | %98    |

Genel Doğruluk: %96 (weighted avg F1-score)

KARŞILAŞILAN SORUNLAR VE ÇÖZÜMLERİ:
- Flow Key hatası → Port bazlı gruplamadan IP bazlı gruplamaya geçildi
- Zaman penceresi eksikliği → 2 saniyelik pencereler eklendi
- Sınıf dengesizliği → SMOTE ile dengelendi
- Güven skoru kararsızlığı → Paket yapısı özellikleri eklendi

GELİŞTİRİCİ:
Hüseyin Serhat İzmirli


=========================== ENGLISH ===========================

PROJECT NAME: AI-Powered Network Intrusion Detection System (IDS)

NOTE: This project was developed and tested on Kali Linux only. Tools like 
Mininet, hping3, nmap may not work on other operating systems (Windows, macOS) 
or may require different installation steps.

DESCRIPTION:
This project uses Machine Learning (Random Forest) to detect Port Scan, 
SYN Flood, and UDP Flood attacks in real-time network traffic. 
Developed on Kali Linux.

FEATURES:
- Real-time network traffic sniffing (Scapy)
- Flow analysis with 2-second time windows
- 22 different features for attack detection
- Random Forest classifier (96% accuracy)
- Instant terminal-based alerts

FILE STRUCTURE:
| File | Description |
|-------|-------------|
| custom_traffic.py | Generates normal and attack traffic on Mininet |
| pcaptocsv.py | Converts PCAP file to CSV feature dataset |
| train.py | Trains and saves the Random Forest model |
| live_ids.py | Performs real-time traffic analysis and detects attacks |
| command.txt | Test commands (normal, scan, attack) |
| flow_dataset.csv | Feature dataset used for training |
| traffic_labels.txt | Timestamped label file |
| ids_model.pkl | Trained model file |

INSTALLATION (Kali Linux):

1. Create and activate virtual environment:
   python3 -m venv venv
   source venv/bin/activate

2. Install required libraries:
   pip install scapy pandas numpy scikit-learn imbalanced-learn joblib

3. Install required system tools (Kali Linux):
   sudo apt update
   sudo apt install mininet hping3 nmap masscan iperf3 tcpdump

USAGE:

1. Generate Traffic and Create Dataset:
   sudo python3 custom_traffic.py
   sudo python3 pcaptocsv.py

2. Train the Model:
   python3 train.py

3. Run Live IDS:
   sudo python3 live_ids.py

4. Test Commands (from command.txt):
   # Normal traffic
   ping -c 5 192.168.31.1
   curl -s https://www.google.com > /dev/null
   
   # Port scan
   sudo nmap -sS -p 1-1000 192.168.31.1
   
   # SYN Flood attack
   sudo hping3 --flood -S -p 80 192.168.31.1
   
   # UDP Flood attack
   sudo hping3 --flood --udp -p 80 -d 250 192.168.31.1

MODEL PERFORMANCE:
| Attack Type | Precision | Recall |
|-------------|-----------|--------|
| UDP Flood   | 100%      | 100%   |
| SYN Flood   | 97%       | 97%    |
| Port Scan   | 96%       | 88%    |
| Normal      | 96%       | 98%    |

Overall Accuracy: 96% (weighted avg F1-score)

ISSUES AND SOLUTIONS:
- Flow Key error → Switched from port-based to IP-based grouping
- Missing time windows → Added 2-second windows
- Class imbalance → Balanced with SMOTE
- Confidence score instability → Added packet structure features

DEVELOPER:
Hüseyin Serhat İzmirli

================================================================================
