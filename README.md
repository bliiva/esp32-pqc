# esp32-pqc

Maģistra darba projekts, kas veltīts pēckvantu kriptogrāfijas (PQC) algoritmu testēšanai un salīdzināšanai uz ESP32 mikrokontrollera.

## Projekta struktūra

```
esp32-pqc/
├── kem-benchmarking/       # Atslēgu iekapsulēšanas mehānismu testi
│   ├── ml-kem-pqclean/     # ML-KEM (PQClean implementācija)
│   ├── ntru/               # NTRU KEM
│   ├── hqc/                # HQC KEM
│   └── wolfssl-kems/       # ML-KEM un hibrīdie KEM (WolfSSL) 
├── ds-benchmarking/        # Digitālo parakstu testi
│   ├── falcon/             # Falcon
│   ├── ml-dsa/             # ML-DSA
│   └── slh-dsa/            # SLH-DSA
├── tls-benchmarking/       # TLS 1.3 rokasspiedienu testi
│   ├── client/             # ESP32 TLS klients
│   └── server/             # Personālā datora TLS serveris
├── real-life-example/      # Praktisks IoT sensoru lietojums
│   ├── client/             # ESP32 klients (DHT22 sensors)
│   └── server/             # Personālā datora serveris sensoru datu saņemšanai
```