# Laporan POC tiga skenario analis

Mesin: **graphdb**. Kiri: graf pembanding (S1, *triple* langsung tanpa bukti). Kanan: graf berbukti (S2a) dan aturan turunan (S2b).

## SA1. Kerentanan baru: CVE-2025-8088 diberitakan dieksploitasi

### CQ1: Kelompok mana, menurut laporan mana, kapan?

**Pembanding** (`kueri/skenario/sa1-cq01-a.rq`, 6 baris):

| aktor |
|---|
| SilverFox, Mustang Panda, Amaranth-Dragon, Lotus Blossom, Shadow Campaigns, TripleX, ICARUS, The Gen |
| silent lynx |
| Bitter |
| RomCom |
| RomCom, Paper Werewolf |
| Earth Estries |

**Berbukti** (`kueri/skenario/sa1-cq01-b.rq`, 7 baris):

| terbit | aktor | judul | tingkat |
|---|---|---|---|
| 2025-08-11 | RomCom | Update WinRAR tools now: RomCom and others exploiting zero-day vulnerability | B1 |
| 2025-08-25 | RomCom, Paper Werewolf | WinRAR Directory Traversal & NTFS ADS Vulnerabilities (CVE-2025-6218 & CVE-2025-8088) | B0 |
| 2025-09-15 | RomCom | August Vulnerabilities of Note | B1 |
| 2025-10-23 | Bitter | Bitter (APT-Q-37) uses diverse means to deliver new backdoor components | B0 |
| 2025-10-28 | Earth Estries | Earth Entries alive and kicking | B0 |
| 2026-07-09 | SilverFox, Mustang Panda, Amaranth-Dragon, Lotus Blossom, Shadow Campaigns, TripleX, ICARUS, The Gen | Indonesian Banking Sector Threat Landscape | B0 |
| 2026-10-16 | silent lynx | BREAK THE SILENCE: Tracking Silent Lynx Through Exposed Infrastructure | B0 |

### CQ2: Mana yang dimuat lebih dari satu laporan?

**Pembanding** (`kueri/skenario/sa1-cq02-a.rq`, 6 baris):

| aktor |
|---|
| SilverFox, Mustang Panda, Amaranth-Dragon, Lotus Blossom, Shadow Campaigns, TripleX, ICARUS, The Gen |
| silent lynx |
| Bitter |
| RomCom |
| RomCom, Paper Werewolf |
| Earth Estries |

**Berbukti** (`kueri/skenario/sa1-cq02-b.rq`, 1 baris):

| aktor | kappa | nu | tingkat | status |
|---|---|---|---|---|
| RomCom | 2 | 2 | B1 | MultiReport, MultiDomain |

### CQ5: Laporan mana yang mendahului KEV?

**Pembanding:** tidak dapat ditanyakan; *triple* langsung tidak membawa laporan, waktu, struktur, atau tingkat bukti.

**Berbukti** (`kueri/skenario/sa1-cq05-b.rq`, 1 baris):

| terbit | aktor | judul |
|---|---|---|
| 2025-08-11 | RomCom | Update WinRAR tools now: RomCom and others exploiting zero-day vulnerability |

### CQ7: CVE ransomware di KEV dengan kelompok bertingkat B1 ke atas

**Pembanding** (`kueri/skenario/sa1-cq07-a.rq`, 48 baris):

| cve | aktor |
|---|---|
| CVE-2017-10271 | RondoDoX |
| CVE-2021-4034 | Mirage Kitten |
| CVE-2021-4034 | UAT-11795 |
| CVE-2021-41773 | RondoDoX |
| CVE-2021-42013 | RondoDoX |
| CVE-2022-26134 | Mirage Kitten |
| CVE-2022-26134 | UAT-11795 |
| CVE-2022-30190 | Mirage Kitten |
| CVE-2022-30190 | UAT-11795 |
| CVE-2022-31199 | Mirage Kitten |
| CVE-2022-31199 | UAT-11795 |
| CVE-2022-42475 | RondoDoX |

_… 36 baris lagi; lengkap di CSV._

**Berbukti** (`kueri/skenario/sa1-cq07-b.rq`, 16 baris):

| cve | aktor | tingkat | masuk_kev | ransomware |
|---|---|---|---|---|
| CVE-2021-41773 | RondoDoX | B1 | 2021-11-03 | Known |
| CVE-2021-42013 | RondoDoX | B1 | 2021-11-03 | Known |
| CVE-2023-34362 | Clop | B1 | 2023-06-02 | Known |
| CVE-2023-46805 | DragonForce | B1 | 2024-01-10 | Known |
| CVE-2023-46805 | Salt Typhoon | B1 | 2024-01-10 | Known |
| CVE-2024-21412 | DragonForce | B1 | 2024-02-13 | Known |
| CVE-2024-21887 | DragonForce | B1 | 2024-01-10 | Known |
| CVE-2024-21887 | Salt Typhoon | B1 | 2024-01-10 | Known |
| CVE-2024-4577 | Wang Duo Yu | B1 | 2024-06-12 | Known |
| CVE-2025-49704 | Linen Typhoon, Violet Typhoon, Storm-2603 | B1 | 2025-07-22 | Known |
| CVE-2025-49704 | Storm-2603 | B1 | 2025-07-22 | Known |
| CVE-2025-49706 | Linen Typhoon, Violet Typhoon, Storm-2603 | B1 | 2025-07-22 | Known |

_… 4 baris lagi; lengkap di CSV._

## SA2. Laporan baru tentang Proton66

### Blok: Isi laporan Mass Scanning and Exploit Campaigns per blok

**Pembanding:** tidak dapat ditanyakan; *triple* langsung tidak membawa laporan, waktu, struktur, atau tingkat bukti.

**Berbukti** (`kueri/skenario/sa2-blok-b.rq`, 6 baris):

| relasi | jenis_sumber | jenis_sasaran | asal_struktural | n |
|---|---|---|---|---|
| targets | Technique | CVE | CompleteNontrivial | 55 |
| uses | AdversaryGroup | Technique | CompleteAmbiguous | 11 |
| uses | Malware | Technique | CompleteAmbiguous | 11 |
| targets | Malware | CVE | CompleteAmbiguous | 5 |
| targets | AdversaryGroup | CVE | CompleteAmbiguous | 5 |
| uses | AdversaryGroup | Malware | CompleteAmbiguous | 1 |

### CQ3: Teknik apa yang dikaitkan dengan CVE-2025-0108, dengan bukti apa?

**Pembanding** (`kueri/skenario/sa2-cq03-a.rq`, 11 baris):

| teknik |
|---|
| T1490 |
| T1083 |
| T1005 |
| T1486 |
| T1078 |
| T1567 |
| T1190 |
| T1566 |
| T1082 |
| T1595 |
| T1133 |

**Berbukti** (`kueri/skenario/sa2-cq03-b.rq`, 11 baris):

| teknik | tingkat | judul |
|---|---|---|
| T1083 | B0 | Mass Scanning and Exploit Campaigns |
| T1190 | B0 | Mass Scanning and Exploit Campaigns |
| T1005 | B0 | Mass Scanning and Exploit Campaigns |
| T1078 | B0 | Mass Scanning and Exploit Campaigns |
| T1566 | B0 | Mass Scanning and Exploit Campaigns |
| T1490 | B0 | Mass Scanning and Exploit Campaigns |
| T1486 | B0 | Mass Scanning and Exploit Campaigns |
| T1082 | B0 | Mass Scanning and Exploit Campaigns |
| T1595 | B0 | Mass Scanning and Exploit Campaigns |
| T1133 | B0 | Mass Scanning and Exploit Campaigns |
| T1567 | B0 | Mass Scanning and Exploit Campaigns |

### CQ10: Pola serangan dan produk yang terjangkau dari Proton66

**Pembanding** (`kueri/skenario/sa2-cq10-a.rq`, 1 baris):

| n_cpe | n_capec |
|---|---|
| 159 | 52 |

**Berbukti** (`kueri/skenario/sa2-cq10-b.rq`, 1 baris):

| n_cpe | n_capec |
|---|---|
| 0 | 0 |

### CQ11: Jalur Proton66 dengan tautan terlemah minimal B1

**Pembanding:** tidak dapat ditanyakan; *triple* langsung tidak membawa laporan, waktu, struktur, atau tingkat bukti.

**Berbukti** (`kueri/skenario/sa2-cq11-b.rq`, 1 baris):

| n_cve | n_cpe |
|---|---|
| 0 | 0 |

## SA3. Produk terdampak CVE-2023-1389

### CQ12: Kelompok yang terjangkau dari produk, menurut tingkat bukti

**Pembanding** (`kueri/skenario/sa3-cq12-a.rq`, 3 baris):

| aktor |
|---|
| RondoDoX |
| UAT-11795 |
| Mirage Kitten |

**Berbukti** (`kueri/skenario/sa3-cq12-b.rq`, 3 baris):

| aktor | tingkat |
|---|---|
| RondoDoX | B1 |
| Mirage Kitten | B0 |
| UAT-11795 | B0 |

### CQ11: Jalur RondoDoX ke produk dengan tautan terlemah minimal B1

**Pembanding:** tidak dapat ditanyakan; *triple* langsung tidak membawa laporan, waktu, struktur, atau tingkat bukti.

**Berbukti** (`kueri/skenario/sa3-cq11-b.rq`, 1 baris):

| tingkat | n_laporan | n_cpe |
|---|---|---|
| B1 | 3 | 2 |

### CQ13: Dasar jawaban RondoDoX - CAPEC-12

**Pembanding:** tidak dapat ditanyakan; *triple* langsung tidak membawa laporan, waktu, struktur, atau tingkat bukti.

**Berbukti** (`kueri/skenario/sa3-cq13-b.rq`, 4 baris):

| cve | kelemahan | n_laporan | domain_sumber | aturan | perlu_ditinjau |
|---|---|---|---|---|---|
| CVE-2025-4008 | CWE-306 | 3 | trendmicro.com, f5.com, beelzebub.ai | A3 |  |
| CVE-2024-12847 | CWE-306 | 2 | trendmicro.com, beelzebub.ai | A3 |  |
| CVE-2017-10271 | CWE-306 | 1 | beelzebub.ai | A3 | multilaporan, multidomain |
| CVE-2019-9082 | CWE-306 | 1 | f5.com | A3 | multilaporan, multidomain |

## Jawaban-diketahui

- P1 SA1 CQ1: pembanding 6 kelompok, berbukti 7 baris: cocok
- P2 SA1 CQ2: hanya RomCom, kappa 2, nu 2, B1: cocok
- P3 SA1 CQ5: laporan 11 Agustus 2025 sebelum KEV: cocok
- P4 SA1 CQ7: CVE-2025-8088 dan RomCom pada B1: cocok
- P5 SA2 blok: 55 relasi teknik-CVE lengkap tak-trivial: cocok
- P6 SA2 CQ3: 11 teknik, semuanya B0 dari satu laporan: cocok
- P7 SA2 CQ10: 159 CPE dan 52 CAPEC, menjadi 0 dengan saringan B1: cocok
- P8 SA2 CQ11: 0 jalur B1: cocok
- P9 SA3 CQ12: 3 kelompok, 1 bertingkat B1: cocok
- P10 SA3 CQ11: jalur B1 RondoDoX menjangkau CPE: cocok
- P11 SA3 CQ13: 4 jalur, 2 lolos kebijakan multilaporan: cocok


## Aturan turunan

- multilaporan (A1): 70 (acuan 70)
- multidomain (A2): 56 (acuan 56)
- kandidat CPE (A3): 2718 (acuan 2718)
- kandidat CAPEC (A3): 1288 (acuan 1288)
- perlu ditinjau (A4a + A4b): 6408 (acuan 6408)
- triple graf turunan: 33545 (acuan 33545)
