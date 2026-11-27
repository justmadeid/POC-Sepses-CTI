# POC: relasi CTI berbukti dari OpenCTI yang ditautkan ke SEPSES

Bukti konsep (*proof of concept*) untuk usulan tesis S2 Kecerdasan Artifisial UGM tentang representasi bukti per
relasi pada integrasi CTI dari OpenCTI ke SEPSES. Isinya tiga skenario analis yang dijalankan dari awal sampai akhir:

```
ekspor OpenCTI (STIX 2.1)  →  pemetaan berbukti  →  penautan ke SEPSES (CVE, CWE, CAPEC, CPE, KEV)
                           →  aturan turunan A1–A4 (SPARQL CONSTRUCT)  →  jawaban competency question (CQ)
```

Setiap CQ dijawab dua kali: oleh **graf pembanding** (relasi ditulis sebagai *triple* langsung tanpa bukti,
seperti hasil integrasi biasa) dan oleh **graf berbukti** (setiap relasi membawa laporan, waktu, asal struktural,
koroborasi, keragaman domain sumber, dan tingkat bukti). Selisih keduanya adalah inti usulan.

Penulis: Made Garda Setiawan. Pembimbing: Muhammad Alfian Amrizal, B.Eng., M.I.S., Ph.D. dan Dr. techn. Kabul
Kurniawan, S.Kom., M.Cs. Versi 27 November 2026.

---

## 1. Menjalankan dalam lima menit

Butuh Python 3.9 atau lebih baru. Ada dua cara, dan hasilnya sama.

### Cara A: tanpa server (rdflib)

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python poc.py
```

Waktu jalan sekitar 2–3 menit, terutama untuk aturan A3 dan A4 di rdflib.

### Cara B: GraphDB (lebih cepat, dapat dijelajahi di Workbench)

1. Jalankan GraphDB di `http://localhost:7200` (diuji pada GraphDB Free 11.3.3, GraphDB Desktop).
2. Jalankan:

```bash
python poc.py --graphdb http://localhost:7200
```

Skrip membuat repositori `poc-relasi-berbukti` (*ruleset* `empty`, tanpa inferensi), memuat graf, menjalankan
aturan, lalu kueri. Waktu jalan sekitar 5 detik. GraphDB Free membatasi 5 repositori. Bila batas itu sudah
tercapai, hapus satu repositori atau pakai repositori yang ada dengan `--repo <nama>`. Skrip hanya mengganti graf
bernama POC (bagian 4) dan tidak menyentuh graf lain.

Cara B tidak memerlukan rdflib; cukup pustaka standar Python.

### Keluaran yang diharapkan

```
[3/5] Aturan turunan A1-A4 (SPARQL CONSTRUCT) ...
       multilaporan (A1)                70  (acuan 70) cocok
       ...
[5/5] Jawaban-diketahui ...
       cocok  P1 SA1 CQ1: pembanding 6 kelompok, berbukti 7 baris
       ...
SEMUA COCOK
```

Hasil ditulis ke `hasil/`:

- `laporan-poc.md`: jawaban per skenario, pembanding di samping berbukti. **Mulai membaca dari sini.**
- Satu CSV per kueri, misalnya `SA1-CQ2-b.csv`.
- `ringkasan.json`: jumlah *triple*, waktu, dan hasil semua pemeriksaan.

Skrip membandingkan setiap CSV dengan `hasil-acuan/` (hasil di mesin penulis) dan mengakhiri dengan kode keluar 1
bila ada yang berbeda. Urutan nilai di dalam satu sel yang digabung dengan `GROUP_CONCAT` tidak ditetapkan oleh
SPARQL, sehingga diabaikan saat membandingkan.

---

## 2. Masalah yang ditunjukkan

Konektor OpenCTI untuk AlienVault OTX membentuk relasi dengan memasangkan **semua** objek sejenis dalam satu
laporan. Laporan "Mass Scanning and Exploit Campaigns" (berkas `data/sumber/opencti-report-mass-scanning-proton66.stix.json`)
memuat 11 teknik ATT&CK dan 5 CVE, dan ekspornya memuat tepat 11 × 5 = 55 relasi "teknik *targets* CVE". Laporannya
tidak menyatakan 55 hubungan itu. Bila relasi seperti ini masuk ke KG dan ditautkan ke SEPSES, jawaban multihop
tampak kaya, padahal bersandar pada satu laporan.

Usulannya: setiap relasi dari laporan disimpan sebagai simpul relasi SEPSES (`attack:Relationship`) yang diperluas
dengan bukti, lalu aturan turunan mengubah bukti itu menjadi status yang dapat diperiksa, dengan jejak ke premisnya.

---

## 3. Tiga skenario

| Skenario | Titik masuk analis | CQ | Yang terlihat |
|---|---|---|---|
| **SA1** Kerentanan baru | CVE-2025-8088 diberitakan dieksploitasi | CQ1, CQ2, CQ5, CQ7 | Pembanding hanya memberi 6 nama kelompok. Graf berbukti memberi laporan dan tanggal, memilah RomCom sebagai satu-satunya kelompok yang dimuat 2 laporan dari 2 domain, menemukan laporan sehari sebelum CVE masuk KEV, dan mengurangi 48 pasangan CVE *ransomware*–kelompok menjadi 16 pada tingkat B1 ke atas |
| **SA2** Laporan baru tentang kelompok | Laporan Proton66 masuk ke OpenCTI | Blok, CQ3, CQ10, CQ11 | 55 relasi perkalian silang ditandai "lengkap tak-trivial". Lewat SEPSES Proton66 menjangkau 159 CPE dan 52 CAPEC, tetapi semuanya bertingkat B0, sehingga dengan saringan B1 menjadi 0 |
| **SA3** Produk terdampak | Organisasi memakai produk yang terdampak CVE-2023-1389 | CQ12, CQ11, CQ13 | 3 kelompok terjangkau, hanya RondoDoX bertingkat B1. Jawaban "RondoDoX terkait CAPEC-12" dapat dibuka sampai jalur, laporan, domain sumber, dan aturannya: 4 jalur, 2 lolos kebijakan multilaporan dan 2 ditandai perlu ditinjau |

Pertanyaan setiap CQ tertulis di baris pertama berkas kuerinya (`kueri/skenario/*.rq`). Akhiran `-a` adalah kueri
pembanding, `-b` adalah kueri berbukti. CQ yang tidak punya berkas `-a` memang tidak dapat ditanyakan pada graf
pembanding: CQ5, CQ11, dan CQ13, serta bagian pemilahan pada CQ2.

### Jawaban-diketahui

Sebelas angka ditulis sebelum POC pertama kali dijalankan, lalu diperiksa otomatis oleh `poc.py`:

| Kode | Pemeriksaan |
|---|---|
| P1 | SA1 CQ1: pembanding 6 kelompok, berbukti 7 baris |
| P2 | SA1 CQ2: hanya RomCom, κ = 2, ν = 2, B1 |
| P3 | SA1 CQ5: laporan 11 Agustus 2025, sebelum KEV 12 Agustus 2025 |
| P4 | SA1 CQ7: CVE-2025-8088 dan RomCom pada B1 |
| P5 | SA2: 55 relasi teknik–CVE berasal struktural lengkap tak-trivial |
| P6 | SA2 CQ3: 11 teknik, semuanya B0, dari satu laporan |
| P7 | SA2 CQ10: 159 CPE dan 52 CAPEC, menjadi 0 dan 0 dengan saringan B1 |
| P8 | SA2 CQ11: 0 jalur bertingkat B1 |
| P9 | SA3 CQ12: 3 kelompok, 1 bertingkat B1 |
| P10 | SA3 CQ11: jalur B1 RondoDoX menjangkau CPE |
| P11 | SA3 CQ13: 4 jalur, 2 lolos kebijakan multilaporan |

Kecocokan ini membuktikan bahwa angka di naskah memang keluar dari kueri. Kecocokan ini **tidak** membuktikan
jawabannya benar terhadap tulisan asal laporan; itu diuji pada evaluasi tesis dengan anotasi.

---

## 4. Isi folder

```
poc.py                         skrip POC (rdflib atau GraphDB)
requirements.txt               rdflib (hanya untuk cara A)
data/kg/
  tbox.ttl                     kosakata ev: v0.1 (343 triple)
  abox-sampel.nt               19 laporan, semua jenis relasi, beserta fakta SEPSES (88.607 triple)
  abox-cuplikan.nt             184 laporan, relasi penyerang–CVE, beserta fakta SEPSES (22.020 triple)
  eksperimen.nt                tanda sampel pengembangan, exp:inSample (186 triple)
data/sumber/
  cisa-kev-2026.08.27.json     katalog CISA KEV versi 2026.08.27 (sumber penanda ransomware)
  opencti-report-mass-scanning-proton66.stix.json   ekspor STIX 2.1 satu laporan, contoh data mentah SA2
kueri/aturan/                  aturan turunan A1–A4 (SPARQL CONSTRUCT)
kueri/skenario/                17 kueri tiga skenario (-a pembanding, -b berbukti)
hasil-acuan/                   keluaran di mesin penulis untuk dibandingkan
```

Graf bernama yang dibentuk `poc.py`, dengan awalan `http://example.org/tesis/graph/`:

| Graf | Isi | Dari |
|---|---|---|
| `tbox` | Kosakata | `data/kg/tbox.ttl` |
| `abox-sampel`, `abox-cuplikan`, `eksperimen` | Relasi berbukti, laporan, fakta SEPSES | `data/kg/*.nt` |
| `poc-kev` | 92 *triple* `kev:knownRansomwareCampaignUse` (32 "Known", 60 "Unknown") | dibangun dari katalog CISA |
| `turunan` | Kesimpulan aturan beserta jejaknya (33.545 *triple*) | dibangun oleh aturan A1–A4 |

---

## 5. Model data dalam satu contoh

Relasi "RomCom *targets* CVE-2025-8088" dari satu laporan disimpan sebagai simpul relasi, bukan satu *triple*:

```turtle
<…/relationship--…>  a ev:EvidencedRelationship ;            # subkelas attack:Relationship milik SEPSES
    attack:hasSourceRef      <…/intrusion-set--…> ;          # RomCom
    attack:hasTargetRef      <http://w3id.org/sepses/resource/cve/CVE-2025-8088> ;
    attack:relationshipType  "targets" ;
    ev:reportedIn            <…/report--…> ;                 # "Update WinRAR tools now: …", 11 Agustus 2025
    ev:structuralOrigin      ev:CompleteAmbiguous ;          # σ: posisi relasi dalam blok perkalian silang laporan
    ev:corroboration         2 ;                             # κ: banyaknya laporan yang memuat relasi
    ev:sourceDomainDiversity 2 ;                             # ν: banyaknya domain tulisan asal
    ev:evidenceLevel         ev:B1 .                         # β: B0 satu laporan, B1 multilaporan, B3 sumber resmi
```

Graf pembanding untuk relasi yang sama hanya memuat `<RomCom> ev:targets <CVE-2025-8088>`.

Tautan ke SEPSES memakai IRI SEPSES apa adanya (`http://w3id.org/sepses/resource/cve/…`) dan properti SEPSES
(`cve:hasCWE`, `cwe:hasCAPEC`, `cve:hasCPE`, `kev:hasEntry`), sehingga kueri multihop berjalan melewati kedua
sumber tanpa pemetaan tambahan.

Kosakata `ev:` sengaja kecil: 15 properti, 9 kelas, 15 nilai tetap. Setiap istilah di `tbox.ttl` membawa
`ev:requiredByCQ` (CQ yang membutuhkannya), `ev:definedIn` (definisi di naskah), dan `ev:stixCounterpart`.
Namespace `http://example.org/tesis/ev#` masih sementara.

### Aturan turunan

| Aturan | Isi | Berkas |
|---|---|---|
| A1 | Pasangan penyerang–CVE yang dimuat ≥ 2 laporan berstatus *multilaporan* | `a1-multilaporan.rq` |
| A2 | Pasangan yang laporannya berasal dari ≥ 2 domain sumber berstatus *multidomain* | `a2-multidomain.rq` |
| A3 | Setiap jalur penyerang → CVE → (CWE) → CAPEC atau CPE menjadi *kandidat investigasi* | `a3-kandidat-*.rq` |
| A4 | Kandidat yang tautan penyerang–CVE-nya tidak memenuhi A1 atau A2 ditandai *perlu ditinjau* | `a4-perlu-ditinjau.rq` |

Setiap kesimpulan membawa `ev:rule` (aturan penghasil) dan `prov:wasDerivedFrom` (premisnya), sehingga dapat
diturunkan ulang. A4 bersifat dunia tertutup (ketiadaan di dalam cuplikan), karena itu dijalankan sebagai kueri
`CONSTRUCT` terhadap cuplikan tetap, bukan sebagai entailment RDFS atau OWL. A5 (konfirmasi KEV) pada versi ini
belum berupa kueri aturan tersendiri; KEV dipakai langsung oleh CQ5 dan CQ7.

---

## 6. Menjelajah di GraphDB Workbench

Setelah cara B, buka `http://localhost:7200`, pilih repositori `poc-relasi-berbukti`, lalu menu *SPARQL*. Salin isi
berkas mana pun dari `kueri/skenario/`. Beberapa kueri singkat untuk memulai:

```sparql
# Isi repositori per graf
SELECT ?g (COUNT(*) AS ?n) WHERE { GRAPH ?g { ?s ?p ?o } } GROUP BY ?g

# Semua relasi dari laporan Proton66, beserta asal strukturalnya
PREFIX ev: <http://example.org/tesis/ev#>
PREFIX attack: <http://w3id.org/sepses/vocab/ref/attack#>
PREFIX dct: <http://purl.org/dc/terms/>
SELECT ?s ?relasi ?o ?asal WHERE {
  ?l dct:title "Mass Scanning and Exploit Campaigns" .
  ?r ev:reportedIn ?l ; attack:hasSourceRef ?s ; attack:relationshipType ?relasi ;
     attack:hasTargetRef ?o ; ev:structuralOrigin ?asal .
} LIMIT 100

# Jejak satu kesimpulan: aturan dan premisnya
PREFIX ev: <http://example.org/tesis/ev#>
PREFIX prov: <http://www.w3.org/ns/prov#>
SELECT ?kesimpulan ?aturan ?premis WHERE { ?kesimpulan ev:rule ?aturan ; prov:wasDerivedFrom ?premis } LIMIT 20
```

Untuk tampilan graf, buka *Explore → Visual graph* dan cari `http://w3id.org/sepses/resource/cve/CVE-2023-1389`.

---

## 7. Asal data dan batas

- **Laporan.** Instans OpenCTI milik penulis dengan satu konektor, AlienVault OTX. Cuplikan diekspor 27 Oktober 2026
  (1.691 laporan yang terbit 7 April 2023 sampai 26 Oktober 2026). A-box adalah hasil eksperimen penulis (EXP-05 sampai EXP-07) dari cuplikan itu. Cuplikan
  mentahnya (2,4 GB) tidak disertakan; satu laporan disertakan sebagai contoh.
- **Fakta SEPSES** (CVE, CWE, CAPEC, CPE, KEV) diambil dari *endpoint* SEPSES pada November 2026 dan disalin ke
  A-box, supaya hasil tidak berubah ketika *endpoint* diperbarui. POC ini tidak mengueri SEPSES secara langsung.
- **Penanda *ransomware*** diambil dari katalog CISA KEV 2026.08.27, bukan dari SEPSES, karena *endpoint* SEPSES
  memberi galat 502 pada 27 November 2026. Properti yang dipakai adalah properti SEPSES
  `kev:knownRansomwareCampaignUse`, dan penandanya disimpan di graf terpisah (`poc-kev`) supaya asalnya terlihat.
- **Nama kelompok** mengikuti data OpenCTI apa adanya, termasuk entitas dengan nama gabungan seperti
  "RomCom, Paper Werewolf". Penautan alias belum dilakukan.
- **Angka POC bukan hasil evaluasi.** Angka ini berasal dari sampel pengembangan. Evaluasi tesis memakai sampel uji
  dan anotasi terhadap tulisan asal laporan.
- Satu konektor dan satu cuplikan. Temuan tentang pola relasi belum tentu berlaku pada konektor lain.

## 8. Lisensi data

Katalog CISA KEV berasal dari pemerintah Amerika Serikat dan dapat dipakai bebas. Isi laporan berasal dari
AlienVault OTX (berbagi publik, TLP:CLEAR) melalui OpenCTI. Fakta SEPSES mengikuti lisensi SEPSES.
`[Lisensi kode dan data turunan repositori ini belum ditetapkan penulis.]`
