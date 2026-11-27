#!/usr/bin/env python3
"""POC tiga skenario analis: relasi CTI berbukti dari OpenCTI yang ditautkan ke SEPSES.

Langkah:
  1. Muat KG: T-box (kosakata ev:), A-box sampel (19 laporan), A-box cuplikan (relasi penyerang-CVE), tanda sampel.
  2. Bangun graf penanda ransomware KEV dari katalog CISA (properti SEPSES kev:knownRansomwareCampaignUse).
  3. Jalankan aturan turunan A1-A4 (SPARQL CONSTRUCT) dan simpan kesimpulannya di graf "turunan".
  4. Jalankan kueri tiga skenario: pembanding (triple langsung) lawan berbukti.
  5. Periksa jawaban-diketahui dan bandingkan setiap CSV dengan hasil-acuan/.

Pemakaian:
  python poc.py                                   # rdflib, tanpa server (bawaan)
  python poc.py --graphdb http://localhost:7200   # GraphDB; repositori "poc-relasi-berbukti" dibuat bila belum ada
  python poc.py --graphdb http://localhost:7200 --repo <nama>   # memakai repositori yang sudah ada
  python poc.py --keluar hasil                    # folder keluaran (bawaan: hasil/)
"""
import argparse, csv, io, json, os, sys, time, urllib.error, urllib.parse, urllib.request

AKAR = os.path.dirname(os.path.abspath(__file__))
G = "http://example.org/tesis/graph/"
TBOX, SAMPEL, CUPLIKAN, EKSP, TURUNAN, KEVG = (G + x for x in ("tbox", "abox-sampel", "abox-cuplikan", "eksperimen",
                                                               "turunan", "poc-kev"))
BERKAS = [(TBOX, "tbox.ttl", "turtle"), (SAMPEL, "abox-sampel.nt", "nt"), (CUPLIKAN, "abox-cuplikan.nt", "nt"),
          (EKSP, "eksperimen.nt", "nt")]
KEV_JSON = os.path.join(AKAR, "data", "sumber", "cisa-kev-2026.08.27.json")
KEVV = "http://w3id.org/sepses/vocab/ref/kev#knownRansomwareCampaignUse"
ATURAN = ["a1-multilaporan", "a2-multidomain", "a3-kandidat-cpe", "a3-kandidat-capec", "a4-perlu-ditinjau"]

SKENARIO = [
    ("SA1", "Kerentanan baru: CVE-2025-8088 diberitakan dieksploitasi", [
        ("CQ1", "Kelompok mana, menurut laporan mana, kapan?", "sa1-cq01"),
        ("CQ2", "Mana yang dimuat lebih dari satu laporan?", "sa1-cq02"),
        ("CQ5", "Laporan mana yang mendahului KEV?", "sa1-cq05"),
        ("CQ7", "CVE ransomware di KEV dengan kelompok bertingkat B1 ke atas", "sa1-cq07")]),
    ("SA2", "Laporan baru tentang Proton66", [
        ("Blok", "Isi laporan Mass Scanning and Exploit Campaigns per blok", "sa2-blok"),
        ("CQ3", "Teknik apa yang dikaitkan dengan CVE-2025-0108, dengan bukti apa?", "sa2-cq03"),
        ("CQ10", "Pola serangan dan produk yang terjangkau dari Proton66", "sa2-cq10"),
        ("CQ11", "Jalur Proton66 dengan tautan terlemah minimal B1", "sa2-cq11")]),
    ("SA3", "Produk terdampak CVE-2023-1389", [
        ("CQ12", "Kelompok yang terjangkau dari produk, menurut tingkat bukti", "sa3-cq12"),
        ("CQ11", "Jalur RondoDoX ke produk dengan tautan terlemah minimal B1", "sa3-cq11"),
        ("CQ13", "Dasar jawaban RondoDoX - CAPEC-12", "sa3-cq13")]),
]


def baca(*p):
    return open(os.path.join(AKAR, *p), encoding="utf-8").read()


# ---------------------------------------------------------------- mesin: rdflib
class Rdflib:
    nama = "rdflib"

    def __init__(self):
        import rdflib
        self.rdflib = rdflib
        self.graf = {}

    def muat(self, iri, teks, fmt):
        g = self.rdflib.Graph()
        g.parse(data=teks, format=fmt)
        self.graf[iri] = g
        return len(g)

    def gabung(self, iris):
        g = self.rdflib.Graph()
        for i in iris:
            for t in self.graf.get(i, ()):
                g.add(t)
        return g

    def construct(self, q, iris):
        return self.gabung(iris).query(q).graph

    def tambah(self, iri, hasil):
        g = self.graf.setdefault(iri, self.rdflib.Graph())
        for t in hasil:
            g.add(t)

    def ukuran(self, iri):
        return len(self.graf.get(iri, ()))

    def siapkan_kueri(self):
        self._semua = self.gabung(list(self.graf))

    def select_csv(self, q):
        return self._semua.query(q).serialize(format="csv").decode("utf-8")


# ---------------------------------------------------------------- mesin: GraphDB
class GraphDB:
    nama = "graphdb"
    REPO = "poc-relasi-berbukti"
    KONFIG = """@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix rep: <http://www.openrdf.org/config/repository#> .
@prefix sr: <http://www.openrdf.org/config/repository/sail#> .
@prefix sail: <http://www.openrdf.org/config/sail#> .
@prefix graphdb: <http://www.ontotext.com/config/graphdb#> .
[] a rep:Repository ; rep:repositoryID "poc-relasi-berbukti" ;
   rdfs:label "POC relasi CTI berbukti ke SEPSES (tiga skenario analis)" ;
   rep:repositoryImpl [ rep:repositoryType "graphdb:SailRepository" ;
     sr:sailImpl [ sail:sailType "graphdb:Sail" ; graphdb:ruleset "empty" ; graphdb:disable-sameAs "true" ] ] .
"""

    def __init__(self, url, repo=None):
        self.url = url.rstrip("/")
        self.REPO = repo or self.REPO
        ada = [r["id"] for r in json.loads(self.http("GET", self.url + "/rest/repositories")[1])]
        if self.REPO not in ada:
            if len(ada) >= 5:
                print("Peringatan: GraphDB Free membatasi 5 repositori, dan sudah ada %d. Bila pembuatan gagal, "
                      "hapus satu repositori atau pakai --repo <nama repositori yang ada>." % len(ada))
            b = "----poc"
            konfig = self.KONFIG.replace('"poc-relasi-berbukti"', '"%s"' % self.REPO)
            badan = ('--%s\r\nContent-Disposition: form-data; name="config"; filename="repo.ttl"\r\n'
                     "Content-Type: text/turtle\r\n\r\n%s\r\n--%s--\r\n" % (b, konfig, b)).encode()
            st, isi = self.http("POST", self.url + "/rest/repositories", badan,
                                {"Content-Type": "multipart/form-data; boundary=" + b})
            assert st in (200, 201), (st, isi[:300])
        self.ep = "%s/repositories/%s" % (self.url, self.REPO)
        st, isi = self.http("GET", self.ep + "/size")
        if st != 200:
            sys.exit("Repositori %s tidak dapat dipakai: %s" % (self.REPO, isi[:300].decode("utf-8", "replace")))
        # Graf POC diganti seluruhnya; graf lain di repositori tidak disentuh.
        self.http("DELETE", self._graf(TURUNAN))

    @staticmethod
    def http(metode, url, data=None, kepala=None):
        req = urllib.request.Request(url, data=data, method=metode, headers=kepala or {})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except urllib.error.URLError as e:
            sys.exit("GraphDB tidak dapat dihubungi di %s (%s). Jalankan GraphDB dulu, atau pakai mode rdflib." % (url, e))

    def _graf(self, iri):
        return "%s/rdf-graphs/service?graph=%s" % (self.ep, urllib.parse.quote(iri, safe=""))

    def muat(self, iri, teks, fmt, ganti=True):
        tipe = "text/turtle" if fmt == "turtle" else "application/n-triples"
        st, isi = self.http("PUT" if ganti else "POST", self._graf(iri), teks.encode("utf-8"), {"Content-Type": tipe})
        assert st in (200, 204), (st, isi[:300])
        return self.ukuran(iri)

    def _kueri(self, q, iris, terima):
        par = [("query", q)] + [("default-graph-uri", g) for g in iris]
        st, isi = self.http("POST", self.ep, urllib.parse.urlencode(par).encode(),
                            {"Content-Type": "application/x-www-form-urlencoded", "Accept": terima})
        assert st == 200, (st, isi[:500])
        return isi.decode("utf-8")

    def construct(self, q, iris):
        return self._kueri(q, iris, "application/n-triples")

    def tambah(self, iri, hasil):
        self.muat(iri, hasil, "nt", ganti=False)

    def ukuran(self, iri):
        t = self._kueri("SELECT (COUNT(*) AS ?n) WHERE { ?s ?p ?o }", [iri], "text/csv")
        return int(t.splitlines()[1])

    def siapkan_kueri(self):
        pass

    def select_csv(self, q):
        return self._kueri(q, [], "text/csv")


# ---------------------------------------------------------------- langkah POC
def graf_kev(mesin):
    """Penanda ransomware untuk entri KEV yang ada di KG, diambil dari katalog CISA."""
    q = "PREFIX kev: <http://w3id.org/sepses/vocab/ref/kev#> SELECT DISTINCT ?e WHERE { ?c kev:hasEntry ?e }"
    mesin.siapkan_kueri()
    entri = [r[0] for r in list(csv.reader(io.StringIO(mesin.select_csv(q))))[1:]]
    kat = {v["cveID"]: v for v in json.load(open(KEV_JSON, encoding="utf-8"))["vulnerabilities"]}
    baris, n = [], {}
    for e in entri:
        c = e.rsplit("/", 1)[1]
        r = kat[c]["knownRansomwareCampaignUse"] if c in kat else "tidak_di_katalog"
        n[r] = n.get(r, 0) + 1
        if c in kat:
            baris.append('<%s> <%s> "%s" .' % (e, KEVV, r))
    mesin.muat(KEVG, "\n".join(baris) + "\n", "nt")
    return {"entri_kev": len(entri), **n}


def jalankan_aturan(mesin):
    out = {}
    for a in ATURAN:
        t = time.time()
        hasil = mesin.construct(baca("kueri", "aturan", a + ".rq"), [CUPLIKAN, EKSP, TURUNAN])
        mesin.tambah(TURUNAN, hasil)
        out[a] = round(time.time() - t, 2)
    return out


def hitung_turunan(mesin):
    P = ("PREFIX ev: <http://example.org/tesis/ev#> PREFIX cpe: <http://w3id.org/sepses/vocab/ref/cpe#> "
         "PREFIX capec: <http://w3id.org/sepses/vocab/ref/capec#> ")
    def n(pola):
        t = mesin.select_csv(P + "SELECT (COUNT(DISTINCT ?s) AS ?n) WHERE { %s }" % pola)
        return int(t.splitlines()[1])
    d = {"multilaporan (A1)": (n("?s ev:status ev:MultiReport"), 70),
         "multidomain (A2)": (n("?s ev:status ev:MultiDomain"), 56),
         "kandidat CPE (A3)": (n("?s a ev:Candidate ; ev:reaches ?x . ?x a cpe:CPE"), 2718),
         "kandidat CAPEC (A3)": (n("?s a ev:Candidate ; ev:reaches ?x . ?x a capec:CAPEC"), 1288),
         "perlu ditinjau (A4a + A4b)": (n("?s ev:reviewRequired ev:MultiReport") + n("?s ev:reviewRequired ev:MultiDomain"), 6408),
         "triple graf turunan": (mesin.ukuran(TURUNAN), 33545)}
    return {k: {"hasil": v[0], "acuan": v[1], "cocok": v[0] == v[1]} for k, v in d.items()}


def pendek(v):
    for a in ("http://example.org/tesis/ev#", "http://w3id.org/sepses/resource/cve/"):
        if v.startswith(a):
            return v[len(a):]
    return v


def tabel_md(rows, maks=12):
    if len(rows) < 1:
        return "_(kosong)_\n"
    out = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])]
    for r in rows[1:maks + 1]:
        out.append("| " + " | ".join(pendek(x).replace("|", "/") for x in r) + " |")
    if len(rows) - 1 > maks:
        out.append("\n_… %d baris lagi; lengkap di CSV._" % (len(rows) - 1 - maks))
    return "\n".join(out) + "\n"


def periksa(H):
    """Jawaban-diketahui P1-P11, ditulis sebelum POC pertama kali dijalankan (27 November 2026)."""
    p = {}
    p["P1 SA1 CQ1: pembanding 6 kelompok, berbukti 7 baris"] = (len(H["SA1-CQ1-a"]) - 1, len(H["SA1-CQ1-b"]) - 1) == (6, 7)
    r = H["SA1-CQ2-b"][1:]
    p["P2 SA1 CQ2: hanya RomCom, kappa 2, nu 2, B1"] = len(r) == 1 and r[0][0] == "RomCom" and r[0][1:3] == ["2", "2"] and pendek(r[0][3]) == "B1"
    p["P3 SA1 CQ5: laporan 11 Agustus 2025 sebelum KEV"] = any(x[0].startswith("2025-08-11") for x in H["SA1-CQ5-b"][1:])
    p["P4 SA1 CQ7: CVE-2025-8088 dan RomCom pada B1"] = any(x[0] == "CVE-2025-8088" and x[1] == "RomCom" for x in H["SA1-CQ7-b"][1:])
    p["P5 SA2 blok: 55 relasi teknik-CVE lengkap tak-trivial"] = any(
        x[:4] == ["targets", "Technique", "CVE", "CompleteNontrivial"] and x[4] == "55" for x in H["SA2-Blok-b"][1:])
    a, b = H["SA2-CQ3-a"], H["SA2-CQ3-b"]
    p["P6 SA2 CQ3: 11 teknik, semuanya B0 dari satu laporan"] = (len(a) - 1 == 11 and len(b) - 1 == 11
                                                                 and all(pendek(x[1]) == "B0" for x in b[1:]) and len({x[2] for x in b[1:]}) == 1)
    p["P7 SA2 CQ10: 159 CPE dan 52 CAPEC, menjadi 0 dengan saringan B1"] = H["SA2-CQ10-a"][1][:2] == ["159", "52"] and H["SA2-CQ10-b"][1][:2] == ["0", "0"]
    p["P8 SA2 CQ11: 0 jalur B1"] = H["SA2-CQ11-b"][1][1] == "0"
    a, b = H["SA3-CQ12-a"], H["SA3-CQ12-b"]
    p["P9 SA3 CQ12: 3 kelompok, 1 bertingkat B1"] = len(a) - 1 == 3 and len({x[0] for x in b[1:]}) == 3 and sum(pendek(x[1]) == "B1" for x in b[1:]) == 1
    p["P10 SA3 CQ11: jalur B1 RondoDoX menjangkau CPE"] = any(int(x[2]) > 0 for x in H["SA3-CQ11-b"][1:])
    r = H["SA3-CQ13-b"]; k = r[0].index("perlu_ditinjau")
    p["P11 SA3 CQ13: 4 jalur, 2 lolos kebijakan multilaporan"] = len(r) - 1 == 4 and sum("multilaporan" not in x[k] for x in r[1:]) == 2
    return p


def sama_dengan_acuan(nama, rows):
    f = os.path.join(AKAR, "hasil-acuan", nama + ".csv")
    if not os.path.exists(f):
        return None
    acuan = list(csv.reader(open(f, encoding="utf-8")))
    # Urutan nilai di dalam GROUP_CONCAT tidak ditetapkan oleh SPARQL, sehingga isi sel berkoma diurutkan dulu.
    sel = lambda x: ", ".join(sorted(x.split(", ")))
    norm = lambda rr: sorted(tuple(sel(x) for x in r) for r in rr[1:])
    return rows[0] == acuan[0] and norm(rows) == norm(acuan)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--graphdb", help="URL GraphDB, misalnya http://localhost:7200 (bawaan: rdflib tanpa server)")
    ap.add_argument("--keluar", default=os.path.join(AKAR, "hasil"))
    ap.add_argument("--repo", help="nama repositori GraphDB (bawaan: poc-relasi-berbukti; dibuat bila belum ada)")
    arg = ap.parse_args()
    os.makedirs(arg.keluar, exist_ok=True)
    mesin = GraphDB(arg.graphdb, arg.repo) if arg.graphdb else Rdflib()
    out = {"mesin": mesin.nama, "triple": {}}
    t0 = time.time()

    print("[1/5] Memuat KG ...", flush=True)
    for iri, f, fmt in BERKAS:
        out["triple"][iri.rsplit("/", 1)[1]] = mesin.muat(iri, baca("data", "kg", f), fmt)
    print("      ", out["triple"], flush=True)

    print("[2/5] Penanda ransomware KEV dari katalog CISA ...", flush=True)
    out["kev"] = graf_kev(mesin)
    print("      ", out["kev"], flush=True)

    print("[3/5] Aturan turunan A1-A4 (SPARQL CONSTRUCT) ...", flush=True)
    out["detik_aturan"] = jalankan_aturan(mesin)
    mesin.siapkan_kueri()
    out["turunan"] = hitung_turunan(mesin)
    for k, v in out["turunan"].items():
        print("       %-28s %6d  (acuan %d) %s" % (k, v["hasil"], v["acuan"], "cocok" if v["cocok"] else "BEDA"), flush=True)

    print("[4/5] Kueri tiga skenario ...", flush=True)
    H, md = {}, ["# Laporan POC tiga skenario analis\n",
                 "Mesin: **%s**. Kiri: graf pembanding (S1, *triple* langsung tanpa bukti). Kanan: graf berbukti (S2a) "
                 "dan aturan turunan (S2b).\n" % mesin.nama]
    out["kueri"] = {}
    for sid, judul, cqs in SKENARIO:
        md.append("## %s. %s\n" % (sid, judul))
        for cq, tanya, dasar in cqs:
            md.append("### %s: %s\n" % (cq, tanya))
            for sisi in ("a", "b"):
                f = os.path.join(AKAR, "kueri", "skenario", "%s-%s.rq" % (dasar, sisi))
                nama = "%s-%s-%s" % (sid, cq, sisi)
                if not os.path.exists(f):
                    if sisi == "a":
                        md.append("**Pembanding:** tidak dapat ditanyakan; *triple* langsung tidak membawa laporan, "
                                  "waktu, struktur, atau tingkat bukti.\n")
                    continue
                t = time.time()
                teks = mesin.select_csv(open(f, encoding="utf-8").read())
                rows = list(csv.reader(io.StringIO(teks)))
                with open(os.path.join(arg.keluar, nama + ".csv"), "w", encoding="utf-8", newline="") as w:
                    csv.writer(w, lineterminator="\r\n").writerows(rows)
                H[nama] = rows
                out["kueri"][nama] = {"berkas": os.path.relpath(f, AKAR), "baris": len(rows) - 1,
                                      "detik": round(time.time() - t, 2), "sama_dengan_acuan": sama_dengan_acuan(nama, rows)}
                md.append("**%s** (`%s`, %d baris):\n" % ("Pembanding" if sisi == "a" else "Berbukti",
                                                          os.path.relpath(f, AKAR), len(rows) - 1))
                md.append(tabel_md(rows))
                print("       %-12s %4d baris  acuan: %s" % (nama, len(rows) - 1,
                      {True: "sama", False: "BEDA", None: "-"}[out["kueri"][nama]["sama_dengan_acuan"]]), flush=True)

    print("[5/5] Jawaban-diketahui ...", flush=True)
    out["jawaban_diketahui"] = periksa(H)
    for k, v in out["jawaban_diketahui"].items():
        print("       %-6s %s" % ("cocok" if v else "BEDA", k), flush=True)
    out["detik_total"] = round(time.time() - t0, 1)
    md.append("## Jawaban-diketahui\n")
    md.append("\n".join("- %s: %s" % (k, "cocok" if v else "**BEDA**") for k, v in out["jawaban_diketahui"].items()) + "\n")
    md.append("\n## Aturan turunan\n")
    md.append("\n".join("- %s: %d (acuan %d)" % (k, v["hasil"], v["acuan"]) for k, v in out["turunan"].items()) + "\n")
    open(os.path.join(arg.keluar, "laporan-poc.md"), "w", encoding="utf-8").write("\n".join(md))
    json.dump(out, open(os.path.join(arg.keluar, "ringkasan.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)

    gagal = [k for k, v in out["jawaban_diketahui"].items() if not v] + \
            [k for k, v in out["turunan"].items() if not v["cocok"]] + \
            [k for k, v in out["kueri"].items() if v["sama_dengan_acuan"] is False]
    print("\nSelesai dalam %.1f detik. Keluaran: %s" % (out["detik_total"], arg.keluar))
    print("SEMUA COCOK" if not gagal else "ADA YANG BEDA: " + ", ".join(gagal))
    sys.exit(1 if gagal else 0)


if __name__ == "__main__":
    main()
