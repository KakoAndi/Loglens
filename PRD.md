# PRD: Log Analyzer untuk Deteksi Brute Force dan Anomali

| | |
|---|---|
| **Nama project** | `loglens` (Log Analyzer) |
| **Versi dokumen** | 1.1 (menambah modul dashboard web Streamlit) |
| **Status** | Draft |
| **Jenis** | Project portofolio, blue team / SOC |
| **Bahasa utama** | Python 3.11+ |

---

## 1. Ringkasan

`loglens` adalah tool command-line yang membaca log autentikasi dan web server, mengubahnya menjadi event terstruktur, menjalankan aturan deteksi, lalu menghasilkan laporan temuan yang bisa langsung dipakai analis SOC. Tool ini adalah versi mini dari alur kerja SIEM: **parse → normalisasi → deteksi → laporan**.

Tujuan utama project ini ada dua: menjadi alat yang benar-benar berguna untuk menganalisis log skala kecil, dan menjadi bukti kemampuan analis (pemahaman log, pola serangan, dan komunikasi temuan) di portofolio GitHub.

Selain CLI, `loglens` menyediakan **dashboard web interaktif (Streamlit)** untuk mengunggah log, menyelidiki temuan, dan menelusuri aktivitas per IP/user secara visual. Dashboard hanya lapisan tampilan: seluruh logika parsing dan deteksi tetap berada di satu paket inti yang sama dengan CLI.

## 2. Latar Belakang dan Masalah

- Log mentah berisi ribuan sampai jutaan baris, dan jejak serangan tersembunyi di antaranya.
- Format log berbeda-beda antar sistem (SSH Linux, Nginx, Windows Event Log), sehingga analisis manual lambat dan rawan terlewat.
- Analis pemula sering hafal teori serangan tetapi belum pernah melihat bagaimana serangan itu muncul di log.
- SIEM penuh (Wazuh, ELK) berat untuk disiapkan, sedangkan kebutuhan analisis cepat atas satu file log sering muncul.

## 3. Tujuan dan Non-Tujuan

### Tujuan
1. Mem-parse tiga sumber log: **Linux auth.log/secure (SSH)**, **Nginx/Apache access log**, dan **Windows Event Log (export CSV/JSON)**.
2. Menormalkan semua sumber ke satu skema event yang seragam.
3. Mendeteksi pola serangan umum lewat aturan yang **dapat dikonfigurasi** (YAML), bukan hard-coded.
4. Menghasilkan laporan temuan (Markdown, JSON, HTML) beserta grafik ringkasan.
5. Memetakan setiap aturan ke teknik **MITRE ATT&CK**.
6. Mudah dijalankan, diuji, dan dipamerkan: instalasi satu perintah, dataset contoh, README yang jelas.
7. Menyediakan **dashboard web interaktif** (Streamlit) untuk upload log, eksplorasi temuan, investigasi per entitas, dan ekspor laporan, dengan engine yang sama dengan CLI (tanpa duplikasi logika).

### Non-Tujuan (di luar scope v1)
- Bukan pengganti SIEM: tidak ada pengumpulan log real-time lintas banyak host.
- Tidak ada respons otomatis (blokir IP, isolasi host).
- Tidak ada machine learning di v1.
- Dashboard web bukan layanan produksi: tidak ada autentikasi, multi-user, penyimpanan permanen, atau deployment publik yang berisi log nyata.
- Tidak menyediakan fitur ofensif apa pun. Tool ini hanya membaca dan menganalisis log.

## 4. Target Pengguna

| Persona | Kebutuhan |
|---|---|
| **Analis SOC junior** | Memeriksa cepat apakah satu server menunjukkan tanda brute force atau login mencurigakan |
| **Sysadmin kecil/menengah** | Ringkasan keamanan mingguan dari log server tanpa memasang SIEM |
| **Recruiter / reviewer teknis** | Melihat kualitas kode, desain aturan, dokumentasi, dan cara berpikir analis |
| **Pemilik project (pelajar/pencari kerja)** | Bahan belajar dan portofolio |

## 5. User Stories

1. Sebagai analis, saya ingin menjalankan satu perintah pada file log dan langsung melihat daftar temuan berurutan berdasarkan tingkat keparahan.
2. Sebagai analis, saya ingin tahu IP mana yang melakukan brute force, berapa percobaannya, dan apakah ada yang akhirnya berhasil masuk.
3. Sebagai sysadmin, saya ingin mengatur ambang batas deteksi (misalnya 5 gagal dalam 2 menit) tanpa mengubah kode.
4. Sebagai analis, saya ingin setiap temuan memuat bukti (baris log asli) dan referensi ATT&CK agar bisa dilaporkan.
5. Sebagai analis, saya ingin laporan dalam format yang bisa dibagikan (HTML/Markdown) dan diolah mesin (JSON).
6. Sebagai kontributor, saya ingin menambah aturan baru hanya dengan menulis file YAML.
7. Sebagai reviewer, saya ingin menjalankan demo dengan dataset contoh tanpa menyiapkan data sendiri.
8. Sebagai analis, saya ingin mengunggah file log lewat browser dan melihat ringkasan serta grafik tanpa mengetik perintah CLI.
9. Sebagai analis, saya ingin mengklik sebuah IP atau user dan melihat seluruh aktivitasnya dalam satu timeline untuk keperluan investigasi.
10. Sebagai analis, saya ingin menyaring dan mengurutkan temuan (severity, aturan, IP, waktu) lalu mengunduh hasilnya sebagai laporan atau CSV.
11. Sebagai sysadmin, saya ingin mengubah ambang aturan di sidebar dan langsung melihat dampaknya pada jumlah temuan.

## 6. Ruang Lingkup Fungsional

### 6.1 Ingestion dan Parsing

| ID | Requirement | Prioritas |
|---|---|---|
| FR-01 | Parser SSH untuk `auth.log` / `secure`: `Failed password`, `Accepted password/publickey`, `Invalid user`, `Connection closed` | Must |
| FR-02 | Parser Nginx/Apache **combined log format** | Must |
| FR-03 | Parser Windows Event Log hasil export (CSV/JSON) untuk Event ID 4624, 4625, 4672, 4688 | Must |
| FR-04 | Deteksi otomatis jenis log (`--type auto`) berdasarkan sampel baris awal, dengan opsi manual `--type ssh|nginx|winevent` | Should |
| FR-05 | Baris yang gagal di-parse **tidak menghentikan proses**; dicatat dalam statistik "unparsed lines" | Must |
| FR-06 | Dukungan file `.gz` dan pembacaan streaming agar file besar tidak memenuhi memori | Should |
| FR-07 | Penanganan zona waktu dan tahun yang tidak ada di format syslog (opsi `--year`, `--tz`) | Must |

### 6.2 Normalisasi

Semua parser menghasilkan objek event dengan skema seragam:

| Field | Tipe | Keterangan |
|---|---|---|
| `timestamp` | datetime (UTC) | Waktu kejadian |
| `source_type` | enum | `ssh`, `nginx`, `winevent` |
| `host` | string | Nama host sumber log |
| `src_ip` | string/null | IP asal |
| `username` | string/null | Akun yang dipakai |
| `event_type` | enum | `auth_failure`, `auth_success`, `invalid_user`, `http_request`, `privilege_use`, `process_create` |
| `outcome` | enum | `success`, `failure`, `unknown` |
| `http_status` | int/null | Khusus web |
| `http_path` | string/null | Khusus web |
| `user_agent` | string/null | Khusus web |
| `raw` | string | Baris log asli (untuk bukti) |
| `line_no` | int | Nomor baris di file sumber |

### 6.3 Engine Deteksi

| ID | Requirement | Prioritas |
|---|---|---|
| FR-10 | Aturan didefinisikan dalam file YAML (folder `rules/`) | Must |
| FR-11 | Mendukung tipe aturan **threshold** (jumlah dalam jendela waktu, dikelompokkan per field), **sequence** (A diikuti B dalam jendela waktu), dan **distinct count** (jumlah nilai unik) | Must |
| FR-12 | Setiap aturan memuat: `id`, `title`, `severity`, `description`, `mitre`, `group_by`, `window`, parameter, `false_positives` | Must |
| FR-13 | Hasil deteksi (`Finding`) memuat: aturan, severity, entitas (IP/user), rentang waktu, jumlah event, dan **contoh bukti** (maks N baris log) | Must |
| FR-14 | Finding yang tumpang tindih untuk entitas yang sama digabung agar tidak terjadi banjir alert | Should |
| FR-15 | Allowlist (`allowlist.yaml`) berisi IP/user yang diabaikan, misalnya scanner internal | Should |
| FR-16 | Validasi skema file aturan; kesalahan ditampilkan jelas saat startup | Must |

### 6.4 Aturan Deteksi Bawaan (v1)

| ID Aturan | Nama | Logika | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| LL-001 | SSH Brute Force | ≥ 5 `auth_failure` dari 1 IP dalam 2 menit | High | T1110.001 |
| LL-002 | Login Berhasil Setelah Brute Force | ≥ 5 gagal dari 1 IP, diikuti `auth_success` dalam 10 menit | **Critical** | T1110, T1078 |
| LL-003 | Password Spraying | 1 IP mencoba ≥ 10 username berbeda dalam 5 menit | High | T1110.003 |
| LL-004 | Enumerasi User | ≥ 5 `invalid_user` dari 1 IP dalam 5 menit | Medium | T1087 |
| LL-005 | Login di Luar Jam Kerja | `auth_success` di luar jendela jam yang dikonfigurasi | Low | T1078 |
| LL-006 | Windows Brute Force | ≥ 5 event 4625 untuk 1 IP/akun dalam 2 menit | High | T1110 |
| LL-007 | Logon Remote Tidak Biasa | Event 4624 LogonType 10 dari IP yang belum pernah terlihat sebelumnya | Medium | T1021.001 |
| LL-008 | Pemindaian Web | ≥ 30 respons 404/403 dari 1 IP dalam 1 menit | Medium | T1595 |
| LL-009 | Probing Path Sensitif | Akses ke path seperti `/.env`, `/wp-login.php`, `/phpmyadmin`, `/.git/` | Medium | T1190 |
| LL-010 | Penggunaan Privilege Tinggi Mendadak | Event 4672 untuk akun yang sebelumnya tidak pernah memakainya | Medium | T1068 |

> Nilai ambang adalah default dan seluruhnya dapat diubah lewat YAML.

### 6.5 Pelaporan dan Visualisasi

| ID | Requirement | Prioritas |
|---|---|---|
| FR-20 | Laporan **Markdown** (ringkasan eksekutif, tabel temuan, detail + bukti per temuan) | Must |
| FR-21 | Laporan **JSON** untuk integrasi dengan tool lain | Must |
| FR-22 | Laporan **HTML** mandiri (satu file, bisa dibuka offline) | Should |
| FR-23 | Grafik: login gagal per jam, top 10 IP penyerang, distribusi severity, timeline temuan | Should |
| FR-24 | Statistik proses: jumlah baris dibaca, baris di-parse, baris gagal, durasi | Must |
| FR-25 | Exit code non-nol jika ada temuan ≥ severity tertentu (`--fail-on high`) agar bisa dipakai di pipeline | Could |

### 6.6 Antarmuka CLI

```bash
# Analisis dasar
loglens analyze data/sample/auth.log --type ssh --year 2026

# Beberapa file sekaligus, output ke folder
loglens analyze logs/*.log --type auto --out reports/ --format md,json,html

# Aturan dan allowlist kustom
loglens analyze auth.log --rules ./my-rules/ --allowlist allowlist.yaml

# Hanya severity tertentu ke atas
loglens analyze auth.log --min-severity high

# Validasi aturan
loglens rules validate ./rules/

# Buat data uji sintetis
loglens generate-sample --scenario brute-force --out data/sample/

# Jalankan dashboard web (lokal)
loglens dashboard --port 8501
```

### 6.7 Dashboard Web (Streamlit)

**Prinsip desain**
- Dashboard adalah **lapisan tampilan** di atas fungsi `analyze()` yang sama dengan CLI. Tidak boleh ada logika deteksi di folder `dashboard/`.
- Dashboard bersifat **opsional**: diinstal lewat `pip install "loglens[dashboard]"`, sehingga CLI tetap ringan.
- Berjalan **lokal** secara default. Log diproses di memori dan tidak disimpan ke disk.

**Halaman**

| Halaman | Isi |
|---|---|
| **Upload & Konfigurasi** (sidebar) | Upload file, pilih tipe log, tahun/zona waktu, aturan aktif, ambang batas, allowlist, atau tombol "Pakai dataset contoh" |
| **Overview** | Kartu KPI (total event, baris gagal parse, temuan per severity), grafik login gagal per jam, top 10 IP, distribusi severity |
| **Temuan** | Tabel yang bisa difilter dan diurutkan; klik baris untuk melihat detail: bukti log, referensi MITRE, kemungkinan false positive, saran respons |
| **Investigasi** | Pilih IP atau user, lalu lihat first/last seen, jumlah sukses vs gagal, semua event dalam timeline, dan temuan terkait |
| **Timeline** | Grafik interaktif (zoom, hover) berisi temuan dan lonjakan aktivitas sepanjang waktu |
| **Ekspor** | Unduh laporan Markdown/JSON/HTML dan CSV temuan |

**Requirement**

| ID | Requirement | Prioritas |
|---|---|---|
| FR-30 | Perintah `loglens dashboard` meluncurkan aplikasi Streamlit | Must |
| FR-31 | Upload satu atau banyak file log (`.log`, `.gz`, `.csv`, `.json`) dengan pilihan tipe manual atau auto-detect | Must |
| FR-32 | Tombol "Pakai dataset contoh" dengan pilihan skenario sintetis (normal, brute-force, compromise, spraying, web-scan) | Must |
| FR-33 | Sidebar untuk mengaktifkan/menonaktifkan aturan dan mengubah ambang serta jendela waktu, hasil diperbarui setelah tombol "Analisis ulang" | Should |
| FR-34 | Halaman Overview menampilkan KPI dan minimal 3 grafik (gagal per jam, top IP, distribusi severity) | Must |
| FR-35 | Halaman Temuan: filter berdasarkan severity, aturan, entitas, rentang waktu; sort kolom; panel detail dengan bukti | Must |
| FR-36 | Halaman Investigasi: ringkasan entitas dan timeline seluruh event miliknya | Should |
| FR-37 | Halaman Timeline interaktif memakai Plotly | Should |
| FR-38 | Tombol unduh laporan (MD/JSON/HTML) dan CSV temuan, hasilnya identik dengan keluaran CLI | Must |
| FR-39 | Dashboard memanggil `loglens.pipeline.analyze()`; tidak menduplikasi parser atau aturan | Must |
| FR-40 | Cache hasil parsing dan analisis dengan `st.cache_data` berdasarkan hash file + konfigurasi | Should |
| FR-41 | Batas ukuran upload default 200 MB dengan pesan yang jelas bila terlampaui | Should |
| FR-42 | Indikator progres saat parsing file besar | Should |
| FR-43 | Event explorer: cari teks/regex pada event mentah dengan paginasi | Could |
| FR-44 | Heatmap aktivitas login (jam x hari) | Could |

**Sketsa tata letak (Overview)**

```
┌────────────┬───────────────────────────────────────────────────┐
│ SIDEBAR    │  loglens — Overview                               │
│            │  ┌─────────┬─────────┬─────────┬─────────┐        │
│ [Upload]   │  │ Events  │ Temuan  │ Critical│ Unparsed│        │
│ [Dataset   │  │ 48.176  │   4     │   1     │   34    │        │
│  contoh]   │  └─────────┴─────────┴─────────┴─────────┘        │
│            │  Login gagal per jam        Top 10 IP penyerang   │
│ Tipe: auto │  ▁▂▅█▆▃▂▁                   ▇▇▇▆▅▃▂▂▁▁           │
│ Aturan ☑   │                                                   │
│ Ambang: 5  │  Distribusi severity        Temuan terbaru        │
│ Window: 2m │  ◔ High  ◑ Medium           [CRITICAL] LL-002 ... │
│ [Analisis] │                             [HIGH] LL-001 ...     │
└────────────┴───────────────────────────────────────────────────┘
```

## 7. Requirement Non-Fungsional

| Kategori | Requirement |
|---|---|
| **Performa** | Memproses ≥ 100.000 baris log dalam < 10 detik pada laptop biasa; memori stabil berkat pembacaan streaming |
| **Akurasi** | Pada dataset uji, ≥ 95% serangan tersimulasi terdeteksi dan false positive < 5% pada log normal |
| **Keandalan** | Input rusak atau format tak dikenal tidak membuat tool crash |
| **Keamanan** | Hanya membaca file; tidak mengeksekusi isi log; output HTML meng-escape seluruh data dari log (mencegah XSS lewat baris log berbahaya) |
| **Privasi** | Repo tidak memuat log asli. Dataset contoh sepenuhnya sintetis dan memakai rentang IP dokumentasi (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) |
| **Portabilitas** | Linux, macOS, Windows; Python 3.11+ |
| **Maintainability** | Cakupan test ≥ 80%, type hints, linting (`ruff`), format (`black`) |
| **Dokumentasi** | README, penjelasan tiap aturan, panduan menulis aturan, diagram arsitektur |
| **Performa dashboard** | Halaman terbuka < 3 detik setelah analisis selesai; interaksi filter/sort < 1 detik berkat cache; tabel besar memakai paginasi |
| **Keamanan dashboard** | Log hanya diproses di memori, tidak ditulis ke disk; semua data dari log di-escape saat ditampilkan; default bind ke `127.0.0.1` |
| **Kompatibilitas dashboard** | Browser modern (Chrome, Firefox, Edge, Safari); layout nyaman di layar laptop 1366 px |

## 8. Arsitektur

```
        ┌──────────┐   ┌────────────┐   ┌───────────┐   ┌──────────┐
 Log →  │ Reader   │ → │  Parser    │ → │ Normalizer│ → │  Engine  │
 files  │ (stream, │   │ ssh/nginx/ │   │ (Event    │   │ (rules   │
        │  .gz)    │   │ winevent   │   │  schema)  │   │  YAML)   │
        └──────────┘   └────────────┘   └───────────┘   └────┬─────┘
                                                              │ Findings
                                              ┌───────────────┼───────────────┐
                                              ▼               ▼               ▼
                                          Markdown          JSON            HTML
                                          report            report       + charts
```

### Lapisan Dashboard

CLI dan dashboard memakai satu pintu masuk yang sama, sehingga hasilnya selalu konsisten.

```
   ┌──────────────┐          ┌─────────────────────────┐
   │  CLI (typer) │ ───────▶ │                         │
   └──────────────┘          │  loglens.pipeline       │ ──▶ Findings + Events
   ┌──────────────┐          │  analyze(files, config) │       │
   │  Dashboard   │ ───────▶ │  (parse → deteksi)      │       ▼
   │  (Streamlit) │ ◀─────── │                         │   Reporting
   └──────────────┘  hasil   └─────────────────────────┘ (MD/JSON/HTML)
```

### Struktur Folder

```
loglens/
├── README.md
├── PRD.md
├── pyproject.toml
├── LICENSE
├── src/loglens/
│   ├── cli.py
│   ├── models.py          # Event, Finding
│   ├── readers.py         # streaming, gzip
│   ├── parsers/
│   │   ├── ssh.py
│   │   ├── nginx.py
│   │   └── winevent.py
│   ├── engine/
│   │   ├── loader.py      # muat + validasi YAML
│   │   ├── threshold.py
│   │   ├── sequence.py
│   │   └── distinct.py
│   ├── reporting/
│   │   ├── markdown.py
│   │   ├── json_out.py
│   │   ├── html.py
│   │   └── charts.py
│   ├── sample_gen.py      # generator data sintetis
│   ├── pipeline.py        # analyze(): dipakai CLI dan dashboard
│   └── dashboard/
│       ├── app.py         # entry point Streamlit (upload + sidebar)
│       ├── pages/
│       │   ├── 1_Overview.py
│       │   ├── 2_Temuan.py
│       │   ├── 3_Investigasi.py
│       │   ├── 4_Timeline.py
│       │   └── 5_Ekspor.py
│       └── components.py  # grafik dan tabel reusable
├── rules/
│   ├── ssh_bruteforce.yaml
│   ├── ssh_success_after_failures.yaml
│   └── ...
├── data/sample/           # log sintetis
├── tests/
│   ├── test_parsers.py
│   ├── test_engine.py
│   ├── test_reports.py
│   └── test_dashboard.py
├── docs/
│   ├── architecture.md
│   ├── writing-rules.md
│   └── rules-catalog.md
└── .github/workflows/ci.yml
```

### Contoh Format Aturan (YAML)

```yaml
id: LL-001
title: SSH Brute Force
severity: high
description: Banyak login SSH gagal dari satu IP dalam waktu singkat.
mitre: [T1110.001]
type: threshold
filter:
  source_type: ssh
  event_type: auth_failure
group_by: src_ip
window: 2m
threshold: 5
false_positives:
  - Pengguna lupa password berulang kali dari satu IP kantor (NAT)
  - Skrip otomatisasi dengan kredensial kedaluwarsa
```

### Alur Logika Deteksi Threshold

1. Saring event sesuai `filter`.
2. Kelompokkan berdasarkan `group_by` (misalnya `src_ip`).
3. Geser jendela waktu (`window`) di atas event yang terurut; bila jumlah event ≥ `threshold`, buat Finding.
4. Gabungkan jendela yang berurutan untuk entitas yang sama menjadi satu Finding.
5. Lampirkan contoh bukti dan metadata ATT&CK.

## 9. Tech Stack

| Kebutuhan | Pilihan |
|---|---|
| Bahasa | Python 3.11+ |
| Pengolahan data | `pandas` (opsional untuk agregasi), struktur bawaan untuk streaming |
| CLI | `typer` atau `argparse` |
| Konfigurasi | `PyYAML` + validasi dengan `pydantic` |
| Grafik | `matplotlib` |
| Template HTML | `jinja2` (autoescape aktif) |
| Dashboard web | `streamlit` (multipage app) |
| Grafik interaktif | `plotly` (dipakai dashboard; `matplotlib` tetap untuk laporan statis) |
| Distribusi | Dependensi dashboard sebagai *extra* opsional: `pip install "loglens[dashboard]"` |
| Test | `pytest`, `pytest-cov` |
| Kualitas kode | `ruff`, `black`, `mypy` |
| CI | GitHub Actions (test + lint + CodeQL + Dependabot) |

## 10. Strategi Pengujian

| Level | Cakupan |
|---|---|
| **Unit** | Tiap parser dengan baris valid, rusak, dan kasus tepi (tahun hilang, IPv6, username berspasi) |
| **Engine** | Tiap aturan diuji dengan data yang *harus* memicu dan data yang *tidak boleh* memicu (batas ambang n-1 vs n) |
| **Integrasi** | Log sintetis end-to-end menghasilkan laporan sesuai ekspektasi (golden file) |
| **Keamanan** | Baris log berisi `<script>` tidak mengeksekusi apa pun di laporan HTML |
| **Performa** | Benchmark 100k+ baris |
| **Dashboard** | `streamlit.testing.v1.AppTest` untuk memastikan tiap halaman render tanpa error pada dataset contoh; test bahwa hasil dashboard identik dengan keluaran CLI; test escape data berbahaya di tabel temuan |

### Dataset Uji Sintetis
Dibuat oleh `loglens generate-sample` dengan skenario:
- `normal`: aktivitas login wajar (basis false positive)
- `brute-force`: banyak gagal dari satu IP
- `compromise`: brute force lalu berhasil login
- `spraying`: satu IP, banyak username
- `web-scan`: banjir 404 dan probing path sensitif

## 11. Metrik Keberhasilan

| Metrik | Target |
|---|---|
| Aturan bawaan berfungsi | ≥ 10 aturan, semuanya dengan test |
| Cakupan test | ≥ 80% |
| Recall pada dataset sintetis | ≥ 95% |
| False positive pada skenario `normal` | < 5% |
| Waktu proses 100k baris | < 10 detik |
| Kesiapan portofolio | README + demo GIF + laporan contoh + CI hijau |
| Kemudahan | Dari `git clone` sampai laporan pertama < 5 menit |
| Dashboard siap demo | Berjalan dengan satu perintah (`loglens dashboard`), 5 halaman berfungsi, dan tersedia demo GIF di README |
| Konsistensi | Hasil temuan dashboard 100% sama dengan CLI pada dataset yang sama |

## 12. Milestone

| Fase | Durasi | Deliverable |
|---|---|---|
| **M1: Fondasi** | Minggu 1 | Skema event, parser SSH, generator data sintetis, test parser |
| **M2: Engine** | Minggu 2 | Loader YAML, aturan threshold, LL-001 s.d. LL-004, laporan Markdown dan JSON |
| **M3: Perluasan** | Minggu 3 | Parser Nginx dan Windows, aturan sequence dan distinct, LL-005 s.d. LL-010 |
| **M4: Pelaporan** | Minggu 4 | Laporan HTML, grafik, allowlist, penggabungan temuan, refactor ke `pipeline.analyze()` |
| **M5: Dashboard** | Minggu 5 sampai 6 | Kerangka Streamlit, upload + dataset contoh, halaman Overview dan Temuan, lalu Investigasi, Timeline, Ekspor, caching |
| **M6: Poles** | Minggu 7 | Test dashboard, CI, dokumentasi, demo GIF, rilis v1.0, tulis artikel/writeup |

> Dashboard baru dikerjakan setelah CLI (M1 sampai M4) stabil. Engine tidak diubah demi dashboard, dashboard menyesuaikan dengan `pipeline.analyze()`.

## 13. Risiko dan Mitigasi

| Risiko | Dampak | Mitigasi |
|---|---|---|
| Format log bervariasi antar distro/versi | Parser gagal | Parser toleran, hitung baris gagal parse, sediakan sampel beragam di test |
| Terlalu banyak false positive | Laporan tidak dipercaya | Allowlist, ambang configurable, dokumentasi `false_positives` per aturan |
| Log besar memenuhi memori | Tool lambat/crash | Pembacaan streaming dan pemrosesan bertahap |
| Waktu syslog tanpa tahun/zona | Timeline salah | Opsi `--year` dan `--tz`, dokumentasikan asumsi |
| Log berisi input berbahaya (injeksi) | XSS di laporan HTML | Autoescape Jinja2 dan test khusus |
| Scope creep | Project tak selesai | Pegang daftar non-tujuan; fitur tambahan masuk backlog v2 |
| Logika deteksi terduplikasi di dashboard | Hasil CLI dan dashboard berbeda | Satu fungsi `analyze()`; test kesetaraan CLI vs dashboard |
| Streamlit menjalankan ulang skrip tiap interaksi | Dashboard lambat | `st.cache_data`, tombol "Analisis ulang" eksplisit, paginasi tabel |
| Pengguna mengunggah log sensitif ke dashboard yang dihosting publik | Kebocoran data | Default lokal (`127.0.0.1`), proses di memori, peringatan di UI, demo publik hanya memakai data sintetis |
| File upload sangat besar | Memori habis | Batas ukuran upload, pembacaan streaming, pesan galat jelas |
| Dependensi dashboard membebani instalasi CLI | Instalasi berat | Dependensi dashboard sebagai extra opsional |

## 14. Pertimbangan Etika dan Hukum

- Tool bersifat **defensif dan read-only**: hanya menganalisis log yang dimiliki atau diizinkan untuk diperiksa.
- Log dapat berisi data pribadi (IP, username). Jangan publikasikan log asli di repo; gunakan data sintetis atau data yang sudah dianonimkan.
- README wajib memuat catatan penggunaan yang bertanggung jawab.
- Dashboard menampilkan peringatan: jangan mengunggah log berisi data sensitif ke instansi yang dapat diakses publik.
- Instansi demo yang dihosting (bila ada) hanya boleh memuat **dataset sintetis**.

## 15. Backlog v2 (di luar scope v1)

- Mode *follow* untuk memantau log secara real-time (`tail -f`).
- Pengayaan IP: geolokasi dan reputasi (AbuseIPDB / VirusTotal / feed dari project Threat Intel).
- Ekspor aturan ke format **Sigma** dan pengiriman temuan ke Wazuh/ELK.
- Deteksi anomali statistik (baseline per user/IP).
- Dashboard v2: auto-refresh dari log yang sedang di-*follow*, autentikasi, riwayat analisis (SQLite), dan perbandingan antar periode.
- Parser tambahan: Apache error log, firewall (iptables/UFW), Windows Sysmon.
- Integrasi dengan project Honeypot untuk analisis serangan nyata.

## 16. Pertanyaan Terbuka

1. ~~Apakah laporan HTML perlu interaktif?~~ **Diputuskan:** laporan HTML tetap statis; interaktivitas disediakan oleh dashboard Streamlit.
2. Format Windows Event Log mana yang diprioritaskan: export CSV dari Event Viewer atau JSON dari `Get-WinEvent`?
3. Apakah ingin menambah dukungan Docker image untuk memudahkan demo?
4. Lisensi repo: MIT atau Apache-2.0?
5. Apakah dashboard demo akan dihosting publik (misalnya Streamlit Community Cloud) dengan dataset sintetis saja, atau cukup demo GIF di README?
6. Perlu dukungan tema gelap/terang khusus, atau cukup tema bawaan Streamlit?

---

## Lampiran A: Contoh Ringkasan Laporan (Target Output)

```
LOGLENS REPORT
File          : data/sample/auth.log (ssh)
Baris dibaca  : 48.210 | Berhasil di-parse: 48.176 | Gagal: 34
Rentang waktu : 2026-12-01 00:00 → 2026-12-07 23:59 (UTC)

TEMUAN: 4  (Critical: 1, High: 2, Medium: 1)

[CRITICAL] LL-002 Login Berhasil Setelah Brute Force
  Entitas : 203.0.113.45 → user "admin"
  Waktu   : 2026-12-03 02:14:07 → 02:21:50
  Detail  : 212 percobaan gagal, lalu 1 login sukses (02:21:50)
  MITRE   : T1110, T1078
  Saran   : Reset kredensial "admin", periksa aktivitas pasca-login, blokir IP

[HIGH] LL-001 SSH Brute Force
  Entitas : 198.51.100.23  |  Event: 340  |  Puncak: 52 gagal/menit
  ...
```

## Lampiran B: Referensi

- MITRE ATT&CK: https://attack.mitre.org
- Windows Security Event IDs: 4624 (logon sukses), 4625 (logon gagal), 4672 (special privileges), 4688 (process creation)
- NIST SP 800-92: *Guide to Computer Security Log Management*
- Sigma rules (acuan format aturan): https://github.com/SigmaHQ/sigma
- Streamlit documentation: https://docs.streamlit.io
- Plotly Python: https://plotly.com/python/

## Lampiran C: Riwayat Revisi

| Versi | Perubahan |
|---|---|
| 1.0 | Draft awal: CLI, parser, engine deteksi, pelaporan statis |
| 1.1 | Menambah modul dashboard web (Streamlit): tujuan, user stories, FR-30 s.d. FR-44, arsitektur `pipeline.analyze()`, struktur folder, tech stack, pengujian, milestone M5 (Dashboard) dan M6 (Poles), risiko, dan pertimbangan privasi |
