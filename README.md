# loglens

Log analyzer defensif untuk mendeteksi brute force dan anomali dari **SSH auth.log**, **access log Nginx/Apache**, dan **Windows Security Event Log**. Setiap temuan disertai severity, bukti baris log, pemetaan MITRE ATT&CK, kemungkinan false positive, dan saran tindak lanjut. Tersedia sebagai CLI dan dashboard web lokal.

![Demo dashboard loglens](docs/images/demo.gif)

## Fitur

- 10 aturan deteksi bawaan (LL-001 s.d. LL-010) dalam YAML, bisa diubah dan ditambah tanpa menyentuh kode
- Deteksi otomatis tipe log, mendukung file `.gz` dan banyak file sekaligus
- Laporan Markdown, JSON, HTML mandiri (bisa dibuka tanpa internet), CSV, dan grafik PNG
- Allowlist IP (termasuk CIDR) dan akun
- Dashboard: Overview, Temuan, Investigasi, Timeline, Ekspor
- Generator log sintetis untuk demo dan pengujian

## Instalasi

Butuh **Python 3.11 atau lebih baru**. Proyek ini belum dipublikasikan ke PyPI, jadi instal dari folder proyek.

```bash
cd loglens
python -m venv .venv
source .venv/bin/activate          # Linux / macOS
# .venv\Scripts\Activate.ps1       # Windows PowerShell

pip install ".[dashboard]"         # CLI + dashboard
# pip install .                    # CLI saja
```

## Mulai cepat

Folder `data/sample/` sudah berisi log sintetis.

```bash
loglens analyze data/sample/compromise-auth.log --year 2026 --out reports/
```

Cuplikan hasilnya:

```text
TEMUAN: 3  (Critical: 1, High: 1, Low: 1)

[CRITICAL] LL-002 Login Berhasil Setelah Brute Force
  Entitas : 203.0.113.45 → user "admin"
  Waktu   : 2026-12-03 02:14:08 → 2026-12-03 02:19:38
  Detail  : 212 percobaan gagal, lalu 1 login sukses (dalam 10 menit) sebagai admin
  MITRE   : T1110, T1078
```

Contoh laporan lengkap ada di [docs/sample-report/](docs/sample-report/report.md) ([Markdown](docs/sample-report/report.md), [JSON](docs/sample-report/report.json), HTML mandiri: `docs/sample-report/report.html`).

Lalu buka `reports/report.html`, atau jalankan dashboard:

```bash
loglens dashboard                  # http://127.0.0.1:8501
```

Klik **Pakai dataset contoh** di sidebar untuk mencoba tanpa file sendiri.

> **Kenapa `--year`?** Format syslog klasik (`Dec  3 02:14:08`) tidak menyimpan tahun. Tanpa `--year`, loglens menebaknya dan mencatat tebakan itu di laporan.

## Perintah

| Perintah | Fungsi |
|---|---|
| `loglens analyze FILE...` | Analisis log |
| `loglens rules validate` | Periksa sintaks dan skema aturan |
| `loglens rules list` | Daftar aturan |
| `loglens generate-sample --scenario all` | Buat log sintetis |
| `loglens dashboard --port 8501` | Jalankan dashboard |

Opsi `analyze`:

| Opsi | Keterangan | Default |
|---|---|---|
| `--type` | `auto`, `ssh`, `nginx`, `winevent` | `auto` |
| `--year` | Tahun baris pertama syslog tanpa tahun | ditebak |
| `--tz` | Zona waktu log, mis. `Asia/Jakarta` | `UTC` |
| `--dayfirst` / `--monthfirst` | Urutan tanggal CSV Windows | dideteksi |
| `--out` | Folder laporan | tidak menulis file |
| `--format` | `md,json,html,csv` | `md,json,html` |
| `--rules` | Folder aturan kustom | aturan bawaan |
| `--allowlist` | File allowlist YAML | tidak ada |
| `--min-severity` | `low`, `medium`, `high`, `critical` | `low` |
| `--fail-on` | Exit code 1 bila ada temuan setingkat ini atau lebih | tidak ada |

Exit code: `0` selesai, `1` ambang `--fail-on` terlampaui, `2` kesalahan input atau konfigurasi.

`--tz` penting: timestamp tanpa zona dianggap berada di zona ini, dan jam kerja pada LL-005 dihitung menurut zona yang sama.

### Skenario data sintetis

| Skenario | Temuan yang diharapkan |
|---|---|
| `normal` | tidak ada |
| `brute-force` | LL-001 |
| `compromise` | LL-001, LL-002, LL-005 |
| `spraying` | LL-001, LL-003, LL-004 |
| `web-scan` | LL-008, LL-009 |
| `windows-attack` | LL-002, LL-005, LL-006, LL-007, LL-010 |

Semua IP berasal dari rentang dokumentasi (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Menyiapkan log

**Linux (SSH).** Salin `/var/log/auth.log` (Debian/Ubuntu) atau `/var/log/secure` (RHEL). Pada sistem journald saja:

```bash
journalctl -t sshd -t sshd-session -o short-iso > auth.log
```

**Nginx / Apache.** Gunakan format `combined` (default) atau `common`.

**Windows.** Cara yang disarankan adalah skrip PowerShell berikut (jalankan sebagai Administrator). Hasilnya tidak bergantung pada bahasa Windows:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4672,4688} -MaxEvents 20000 |
  ForEach-Object {
    $d = @{}
    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{
      TimeCreated     = $_.TimeCreated.ToUniversalTime().ToString('o')
      EventID         = $_.Id
      Computer        = $_.MachineName
      TargetUserName  = $d.TargetUserName
      SubjectUserName = $d.SubjectUserName
      IpAddress       = $d.IpAddress
      LogonType       = $d.LogonType
      NewProcessName  = $d.NewProcessName
    }
  } | Export-Csv security.csv -NoTypeInformation -Encoding UTF8
```

CSV dari Event Viewer (*Filter Current Log* → *Save Filtered Log File As* → CSV) juga didukung, **hanya untuk Windows berbahasa Inggris**. File `.evtx` belum didukung.

Untuk CSV, angka "Baris dibaca" menghitung record, sedangkan nomor baris pada bukti menunjuk baris fisik di file.

## Allowlist

Salin [`allowlist.example.yaml`](allowlist.example.yaml), sesuaikan, lalu:

```bash
loglens analyze auth.log --allowlist allowlist.yaml
```

Event yang masuk allowlist tidak dievaluasi aturan, tetapi tetap dihitung dalam statistik. Pakai seperlunya: akun atau IP yang di-allowlist menjadi titik buta.

## Aturan kustom

```bash
cp -r rules aturan-saya
# edit, misalnya threshold pada aturan-saya/ssh_bruteforce.yaml
loglens rules validate --rules aturan-saya
loglens analyze auth.log --rules aturan-saya
```

`--rules` **menggantikan** seluruh aturan bawaan, jadi mulailah dari salinannya. Lihat [panduan menulis aturan](docs/writing-rules.md) dan [katalog aturan](docs/rules-catalog.md).

## Dashboard dan privasi

- Server hanya mendengarkan di `127.0.0.1`. Dashboard **tidak punya login**, jadi jangan diubah ke `0.0.0.0` di jaringan bersama.
- File yang diunggah diproses di memori dan tidak ditulis ke disk oleh loglens.
- **Jangan mengunggah log sensitif ke instance yang bisa diakses publik.** Log berisi IP, nama akun, dan struktur sistem Anda. Demo publik hanya boleh memakai data sintetis.
- Batas unggah 200 MB per file (500 MB setelah dekompresi). Seluruh event disimpan di memori untuk event explorer, jadi untuk file sangat besar gunakan CLI.

Isi log adalah data yang bisa dikendalikan penyerang (username, User-Agent, path). Karena itu keluaran HTML, Markdown, CSV, grafik, terminal, dan tampilan dashboard di-escape atau dinetralkan, dan parser SSH dibuat tahan terhadap pemalsuan baris lewat username.

## Akurasi dan keterbatasan

- Angka deteksi pada test (skenario sintetis menghasilkan tepat temuan yang diharapkan, skenario `normal` nol temuan) **hanya berlaku untuk data sintetis** yang dibuat bersama aturannya. Ini bukan ukuran akurasi di lingkungan nyata. Sesuaikan ambang dengan baseline sistem Anda.
- Serangan lambat (di bawah ambang per jendela waktu) atau tersebar ke banyak IP bisa lolos.
- LL-007 dan LL-010 menganggap 24 jam pertama data sebagai periode belajar. Bila data lebih pendek, aturan tidak dievaluasi dan laporan mencatatnya.
- LL-010 mengabaikan akun berakhiran `$` (akun komputer), sehingga akun tersembunyi bernama `nama$` luput dari aturan ini.
- Pesan Windows non-Inggris belum didukung (gunakan skrip PowerShell di atas).
- Baris di atas 64 KB dipotong.
- loglens menganalisis file, bukan memantau secara real-time, dan tidak memblokir apa pun. Ini bukan pengganti SIEM.

## Penggunaan bertanggung jawab

Gunakan hanya pada log sistem milik Anda sendiri atau yang Anda berwenang periksa. Log dapat berisi data pribadi: simpan, bagikan, dan hapus laporan sesuai kebijakan organisasi Anda. Temuan adalah petunjuk untuk diselidiki, bukan bukti bahwa seseorang bersalah.

## Pengembangan

```bash
pip install -e ".[dev]"
pytest --cov=loglens               # test + coverage (minimal 80%)
pytest -m performance -s           # benchmark
ruff check . && black --check . && mypy
python -m tests.update_golden      # perbarui golden file setelah perubahan yang disengaja
```

Arsitektur dijelaskan di [docs/architecture.md](docs/architecture.md). Kode dashboard berada di `src/loglens/dashboard/views/` (bukan `pages/`, karena nama itu memicu mode multipage lama Streamlit).

## Lisensi

[MIT](LICENSE)
