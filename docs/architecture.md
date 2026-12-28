# Arsitektur

```mermaid
flowchart LR
  A[File log] --> B[Reader]
  B --> C[Parser]
  C --> D[Event]
  D --> E[Engine]
  R[Aturan YAML] --> E
  W[Allowlist] --> E
  E --> F[Finding]
  F --> G[Reporting]
  F --> H[Pipeline result]
  G --> I[CLI]
  H --> J[Dashboard]
```

| Bagian | Lokasi | Tanggung jawab |
|---|---|---|
| Reader | `readers.py` | Buka file atau bytes, gzip, deteksi encoding, batasi ukuran |
| Parser | `parsers/` | Baris log menjadi `Event` dengan skema seragam, waktu UTC |
| Engine | `engine/` | Muat aturan, saring dan kelompokkan event, hasilkan `Finding` |
| Pipeline | `pipeline.py` | Satu pintu `analyze()` untuk CLI dan dashboard |
| Reporting | `reporting/` | Semua format diturunkan dari satu `build_report()` |
| Antarmuka | `cli.py`, `dashboard/` | Input dan tampilan saja, tanpa logika deteksi |

## Keputusan desain

- **Parsing streaming.** Engine hanya menyimpan event yang cocok dengan filter suatu aturan. Dashboard meminta `keep_events=True` sehingga menyimpan semua event.
- **Satu sumber kebenaran.** Dashboard memanggil `loglens.pipeline.analyze()`; test memastikan hasilnya sama dengan CLI dan dashboard tidak mengimpor parser atau engine.
- **Log dianggap input tidak tepercaya.** Regex SSH dijangkarkan ke akhir baris, karakter kontrol dibuat terlihat, dan setiap format keluaran punya escaping sendiri.

## Menambah format log baru

1. Buat parser turunan `BaseParser` di `parsers/` yang menghasilkan `ParsedRecord`.
2. Daftarkan di `parsers/__init__.py` (`build_parser` dan `detect_log_type`).
3. Tambahkan nilai baru pada `SourceType` di `models.py`.
4. Tambahkan test di `tests/test_parsers.py`.
