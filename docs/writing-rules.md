# Menulis aturan

Satu file `.yaml` di folder aturan berisi satu aturan. Kesalahan penulisan (key tidak dikenal, nilai salah, ID ganda) ditolak saat startup.

```bash
loglens rules validate --rules aturan-saya
```

## Field umum

| Field | Wajib | Keterangan |
|---|---|---|
| `id` | ya | Unik, mis. `CUSTOM-001` |
| `title`, `description` | ya | Teks yang tampil di laporan |
| `severity` | ya | `low`, `medium`, `high`, `critical` |
| `mitre` | ya | Daftar ID teknik, mis. `[T1110.001]` |
| `type` | ya | `threshold`, `distinct`, `sequence`, `match`, `first_seen` |
| `group_by` | ya | `src_ip`, `username`, `host` |
| `fallback_group_by` | tidak | Dipakai bila `group_by` kosong (bukan untuk `first_seen`) |
| `window` | ya | `30s`, `2m`, `1h`, `7d` |
| `false_positives` | ya | Minimal satu |
| `response` | tidak | Saran tindak lanjut |
| `enabled` | tidak | Default `true` |
| `evidence_limit` | tidak | 1 sampai 50, default 5 |

## Filter

Semua kondisi harus terpenuhi (AND).

```yaml
filter:
  event_type: auth_failure              # sama dengan
  http_status: [403, 404]               # salah satu dari
  username:
    not_in: [backup]                    # in / not_in
    not_regex: '\$$'                    # regex / not_regex
```

Field: `source_type`, `event_type`, `outcome`, `host`, `src_ip`, `username`, `http_status`, `http_path`, `user_agent`, `logon_type`, `process_name`.

Nilai `event_type`: `auth_failure`, `auth_success`, `invalid_user`, `http_request`, `privilege_use`, `process_create`, `connection_closed`.

## Tipe aturan

**threshold**: jumlah event mencapai ambang dalam jendela waktu.

```yaml
id: CUSTOM-001
title: Brute force login web
severity: high
description: Banyak POST /login ditolak dari satu IP.
mitre: [T1110]
type: threshold
filter:
  source_type: nginx
  http_path: {regex: '^/login'}
  http_status: [401, 403]
group_by: src_ip
window: 5m
threshold: 20
false_positives:
  - Pengguna lupa password
```

**distinct**: jumlah nilai unik mencapai ambang. Tambahkan `distinct_field` (`username`, `src_ip`, `http_path`, `host`) dan `threshold` (minimal 2).

**sequence**: kejadian A minimal N kali, lalu B, dalam `window`.

```yaml
type: sequence
group_by: src_ip
window: 10m
first:
  filter: {event_type: auth_failure}
  threshold: 5
then:
  filter: {event_type: auth_success}
```

**match**: setiap event yang cocok menjadi temuan, digabung per entitas dalam `window`. Opsional hanya di luar jam kerja:

```yaml
type: match
filter: {event_type: auth_success}
outside_hours:
  start: "07:00"
  end: "19:00"
  days: [mon, tue, wed, thu, fri]
  timezone: Asia/Jakarta        # kosong = mengikuti --tz
```

**first_seen**: nilai `group_by` yang belum muncul selama `learning_period` pertama data. Daftar `known` berisi nilai yang sudah dipercaya.

```yaml
type: first_seen
group_by: src_ip
window: 1h
learning_period: 24h
known: ["192.0.2.10"]
```

## Saran

- Uji aturan baru pada log normal Anda sebelum dipakai; hitung berapa temuan palsunya.
- Regex dijalankan pada input yang bisa dikendalikan penyerang. Hindari pola dengan pengulangan bersarang seperti `(a+)+`.
