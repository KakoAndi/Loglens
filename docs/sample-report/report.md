# Laporan loglens

Dibuat: 2026-12-22 13:39:28 | Zona waktu: UTC | loglens 1.0.0

## Ringkasan eksekutif

Ditemukan 3 temuan (1 critical, 1 high, 1 low) dari 295 event antara 2026-11-30 08:07:05 dan 2026-12-04 17:37:44 (UTC). Prioritas utama: LL-002 Login Berhasil Setelah Brute Force pada 203.0.113.45. Langkah pertama yang disarankan: Reset kredensial akun yang berhasil masuk.

## Statistik proses

| File | Tipe | Dibaca | Di-parse | Diabaikan | Gagal |
|---|---|---:|---:|---:|---:|
| compromise-auth.log | ssh | 449 | 295 | 152 | 2 |

Total event: 295 (di-allowlist: 0). Durasi analisis: 0.032 detik.

"Diabaikan" berarti baris dikenali tetapi tidak relevan (mis. cron). "Gagal" berarti formatnya tidak dikenali.

## Temuan

| # | Severity | Aturan | Entitas | Mulai | Selesai | Event |
|---:|---|---|---|---|---|---:|
| 1 | CRITICAL | LL-002 Login Berhasil Setelah Brute Force | 203.0.113.45 | 2026-12-03 02:14:08 | 2026-12-03 02:19:38 | 213 |
| 2 | HIGH | LL-001 SSH Brute Force | 203.0.113.45 | 2026-12-03 02:14:08 | 2026-12-03 02:19:34 | 212 |
| 3 | LOW | LL-005 Login di Luar Jam Kerja | admin | 2026-12-03 02:19:38 | 2026-12-03 02:19:38 | 1 |

## Detail temuan

### 1. [CRITICAL] LL-002 Login Berhasil Setelah Brute Force

Satu IP gagal login berkali-kali lalu berhasil. Kemungkinan akun sudah dibobol.

- **Entitas:** 203.0.113.45
- **Akun:** admin
- **Waktu:** 2026-12-03 02:14:08 → 2026-12-03 02:19:38
- **Detail:** 212 percobaan gagal, lalu 1 login sukses (dalam 10 menit) sebagai admin
- **MITRE ATT&CK:** [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/)

**Bukti**

```text
compromise-auth.log:139  Dec  3 02:14:08 web01 sshd[9048]: Failed password for admin from 203.0.113.45 port 30000 ssh2
compromise-auth.log:140  Dec  3 02:14:09 web01 sshd[9049]: Failed password for root from 203.0.113.45 port 30001 ssh2
compromise-auth.log:141  Dec  3 02:14:11 web01 sshd[9051]: Failed password for root from 203.0.113.45 port 30002 ssh2
compromise-auth.log:361  Dec  3 02:19:34 web01 sshd[9374]: Failed password for root from 203.0.113.45 port 30211 ssh2
compromise-auth.log:362  Dec  3 02:19:38 web01 sshd[9378]: Accepted password for admin from 203.0.113.45 port 31999 ssh2
```

**Kemungkinan false positive**

- Pengguna sah yang salah ketik password beberapa kali sebelum berhasil
- IP NAT bersama, di mana kegagalan dan keberhasilan berasal dari orang berbeda

**Saran respons**

- Reset kredensial akun yang berhasil masuk
- Periksa aktivitas setelah login (proses, cron, kunci SSH baru, user baru)
- Blokir IP sumber dan putus sesi yang masih aktif

### 2. [HIGH] LL-001 SSH Brute Force

Banyak login SSH gagal dari satu IP dalam waktu singkat.

- **Entitas:** 203.0.113.45
- **Akun:** admin, root
- **Waktu:** 2026-12-03 02:14:08 → 2026-12-03 02:19:34
- **Detail:** 212 event (ambang: 5 dalam 2 menit), puncak 47 per menit
- **MITRE ATT&CK:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/)

**Bukti**

```text
compromise-auth.log:139  Dec  3 02:14:08 web01 sshd[9048]: Failed password for admin from 203.0.113.45 port 30000 ssh2
compromise-auth.log:140  Dec  3 02:14:09 web01 sshd[9049]: Failed password for root from 203.0.113.45 port 30001 ssh2
compromise-auth.log:141  Dec  3 02:14:11 web01 sshd[9051]: Failed password for root from 203.0.113.45 port 30002 ssh2
compromise-auth.log:360  Dec  3 02:19:31 web01 sshd[9371]: Failed password for admin from 203.0.113.45 port 30210 ssh2
compromise-auth.log:361  Dec  3 02:19:34 web01 sshd[9374]: Failed password for root from 203.0.113.45 port 30211 ssh2
```

**Kemungkinan false positive**

- Pengguna lupa password berulang kali dari satu IP kantor (NAT)
- Skrip otomatisasi dengan kredensial kedaluwarsa

**Saran respons**

- Blokir IP di firewall atau pasang fail2ban
- Matikan login password SSH, gunakan kunci publik
- Periksa apakah IP yang sama pernah berhasil login (lihat LL-002)

### 3. [LOW] LL-005 Login di Luar Jam Kerja

Login berhasil di luar jam kerja yang dikonfigurasi.

- **Entitas:** admin
- **Akun:** admin
- **Waktu:** 2026-12-03 02:19:38 → 2026-12-03 02:19:38
- **Detail:** 1 login di luar jam 07:00-19:00, pertama pada 2026-12-03 02:19 (UTC) dari 203.0.113.45
- **MITRE ATT&CK:** [T1078](https://attack.mitre.org/techniques/T1078/)

**Bukti**

```text
compromise-auth.log:362  Dec  3 02:19:38 web01 sshd[9378]: Accepted password for admin from 203.0.113.45 port 31999 ssh2
```

**Kemungkinan false positive**

- Lembur, shift malam, atau maintenance terjadwal
- Tim di zona waktu lain

**Saran respons**

- Konfirmasi ke pemilik akun apakah login tersebut memang dilakukan
