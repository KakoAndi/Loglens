# Katalog aturan bawaan

| ID | Nama | Severity | Tipe | Pemicu default | MITRE ATT&CK |
|---|---|---|---|---|---|
| LL-001 | SSH Brute Force | high | threshold | 5 login gagal / 2 menit per IP | T1110.001 |
| LL-002 | Login Berhasil Setelah Brute Force | critical | sequence | 5 gagal lalu sukses / 10 menit per IP | T1110, T1078 |
| LL-003 | Password Spraying | high | distinct | 10 username berbeda / 5 menit per IP | T1110.003 |
| LL-004 | Enumerasi User | medium | threshold | 5 invalid user / 5 menit per IP | T1087 |
| LL-005 | Login di Luar Jam Kerja | low | match | di luar 07:00-19:00, Senin-Jumat | T1078 |
| LL-006 | Windows Brute Force | high | threshold | 5 Event 4625 / 2 menit per IP atau akun | T1110 |
| LL-007 | Logon Remote Tidak Biasa | medium | first_seen | 4624 LogonType 10 dari IP baru | T1021.001 |
| LL-008 | Pemindaian Web | medium | threshold | 30 respons 403/404 / 1 menit per IP | T1595 |
| LL-009 | Probing Path Sensitif | medium | match | `/.env`, `/.git`, `/wp-login.php`, dll. | T1190 |
| LL-010 | Penggunaan Privilege Tinggi Mendadak | medium | first_seen | 4672 untuk akun yang sebelumnya tidak pernah | T1068 |

Definisi lengkap, termasuk false positive dan saran respons, ada di folder `rules/`.

## Catatan pemetaan

Pemetaan mengikuti PRD. Dua di antaranya bisa diperdebatkan dan layak ditinjau:

- **LL-004 (T1087, Account Discovery).** Teknik ini umumnya menggambarkan enumerasi akun setelah penyerang berada di sistem. Menebak username SSH dari luar lebih dekat ke T1589 (Gather Victim Identity Information) atau bagian dari T1110.
- **LL-010 (T1068, Exploitation for Privilege Escalation).** Event 4672 hanya menunjukkan logon dengan hak istimewa, bukan eksploitasi. T1078 (Valid Accounts) atau T1098 (Account Manipulation) bisa lebih tepat.
