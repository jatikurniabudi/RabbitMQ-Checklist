# RabbitMQ Security Audit Tool

Script Python untuk mengecek konfigurasi RabbitMQ terhadap checklist keamanan
(`checklist-keamanan-rabbitmq.md`) secara otomatis, menggunakan **RabbitMQ
Management HTTP API**.

## Cara Kerja

Tool ini memanggil endpoint Management API (`/api/users`, `/api/permissions`,
`/api/vhosts`, `/api/nodes`, `/api/overview`, `/api/queues`, dst.) lalu
mencocokkan hasilnya dengan aturan-aturan pada checklist. Setiap item diberi
status:

| Status  | Arti |
|---------|------|
| `PASS`    | Konfigurasi sudah sesuai rekomendasi |
| `WARN`    | Berpotensi risiko, perlu ditinjau |
| `FAIL`    | Tidak sesuai rekomendasi keamanan, prioritas perbaikan |
| `MANUAL`  | Tidak bisa diverifikasi lewat API (butuh akses shell/infrastruktur), perlu dicek manual |
| `ERROR`   | Tool gagal mengambil data (koneksi/kredensial bermasalah) |

## Instalasi

```bash
pip install -r requirements.txt --break-system-packages

python3 -m venv myenv
source myenv/bin/activate
```

## Persiapan di Sisi RabbitMQ

1. Pastikan plugin management aktif:
   ```bash
   rabbitmq-plugins enable rabbitmq_management
   ```
2. Buat user khusus untuk audit dengan akses **read-only** (tag `monitoring`
   sudah cukup untuk sebagian besar check; beberapa endpoint seperti
   `/permissions` butuh tag `administrator`):
   ```bash
   rabbitmqctl add_user audit_readonly '<password-kuat>'
   rabbitmqctl set_user_tags audit_readonly administrator
   rabbitmqctl set_permissions -p / audit_readonly "^$" "^$" "^$"
   ```
   > Catatan: tag `administrator` di sini hanya untuk kebutuhan *membaca*
   > metadata cluster lewat Management API, bukan berarti user ini punya
   > akses publish/consume ke semua resource (permission AMQP-nya dikosongkan).

## Pemakaian

```bash
# Audit dasar, output ke terminal
python3 rabbitmq_security_audit.py \
  --host rabbitmq.internal.local \
  --user audit_readonly \
  --password '********'

# Dengan TLS ke Management API (port 15671 kalau di-mapping, atau 15672 dgn HTTPS)
python3 rabbitmq_security_audit.py \
  --host rabbitmq.internal.local \
  --port 15672 \
  --user audit_readonly \
  --password '********' \
  --use-tls --no-verify-tls

# Simpan hasil sebagai laporan HTML untuk dibagikan ke tim
python3 rabbitmq_security_audit.py \
  --host rabbitmq.internal.local \
  --user audit_readonly --password '********' \
  --format html --output laporan_audit.html

# Simpan hasil JSON untuk diproses lebih lanjut / integrasi CI-CD
python3 rabbitmq_security_audit.py \
  --host rabbitmq.internal.local \
  --user audit_readonly --password '********' \
  --format json --output laporan_audit.json

# Mode CI/CD: exit code 1 jika ada FAIL, cocok untuk gate pipeline
python3 rabbitmq_security_audit.py \
  --host rabbitmq.internal.local \
  --user audit_readonly --password '********' \
  --fail-on-fail
```

## Item yang Dicek Otomatis (via API)

- Keberadaan akun `guest` / username generik
- Proporsi user dengan tag `administrator` (least privilege)
- Permission wildcard (`.*`) yang terlalu luas
- Pemakaian vhost untuk isolasi
- TLS pada listener AMQP (5671) dan Management (HTTPS)
- Resource alarm (memory/disk) & `disk_free_limit`
- Status node cluster (running/down)
- Tipe queue (classic mirrored vs quorum)
- Daftar plugin yang aktif (flag plugin opsional seperti MQTT/STOMP/Shovel/Federation)
- Versi RabbitMQ & Erlang (untuk dicocokkan manual dengan advisory CVE terbaru)

## Item yang Tetap Perlu Dicek Manual

Beberapa poin checklist tidak bisa diverifikasi lewat HTTP API karena
butuh akses ke shell server, firewall, atau proses organisasi:

- Permission file `.erlang.cookie` & keunikan antar node cluster
- Aturan firewall (port 4369, 25672, 35672-35682, dll)
- RabbitMQ berjalan sebagai user non-root
- Log dikirim ke SIEM/log terpusat
- Proses backup & disaster recovery
- Kepatuhan terhadap standar internal / CIS Benchmark

Tool akan tetap menampilkan item-item ini dengan status `MANUAL` beserta
instruksi command yang bisa dijalankan langsung di server untuk verifikasi.

## Menjalankan Terjadwal (Contoh Cron)

```bash
# Audit harian pukul 02:00, kirim laporan HTML, exit 1 kalau ada FAIL
0 2 * * * /usr/bin/python3 /opt/rabbitmq-audit/rabbitmq_security_audit.py \
  --host rabbitmq.internal.local --user audit_readonly --password "$AUDIT_PW" \
  --format html --output /var/www/reports/rabbitmq_audit_$(date +\%F).html \
  --fail-on-fail || mail -s "RabbitMQ Audit FAILED" secops@company.com < /dev/null
```

## Mengembangkan Tool Ini Lebih Lanjut

Struktur kode dibuat modular (`RabbitMQAuditor.check_*`) sehingga mudah
ditambah, misalnya:

- Menambahkan check yang membaca `/api/policies` untuk memverifikasi
  kebijakan TTL/max-length.
- Menambahkan mode SSH untuk memverifikasi item `MANUAL` (permission
  `.erlang.cookie`, user proses, firewall) secara otomatis pada
  environment yang memungkinkan akses shell.
- Integrasi ke Prometheus Alertmanager / Slack webhook untuk notifikasi
  otomatis saat status `FAIL` muncul.
