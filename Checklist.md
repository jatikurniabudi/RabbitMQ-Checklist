# Security Checklist RabbitMQ

## 1. Autentikasi & Manajemen User

- [ ] **Hapus/disable akun `guest`** default, atau minimal batasi hanya bisa login dari `localhost` (perilaku default RabbitMQ sejak versi tertentu sudah membatasi guest ke localhost — tetap verifikasi).
- [ ] Buat user administratif dengan nama unik, jangan gunakan `admin`/`guest`.
- [ ] Terapkan kebijakan password yang kuat (panjang minimum, kompleksitas) jika menggunakan internal database RabbitMQ.
- [ ] Gunakan backend autentikasi eksternal bila memungkinkan: LDAP, OAuth2/OIDC (via `rabbitmq_auth_backend_oauth2`), atau x509 certificate-based auth.
- [ ] Rotasi credential secara berkala, terutama untuk service account.
- [ ] Nonaktifkan/limit akses `management` UI untuk user yang hanya butuh akses AMQP (principle of least privilege).
- [ ] Audit daftar user secara periodik, hapus user yang tidak terpakai.

## 2. Otorisasi (Permissions & Access Control)

- [ ] Terapkan **least privilege**: berikan permission `configure`, `write`, `read` secara spesifik per vhost/resource, jangan gunakan `.*` secara sembarangan.
- [ ] Gunakan **virtual host (vhost)** untuk memisahkan aplikasi/tenant yang berbeda.
- [ ] Manfaatkan **tags** (`administrator`, `monitoring`, `management`, `policymaker`) sesuai kebutuhan role, jangan berikan `administrator` ke semua user.
- [ ] Terapkan **topic permissions** untuk exchange bertipe topic jika perlu kontrol routing key granular.
- [ ] Review permission matrix (`rabbitmqctl list_permissions`) secara rutin.

## 3. Enkripsi & TLS

- [ ] Aktifkan **TLS untuk AMQP** (port 5671) dan disable port plaintext (5672) jika tidak dibutuhkan, atau batasi aksesnya via firewall.
- [ ] Aktifkan **TLS untuk management UI/HTTP API** (port 15672 → gunakan HTTPS).
- [ ] Aktifkan TLS untuk **inter-node communication** dan **CLI tools** pada cluster.
- [ ] Gunakan sertifikat dari CA terpercaya (internal PKI atau publik), hindari self-signed di production tanpa pinning yang jelas.
- [ ] Nonaktifkan protokol/cipher lemah (SSLv3, TLS 1.0/1.1); minimal gunakan TLS 1.2, idealnya TLS 1.3.
- [ ] Verifikasi certificate expiration dan buat proses rotasi otomatis.
- [ ] Jika menggunakan **mutual TLS (mTLS)**, pastikan validasi client certificate berjalan dengan benar (`verify_peer` + `fail_if_no_peer_cert`).

## 4. Erlang Cookie & Clustering

- [ ] Pastikan **Erlang cookie** (`.erlang.cookie`) unik, acak, dan tidak default, serta permission file dibatasi (misal `600`, owner rabbitmq).
- [ ] Erlang cookie harus identik di semua node cluster, tapi **jangan pernah** commit ke repo/kode sumber.
- [ ] Batasi port distribusi Erlang (biasanya 25672 dan range dinamis EPMD 35672-35682) hanya bisa diakses antar-node cluster, bukan dari luar.
- [ ] Pertimbangkan mengunci range port Erlang distribution agar mudah difilter firewall.

## 5. Network Security & Firewall

- [ ] Batasi akses ke port RabbitMQ hanya dari IP/subnet yang memang membutuhkan (5672/5671 untuk klien, 15672 untuk admin, 25672 untuk cluster, 4369 untuk EPMD).
- [ ] Tempatkan RabbitMQ di **private subnet**, tidak expose langsung ke internet.
- [ ] Gunakan VPN/bastion host untuk akses administratif dari luar network.
- [ ] Jika perlu expose ke publik (misal untuk klien eksternal), letakkan di belakang load balancer/reverse proxy dengan TLS termination dan rate limiting.
- [ ] Segmentasi network antara broker dan aplikasi yang tidak terkait.

## 6. Management Plugin & UI

- [ ] Nonaktifkan plugin yang tidak digunakan (`rabbitmq-plugins list`), termasuk `rabbitmq_management` jika tidak diperlukan di semua node.
- [ ] Batasi akses management UI hanya dari jaringan internal/VPN.
- [ ] Aktifkan **HTTPS** untuk management UI, jangan biarkan berjalan di HTTP plaintext.
- [ ] Set **session timeout** dan pertimbangkan integrasi SSO/OAuth2 untuk login UI.
- [ ] Hindari sharing kredensial management UI antar tim; buat user terpisah per individu jika memungkinkan.

## 7. Logging, Monitoring & Auditing

- [ ] Aktifkan logging koneksi, autentikasi gagal, dan perubahan konfigurasi.
- [ ] Kirim log ke sistem SIEM/log terpusat (ELK, Splunk, dsb) untuk retensi dan analisis.
- [ ] Monitor metrik penting: jumlah koneksi, channel, queue depth, memory/disk alarm, file descriptor usage.
- [ ] Setup **alerting** untuk kondisi abnormal: lonjakan koneksi gagal, memory/disk alarm terpicu, node down.
- [ ] Integrasikan dengan Prometheus/Grafana via plugin `rabbitmq_prometheus` untuk observability.
- [ ] Audit log akses (siapa membuat/menghapus queue, exchange, user, permission).

## 8. Hardening Konfigurasi

- [ ] Set **resource limits**: `vm_memory_high_watermark`, `disk_free_limit` agar broker tidak crash akibat resource exhaustion.
- [ ] Batasi **max connections** dan **max channels per connection** untuk mencegah abuse/DoS.
- [ ] Terapkan **queue/message TTL** dan **max-length** policy untuk mencegah queue tumbuh tak terkendali.
- [ ] Gunakan **Dead Letter Exchange (DLX)** untuk menangani pesan gagal proses dengan aman.
- [ ] Nonaktifkan fitur yang tidak digunakan (misal STOMP/MQTT plugin bila tidak dipakai) untuk mengurangi attack surface.
- [ ] Jalankan RabbitMQ dengan user non-root, jangan sebagai root.

## 9. Patch Management & Versi

- [ ] Selalu gunakan versi **stable terbaru** RabbitMQ dan Erlang/OTP yang didukung (RabbitMQ menerbitkan matrix kompatibilitas versi Erlang).
- [ ] Subscribe ke security advisory RabbitMQ dan Erlang untuk mendapat notifikasi CVE.
- [ ] Lakukan patching berkala sesuai jadwal maintenance window, uji dulu di staging.
- [ ] Hapus dependency/plugin lama yang sudah deprecated.

## 10. High Availability & Disaster Recovery

- [ ] Gunakan **quorum queues** (bukan classic mirrored queues yang sudah deprecated) untuk replikasi data yang aman dan konsisten.
- [ ] Pastikan backup konfigurasi (`definitions export`) dilakukan secara rutin dan disimpan di tempat aman.
- [ ] Uji proses **failover** dan **recovery** cluster secara periodik.
- [ ] Pisahkan node cluster secara fisik/availability zone untuk resiliensi.

## 11. Compliance & Governance

- [ ] Dokumentasikan kebijakan akses (siapa boleh akses apa) dan review berkala (misal setiap kuartal).
- [ ] Sesuaikan dengan standar yang relevan bila diperlukan (misal **CIS Benchmark**, ISO 27001, atau kebijakan internal perusahaan).
- [ ] Pastikan data sensitif dalam pesan **dienkripsi di level aplikasi** jika data tersebut butuh kerahasiaan tambahan (RabbitMQ TLS hanya melindungi data in-transit, bukan payload itu sendiri saat disimpan di disk kecuali disk-level encryption diaktifkan).
- [ ] Terapkan **data retention policy** untuk message store dan log.

---

### Referensi tambahan
- Dokumentasi resmi keamanan RabbitMQ: https://www.rabbitmq.com/docs/production-checklist
- Access control: https://www.rabbitmq.com/docs/access-control
- TLS support: https://www.rabbitmq.com/docs/ssl
