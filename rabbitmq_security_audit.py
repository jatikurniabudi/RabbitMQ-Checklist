#!/usr/bin/env python3
"""
RabbitMQ Security Audit Tool
=============================
Mengecek konfigurasi RabbitMQ terhadap checklist keamanan standar
(lihat checklist-keamanan-rabbitmq.md) menggunakan RabbitMQ
Management HTTP API.

Requirement:
    - Plugin rabbitmq_management aktif di broker target
    - User dengan tag 'monitoring' atau 'administrator' untuk baca API
    - pip install requests

Contoh pemakaian:
    python3 rabbitmq_security_audit.py \\
        --host rabbitmq.internal.local \\
        --port 15672 \\
        --user audit_readonly \\
        --password '********' \\
        --use-tls \\
        --output report.json --format json

    python3 rabbitmq_security_audit.py --host localhost --user guest --password guest

    # Bandingkan versi broker dengan rilis stable terbaru di GitHub (butuh
    # akses internet ke api.github.com dari mesin yang menjalankan tool ini)
    python3 rabbitmq_security_audit.py --host localhost --user guest --password guest --check-latest
"""

import argparse
import json
import sys
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import requests
    from requests.auth import HTTPBasicAuth
except ImportError:
    print("Modul 'requests' belum terinstall. Jalankan: pip install requests", file=sys.stderr)
    sys.exit(1)

requests.packages.urllib3.disable_warnings()  # noqa - untuk self-signed cert saat audit internal


def normalize_host_port(host, port, use_tls):
    """
    Menangani kasus umum: pengguna menempelkan URL lengkap (mis. hasil copy-paste
    dari address bar browser: 'http://1.2.3.4:15672/#/') ke flag --host, padahal
    yang diharapkan hanya hostname/IP polos. Fungsi ini mendeteksi dan
    mengoreksinya secara otomatis, lalu memberi tahu pengguna apa yang terjadi.
    """
    original_host, original_port, original_tls = host, port, use_tls
    looks_like_url = "://" in host or host.startswith("//") or "/" in host or "#" in host

    if looks_like_url:
        candidate = host if "://" in host else f"//{host}"
        parsed = urlparse(candidate)
        if parsed.hostname:
            host = parsed.hostname
        if parsed.port:
            port = parsed.port
        if parsed.scheme == "https":
            use_tls = True

    if host != original_host or port != original_port or use_tls != original_tls:
        print(
            f"[!] --host tampak berisi URL lengkap ('{original_host}'), bukan hostname/IP polos.\n"
            f"    Nilai ini otomatis dikoreksi menjadi: host='{host}', port={port}, use_tls={use_tls}.\n"
            f"    Untuk menghindari peringatan ini, jalankan dengan --host {host} --port {port}"
            f"{' --use-tls' if use_tls else ''} pada eksekusi berikutnya.\n",
            file=sys.stderr,
        )
    return host, port, use_tls


# ---------------------------------------------------------------------------
# Struktur hasil
# ---------------------------------------------------------------------------

STATUS_PASS = "PASS"
STATUS_WARN = "WARN"
STATUS_FAIL = "FAIL"
STATUS_MANUAL = "MANUAL"
STATUS_ERROR = "ERROR"

SEVERITY_ORDER = {STATUS_FAIL: 0, STATUS_ERROR: 1, STATUS_WARN: 2, STATUS_MANUAL: 3, STATUS_PASS: 4}


class CheckResult:
    def __init__(self, check_id, title, category, status, detail, recommendation=""):
        self.check_id = check_id
        self.title = title
        self.category = category
        self.status = status
        self.detail = detail
        self.recommendation = recommendation

    def to_dict(self):
        return {
            "id": self.check_id,
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


GITHUB_RELEASES_API = "https://api.github.com/repos/rabbitmq/rabbitmq-server/releases"


def _parse_version_tuple(version_str):
    """Ubah string versi (mis. '4.3.2' atau 'v4.3.2') menjadi tuple int untuk dibandingkan."""
    cleaned = (version_str or "").strip().lstrip("vV")
    parts = re.findall(r"\d+", cleaned)
    if not parts:
        return (0,)
    return tuple(int(p) for p in parts[:3])


def fetch_latest_rabbitmq_release(timeout=10):
    """
    Query GitHub Releases API untuk mendapatkan versi stable RabbitMQ terbaru
    (mengabaikan draft/pre-release). Mengembalikan dict berisi 'version', 'url',
    dan 'published_at'. Melempar exception bila request gagal (mis. mesin yang
    menjalankan tool ini tidak punya akses internet ke api.github.com).
    """
    resp = requests.get(
        GITHUB_RELEASES_API,
        timeout=timeout,
        headers={"Accept": "application/vnd.github+json"},
        params={"per_page": 30},
    )
    resp.raise_for_status()
    releases = resp.json()
    stable = [r for r in releases if not r.get("draft") and not r.get("prerelease") and r.get("tag_name")]
    if not stable:
        raise ValueError("Tidak ada release stable ditemukan pada response GitHub API.")
    stable.sort(key=lambda r: _parse_version_tuple(r["tag_name"]), reverse=True)
    latest = stable[0]
    return {
        "version": latest["tag_name"].lstrip("vV"),
        "url": latest.get("html_url", "https://github.com/rabbitmq/rabbitmq-server/releases"),
        "published_at": latest.get("published_at", "unknown"),
    }


class RabbitMQAuditor:
    def __init__(self, host, port, user, password, use_tls, verify_tls, timeout=10, check_latest=False):
        scheme = "https" if use_tls else "http"
        self.base_url = f"{scheme}://{host}:{port}/api"
        self.auth = HTTPBasicAuth(user, password)
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.check_latest = check_latest
        self.results = []
        self._cache = {}

    # -- helper API -----------------------------------------------------

    def _get(self, path):
        if path in self._cache:
            return self._cache[path]
        url = f"{self.base_url}{path}"
        try:
            resp = requests.get(url, auth=self.auth, verify=self.verify_tls, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
            self._cache[path] = data
            return data
        except requests.exceptions.RequestException as e:
            raise ConnectionError(f"Gagal memanggil {path}: {e}")

    def add(self, check_id, title, category, status, detail, recommendation=""):
        self.results.append(CheckResult(check_id, title, category, status, detail, recommendation))

    def run_check(self, fn, check_id, title, category):
        """Wrapper agar satu check gagal tidak menghentikan seluruh audit."""
        try:
            fn()
        except ConnectionError as e:
            self.add(check_id, title, category, STATUS_ERROR, str(e),
                      "Pastikan Management API dapat diakses dan kredensial memiliki tag 'monitoring'/'administrator'.")
        except Exception as e:  # pragma: no cover
            self.add(check_id, title, category, STATUS_ERROR, f"Unexpected error: {e}")

    # -- 1. Autentikasi & Manajemen User ---------------------------------

    def check_guest_user(self):
        users = self._get("/users")
        guest = next((u for u in users if u["name"] == "guest"), None)
        if guest is None:
            self.add("1.1", "Akun default 'guest' dihapus", "Autentikasi & User", STATUS_PASS,
                      "Akun 'guest' tidak ditemukan.")
        else:
            self.add("1.1", "Akun default 'guest' dihapus", "Autentikasi & User", STATUS_WARN,
                      "Akun 'guest' masih ada. API tidak dapat memverifikasi apakah "
                      "'loopback_users' membatasinya ke localhost.",
                      "Hapus user guest (rabbitmqctl delete_user guest) atau pastikan "
                      "konfigurasi 'loopback_users = guest' aktif di rabbitmq.conf.")

    def check_default_or_weak_usernames(self):
        users = self._get("/users")
        suspicious = [u["name"] for u in users if u["name"].lower() in
                      ("guest", "admin", "administrator", "test", "rabbitmq", "root")]
        if suspicious:
            self.add("1.2", "Tidak ada username generik/default", "Autentikasi & User", STATUS_WARN,
                      f"Username generik ditemukan: {', '.join(suspicious)}.",
                      "Gunakan nama akun yang unik dan bermakna per individu/service, hindari nama generik.")
        else:
            self.add("1.2", "Tidak ada username generik/default", "Autentikasi & User", STATUS_PASS,
                      "Tidak ditemukan username generik pada daftar user.")

    def check_administrator_count(self):
        users = self._get("/users")
        admins = [u["name"] for u in users if "administrator" in u.get("tags", "").split(",")]
        total = len(users)
        if total > 0 and len(admins) / total > 0.5 and total > 2:
            self.add("1.3", "Jumlah user administrator wajar (least privilege)", "Autentikasi & User", STATUS_WARN,
                      f"{len(admins)} dari {total} user memiliki tag administrator: {', '.join(admins)}.",
                      "Turunkan tag ke 'management' atau 'monitoring' untuk user yang tidak butuh akses penuh.")
        else:
            self.add("1.3", "Jumlah user administrator wajar (least privilege)", "Autentikasi & User", STATUS_PASS,
                      f"{len(admins)} dari {total} user memiliki tag administrator.")

    # -- 2. Otorisasi ------------------------------------------------------

    def check_broad_permissions(self):
        perms = self._get("/permissions")
        broad = [p for p in perms
                 if p.get("configure") == ".*" and p.get("write") == ".*" and p.get("read") == ".*"]
        if broad:
            names = ", ".join(f"{p['user']}@{p['vhost']}" for p in broad)
            self.add("2.1", "Tidak ada permission wildcard penuh yang tidak perlu", "Otorisasi", STATUS_WARN,
                      f"{len(broad)} kombinasi user/vhost memiliki permission '.*' penuh: {names}.",
                      "Batasi permission configure/write/read sesuai kebutuhan resource, "
                      "jangan gunakan '.*' kecuali memang perlu akses penuh (misal service admin tertentu).")
        else:
            self.add("2.1", "Tidak ada permission wildcard penuh yang tidak perlu", "Otorisasi", STATUS_PASS,
                      "Tidak ditemukan kombinasi user/vhost dengan permission '.*' penuh secara masif.")

    def check_vhost_separation(self):
        vhosts = self._get("/vhosts")
        names = [v["name"] for v in vhosts]
        if len(names) <= 1:
            self.add("2.2", "Vhost digunakan untuk isolasi aplikasi/tenant", "Otorisasi", STATUS_WARN,
                      f"Hanya {len(names)} vhost ditemukan ({', '.join(names)}).",
                      "Jika lebih dari satu aplikasi/tim menggunakan broker ini, pisahkan dengan vhost berbeda.")
        else:
            self.add("2.2", "Vhost digunakan untuk isolasi aplikasi/tenant", "Otorisasi", STATUS_PASS,
                      f"{len(names)} vhost ditemukan: {', '.join(names)}.")

    # -- 3. Enkripsi & TLS --------------------------------------------------

    def check_tls_listeners(self):
        nodes = self._get("/nodes")
        all_listeners = []
        for n in nodes:
            all_listeners.extend(n.get("listeners", []) or self._get(f"/nodes/{n['name']}").get("listeners", []))
        # fallback: gunakan /overview jika struktur nodes tidak memuat listeners
        if not all_listeners:
            overview = self._get("/overview")
            all_listeners = overview.get("listeners", [])

        protocols = {l.get("protocol") for l in all_listeners}
        has_plain_amqp = "amqp" in protocols
        has_tls_amqp = "amqp/ssl" in protocols

        if has_tls_amqp and not has_plain_amqp:
            self.add("3.1", "AMQP hanya berjalan via TLS (5671)", "Enkripsi & TLS", STATUS_PASS,
                      "Hanya listener amqp/ssl yang aktif.")
        elif has_tls_amqp and has_plain_amqp:
            self.add("3.1", "AMQP hanya berjalan via TLS (5671)", "Enkripsi & TLS", STATUS_WARN,
                      "Listener AMQP plaintext (5672) dan TLS (5671) sama-sama aktif.",
                      "Nonaktifkan listener plaintext bila seluruh klien sudah mendukung TLS, "
                      "atau batasi 5672 hanya dari jaringan internal terpercaya.")
        else:
            self.add("3.1", "AMQP hanya berjalan via TLS (5671)", "Enkripsi & TLS", STATUS_FAIL,
                      "Tidak ditemukan listener amqp/ssl (TLS). Traffic AMQP kemungkinan plaintext.",
                      "Aktifkan TLS pada listener AMQP (port 5671) dengan sertifikat valid.")

    def check_management_tls(self):
        overview = self._get("/overview")
        listeners = overview.get("listeners") or []
        if not listeners:
            nodes = self._get("/nodes")
            for n in nodes:
                listeners.extend(n.get("listeners", []))
        mgmt_https = any(l.get("protocol") == "https" for l in listeners)
        mgmt_http = any(l.get("protocol") == "http" for l in listeners)

        if mgmt_https and not mgmt_http:
            self.add("3.2", "Management UI/API hanya via HTTPS", "Enkripsi & TLS", STATUS_PASS,
                      "Listener management berjalan di HTTPS.")
        elif mgmt_https and mgmt_http:
            self.add("3.2", "Management UI/API hanya via HTTPS", "Enkripsi & TLS", STATUS_WARN,
                      "Listener HTTP dan HTTPS untuk management sama-sama aktif.",
                      "Nonaktifkan listener management_agent/HTTP plaintext (port 15672 non-TLS).")
        else:
            self.add("3.2", "Management UI/API hanya via HTTPS", "Enkripsi & TLS", STATUS_FAIL,
                      "Management UI/API berjalan tanpa TLS (HTTP plaintext).",
                      "Konfigurasikan 'management.ssl.*' di rabbitmq.conf untuk mengaktifkan HTTPS.")

    # -- 4. Resource limits / alarms ---------------------------------------

    def check_resource_alarms(self):
        nodes = self._get("/nodes")
        problems = []
        for n in nodes:
            name = n.get("name")
            if n.get("mem_alarm"):
                problems.append(f"{name}: memory alarm TRIGGERED")
            if n.get("disk_free_alarm"):
                problems.append(f"{name}: disk free alarm TRIGGERED")
            if not n.get("disk_free_limit"):
                problems.append(f"{name}: disk_free_limit tidak terset")
        if problems:
            self.add("4.1", "Resource alarm (memory/disk) dalam batas aman", "Hardening", STATUS_FAIL,
                      "; ".join(problems),
                      "Periksa 'vm_memory_high_watermark' dan 'disk_free_limit', tambah resource "
                      "atau turunkan beban jika alarm terpicu.")
        else:
            self.add("4.1", "Resource alarm (memory/disk) dalam batas aman", "Hardening", STATUS_PASS,
                      "Tidak ada memory/disk alarm yang terpicu pada seluruh node.")

    # -- 5. Cluster & node ---------------------------------------------------

    def check_cluster_nodes(self):
        nodes = self._get("/nodes")
        down = [n["name"] for n in nodes if not n.get("running", True)]
        if down:
            self.add("5.1", "Semua node cluster running", "High Availability", STATUS_FAIL,
                      f"Node tidak running: {', '.join(down)}.",
                      "Investigasi dan pulihkan node yang down; cluster dengan node down "
                      "rawan terhadap gangguan availability.")
        else:
            self.add("5.1", "Semua node cluster running", "High Availability", STATUS_PASS,
                      f"{len(nodes)} node, semua running.")

    def check_queue_types(self):
        queues = self._get("/queues")
        if not queues:
            self.add("5.2", "Queue kritikal menggunakan quorum queue (bukan classic mirrored)",
                      "High Availability", STATUS_MANUAL, "Tidak ada queue ditemukan untuk dianalisis.")
            return
        classic_mirrored = [q["name"] for q in queues
                             if q.get("type", "classic") == "classic" and q.get("policy")]
        quorum = [q["name"] for q in queues if q.get("type") == "quorum"]
        if classic_mirrored:
            self.add("5.2", "Queue kritikal menggunakan quorum queue (bukan classic mirrored)",
                      "High Availability", STATUS_WARN,
                      f"{len(classic_mirrored)} classic queue memiliki policy (kemungkinan mirrored): "
                      f"{', '.join(classic_mirrored[:10])}{' ...' if len(classic_mirrored) > 10 else ''}. "
                      f"Quorum queue ditemukan: {len(quorum)}.",
                      "Migrasikan queue penting dari classic mirrored ke quorum queue "
                      "(fitur mirrored queue sudah deprecated).")
        else:
            self.add("5.2", "Queue kritikal menggunakan quorum queue (bukan classic mirrored)",
                      "High Availability", STATUS_PASS,
                      f"Tidak ditemukan classic mirrored queue. Quorum queue: {len(quorum)} dari {len(queues)} queue.")

    # -- 6. Plugin -----------------------------------------------------------

    def check_enabled_plugins(self):
        nodes = self._get("/nodes")
        plugin_set = set()
        for n in nodes:
            plugin_set.update(n.get("enabled_plugins", []))
        risky_optional = {"rabbitmq_mqtt", "rabbitmq_stomp", "rabbitmq_shovel", "rabbitmq_federation"}
        found_risky = plugin_set & risky_optional
        detail = f"Plugin aktif: {', '.join(sorted(plugin_set)) if plugin_set else '(tidak terdeteksi via API)'}"
        if found_risky:
            self.add("6.1", "Hanya plugin yang benar-benar dipakai yang aktif", "Plugin", STATUS_MANUAL,
                      detail + f". Plugin berikut butuh verifikasi manual apakah masih digunakan: "
                      f"{', '.join(sorted(found_risky))}.",
                      "Nonaktifkan plugin yang tidak dipakai dengan 'rabbitmq-plugins disable <nama>'.")
        else:
            self.add("6.1", "Hanya plugin yang benar-benar dipakai yang aktif", "Plugin", STATUS_PASS, detail)

    # -- 7. Versi ------------------------------------------------------------

    def check_versions(self):
        overview = self._get("/overview")
        rmq_version = overview.get("rabbitmq_version") or overview.get("product_version", "unknown")
        erlang_version = overview.get("erlang_version", "unknown")

        if not self.check_latest:
            self.add(
                "7.1", "Versi RabbitMQ & Erlang tercatat untuk verifikasi CVE", "Patch Management", STATUS_MANUAL,
                f"RabbitMQ version: {rmq_version}; Erlang version: {erlang_version}.",
                "Bandingkan versi ini dengan advisory terbaru di rabbitmq.com/docs/upgrade dan "
                "Erlang/OTP security advisories, lalu update bila ada CVE yang relevan. Jalankan dengan "
                "flag --check-latest untuk membandingkan otomatis ke rilis stable terbaru di GitHub.",
            )
            return

        try:
            latest = fetch_latest_rabbitmq_release(timeout=self.timeout)
        except Exception as e:
            self.add(
                "7.1", "Versi RabbitMQ & Erlang tercatat untuk verifikasi CVE", "Patch Management", STATUS_MANUAL,
                f"RabbitMQ version: {rmq_version}; Erlang version: {erlang_version}. "
                f"Gagal mengecek versi terbaru secara online: {e}",
                "Pastikan mesin yang menjalankan tool ini punya akses internet ke api.github.com, atau "
                "bandingkan manual di https://github.com/rabbitmq/rabbitmq-server/releases dan cek status "
                "dukungan tiap series di https://endoflife.date/rabbitmq.",
            )
            return

        current_tuple = _parse_version_tuple(rmq_version)
        latest_tuple = _parse_version_tuple(latest["version"])
        published_date = (latest.get("published_at") or "unknown")[:10]

        if current_tuple >= latest_tuple:
            self.add(
                "7.1", "Versi RabbitMQ & Erlang tercatat untuk verifikasi CVE", "Patch Management", STATUS_PASS,
                f"RabbitMQ version: {rmq_version} (versi stable terbaru saat ini: {latest['version']}, "
                f"rilis {published_date}). Erlang version: {erlang_version}.",
                "Tetap pantau rilis mendatang secara berkala (mis. subscribe ke GitHub releases atau "
                "security advisory RabbitMQ).",
            )
        else:
            same_minor_series = current_tuple[:2] == latest_tuple[:2]
            severity = STATUS_WARN if same_minor_series else STATUS_FAIL
            gap_desc = "versi patch" if same_minor_series else "minor/major series"
            self.add(
                "7.1", "Versi RabbitMQ & Erlang tercatat untuk verifikasi CVE", "Patch Management", severity,
                f"RabbitMQ version saat ini: {rmq_version}, tertinggal {gap_desc} dari versi stable terbaru "
                f"{latest['version']} (rilis {published_date}). Erlang version: {erlang_version}.",
                f"Rencanakan upgrade ke {latest['version']} atau minimal ke minor series terbaru yang masih "
                f"mendapat community support — cek status dukungan tiap series di https://endoflife.date/rabbitmq "
                f"sebelum memutuskan target upgrade. Detail rilis: {latest['url']}",
            )

    # -- 8. Manual-only items (di luar kemampuan HTTP API) -------------------

    def add_manual_only_items(self):
        manual_items = [
            ("8.1", "Permission file .erlang.cookie dan keunikan cookie antar cluster", "Cluster/Erlang",
             "Tidak dapat diverifikasi via Management API. Periksa langsung di server: "
             "'stat -c %a /var/lib/rabbitmq/.erlang.cookie' harus 400/600, owner rabbitmq."),
            ("8.2", "Firewall membatasi port 4369/25672/35672-35682 hanya antar node cluster", "Network",
             "Perlu audit firewall/security group secara manual (iptables, nftables, cloud SG)."),
            ("8.3", "RabbitMQ berjalan sebagai user non-root", "Hardening",
             "Periksa 'ps aux | grep beam' atau systemd unit file (User=rabbitmq)."),
            ("8.4", "Log terkirim ke SIEM/log terpusat", "Monitoring",
             "Periksa konfigurasi log forwarding (Filebeat/Fluentd/syslog) pada infrastruktur logging."),
            ("8.5", "Proses backup definitions & disaster recovery teruji", "HA/DR",
             "Verifikasi jadwal 'rabbitmqadmin export' / backup vhost definitions dan hasil DR drill terakhir."),
            ("8.6", "Kepatuhan terhadap standar internal/CIS Benchmark", "Compliance",
             "Lakukan review kebijakan akses dan dokumentasi governance secara berkala (mis. tiap kuartal)."),
        ]
        for check_id, title, category, detail in manual_items:
            self.add(check_id, title, category, STATUS_MANUAL, detail,
                      "Item ini memerlukan akses shell/infrastruktur di luar Management HTTP API.")

    # -- runner ---------------------------------------------------------

    def run_all(self):
        checks = [
            (self.check_guest_user, "1.1", "Guest user", "Autentikasi & User"),
            (self.check_default_or_weak_usernames, "1.2", "Username generik", "Autentikasi & User"),
            (self.check_administrator_count, "1.3", "Jumlah administrator", "Autentikasi & User"),
            (self.check_broad_permissions, "2.1", "Permission wildcard", "Otorisasi"),
            (self.check_vhost_separation, "2.2", "Isolasi vhost", "Otorisasi"),
            (self.check_tls_listeners, "3.1", "TLS AMQP", "Enkripsi & TLS"),
            (self.check_management_tls, "3.2", "TLS Management", "Enkripsi & TLS"),
            (self.check_resource_alarms, "4.1", "Resource alarm", "Hardening"),
            (self.check_cluster_nodes, "5.1", "Status node cluster", "High Availability"),
            (self.check_queue_types, "5.2", "Tipe queue", "High Availability"),
            (self.check_enabled_plugins, "6.1", "Plugin aktif", "Plugin"),
            (self.check_versions, "7.1", "Versi software", "Patch Management"),
        ]
        for fn, check_id, title, category in checks:
            self.run_check(fn, check_id, title, category)
        self.add_manual_only_items()
        self.results.sort(key=lambda r: SEVERITY_ORDER.get(r.status, 99))
        return self.results


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

COLOR = {
    STATUS_PASS: "\033[92m",
    STATUS_WARN: "\033[93m",
    STATUS_FAIL: "\033[91m",
    STATUS_MANUAL: "\033[96m",
    STATUS_ERROR: "\033[91m",
}
RESET = "\033[0m"


def print_text_report(results, host):
    print(f"\n=== RabbitMQ Security Audit — {host} — {datetime.now(timezone.utc).isoformat()} ===\n")
    summary = {}
    for r in results:
        summary[r.status] = summary.get(r.status, 0) + 1
        color = COLOR.get(r.status, "")
        print(f"[{color}{r.status:^7}{RESET}] {r.check_id:<5} {r.title}")
        print(f"          Kategori : {r.category}")
        print(f"          Detail   : {r.detail}")
        if r.recommendation:
            print(f"          Rekomendasi: {r.recommendation}")
        print()
    print("--- Ringkasan ---")
    for status in (STATUS_FAIL, STATUS_ERROR, STATUS_WARN, STATUS_MANUAL, STATUS_PASS):
        if status in summary:
            color = COLOR.get(status, "")
            print(f"  {color}{status}{RESET}: {summary[status]}")
    print()


def build_json_report(results, host):
    return {
        "target": host,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            status: sum(1 for r in results if r.status == status)
            for status in (STATUS_PASS, STATUS_WARN, STATUS_FAIL, STATUS_MANUAL, STATUS_ERROR)
        },
        "checks": [r.to_dict() for r in results],
    }


def build_html_report(results, host):
    rows = ""
    badge_class = {
        STATUS_PASS: "pass", STATUS_WARN: "warn", STATUS_FAIL: "fail",
        STATUS_MANUAL: "manual", STATUS_ERROR: "fail",
    }
    for r in results:
        rows += f"""
        <tr class="{badge_class.get(r.status, '')}">
          <td>{r.check_id}</td>
          <td><span class="badge {badge_class.get(r.status, '')}">{r.status}</span></td>
          <td>{r.title}</td>
          <td>{r.category}</td>
          <td>{r.detail}</td>
          <td>{r.recommendation}</td>
        </tr>"""
    summary_counts = {status: sum(1 for r in results if r.status == status)
                       for status in (STATUS_PASS, STATUS_WARN, STATUS_FAIL, STATUS_MANUAL, STATUS_ERROR)}
    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>RabbitMQ Security Audit Report — {host}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; color: #1a1a1a; background: #fafafa; }}
  h1 {{ font-size: 1.4rem; }}
  .meta {{ color: #666; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ padding: 0.6rem 0.8rem; border-bottom: 1px solid #eee; text-align: left; vertical-align: top; font-size: 0.9rem; }}
  th {{ background: #f0f0f0; }}
  .badge {{ padding: 0.15rem 0.55rem; border-radius: 10px; font-size: 0.75rem; font-weight: 600; color: white; }}
  .badge.pass {{ background: #2e7d32; }}
  .badge.warn {{ background: #ed8936; }}
  .badge.fail {{ background: #c53030; }}
  .badge.manual {{ background: #2b6cb0; }}
  .summary {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; }}
  .summary div {{ padding: 0.6rem 1rem; border-radius: 6px; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); font-size: 0.85rem; }}
</style>
</head>
<body>
  <h1>RabbitMQ Security Audit Report</h1>
  <div class="meta">Target: {host} &middot; Dibuat: {datetime.now(timezone.utc).isoformat()}</div>
  <div class="summary">
    <div>PASS: {summary_counts.get(STATUS_PASS,0)}</div>
    <div>WARN: {summary_counts.get(STATUS_WARN,0)}</div>
    <div>FAIL: {summary_counts.get(STATUS_FAIL,0)}</div>
    <div>MANUAL: {summary_counts.get(STATUS_MANUAL,0)}</div>
    <div>ERROR: {summary_counts.get(STATUS_ERROR,0)}</div>
  </div>
  <table>
    <thead><tr><th>ID</th><th>Status</th><th>Item</th><th>Kategori</th><th>Detail</th><th>Rekomendasi</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>"""


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="RabbitMQ Security Audit Tool")
    parser.add_argument("--host", required=True, help="Hostname/IP RabbitMQ Management API")
    parser.add_argument("--port", type=int, default=15672, help="Port Management API (default 15672)")
    parser.add_argument("--user", required=True, help="Username dengan akses Management API")
    parser.add_argument("--password", required=True, help="Password user tersebut")
    parser.add_argument("--use-tls", action="store_true", help="Gunakan HTTPS untuk memanggil Management API")
    parser.add_argument("--no-verify-tls", action="store_true",
                         help="Jangan verifikasi sertifikat TLS (untuk self-signed saat audit internal)")
    parser.add_argument("--format", choices=["text", "json", "html"], default="text",
                         help="Format output (default: text)")
    parser.add_argument("--output", help="Simpan hasil ke file (untuk format json/html)")
    parser.add_argument("--fail-on-fail", action="store_true",
                         help="Exit code 1 jika ada minimal satu FAIL (cocok untuk CI/CD)")
    parser.add_argument("--check-latest", action="store_true",
                         help="Bandingkan versi RabbitMQ broker dengan rilis stable terbaru di GitHub "
                              "(butuh akses internet ke api.github.com dari mesin yang menjalankan tool ini)")
    args = parser.parse_args()

    host, port, use_tls = normalize_host_port(args.host, args.port, args.use_tls)

    auditor = RabbitMQAuditor(
        host=host,
        port=port,
        user=args.user,
        password=args.password,
        use_tls=use_tls,
        verify_tls=not args.no_verify_tls,
        check_latest=args.check_latest,
    )

    results = auditor.run_all()

    if args.format == "text":
        print_text_report(results, host)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                for r in results:
                    f.write(f"[{r.status}] {r.check_id} {r.title}\n  {r.detail}\n  {r.recommendation}\n\n")
    elif args.format == "json":
        report = build_json_report(results, host)
        text = json.dumps(report, indent=2, ensure_ascii=False)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"Report JSON disimpan di: {args.output}")
        else:
            print(text)
    elif args.format == "html":
        html = build_html_report(results, host)
        out = args.output or "rabbitmq_audit_report.html"
        with open(out, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"Report HTML disimpan di: {out}")

    if args.fail_on_fail and any(r.status in (STATUS_FAIL, STATUS_ERROR) for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
