# SIM-CPL UNIBA v3.3 — Pilot Cloud

Paket uji deployment berbasis antarmuka server v3.0 dengan tombol tampil/sembunyikan password dan logout v3.2. Kurikulum awal: Pendidikan Matematika OBE 2025; Biologi dan Kimia kosong. Data mahasiswa, nilai dan akun nyata tidak disertakan. Jangan membuka `index.html` langsung: server menyisipkan identitas dan data yang diizinkan setelah autentikasi.

## 1. Buat repository privat GitHub
1. Buka https://github.com/new dan pilih akun pemilik.
2. Repository name: `-SIM-CPL-UNIBA`. Visibility: **Private**. Buat repository, dapat dengan README awal.
3. Ekstrak paket. Unggah **isi** folder ke root repository (bukan file ZIP atau folder pembungkus). File `render.yaml` harus berada di root. Jika README sudah ada, ganti dengan README ini. Unggah `.gitignore` juga.
4. Jangan unggah `AKSES-AWAL.txt`, database SQLite, ekspor JSON berisi data akademik nyata, `.env`, password, token, atau cadangan. Paket ini tidak berisi password admin bawaan.

## 2. Deploy pilot di Render
1. Buka https://dashboard.render.com/ dan login. Tautkan GitHub, beri Render izin ke repository SIM-CPL-UNIBA saja jika memungkinkan.
2. Pilih New > Blueprint, pilih repository SIM-CPL-UNIBA, branch main dan `render.yaml`.
3. Tinjau konfigurasi: layanan web Python, Starter (berbayar), region Singapore, disk persisten 1 GB di `/var/data`. Tinjau harga dan setujui hanya jika berkenan. Tidak ada sumber daya berbayar yang dibuat oleh paket ini sebelum Anda menyetujuinya.
4. Isi `SIMCPL_ADMIN_PASSWORD` dengan password sementara **baru, unik dan kuat** (minimal 12, dianjurkan 20+ karakter). Jangan kirim password melalui chat, jangan simpan di GitHub. Username awal: `admin.uniba` (dapat diubah pada variabel `SIMCPL_ADMIN_USERNAME` sebelum inisialisasi).
5. Deploy Blueprint. Setelah service tersedia, buka URL HTTPS yang ditampilkan pada dashboard Render. URL belum ditetapkan sampai deployment selesai.
6. Login, ganti password sementara, lalu login kembali. Setelah berhasil, hapus variabel rahasia bootstrap `SIMCPL_ADMIN_PASSWORD` dari Environment (jangan hapus database). Akun tersimpan di database; perubahan variabel tidak mereset password akun yang sudah dibuat.
7. Gunakan data fiktif untuk menguji dua browser, pendaftaran/approval, pemisahan prodi, input nilai dan simpan, logout, login ulang, pencabutan akses, konflik revisi, serta redeploy untuk memastikan data persisten. Jangan mengimpor data mahasiswa nyata sebelum audit keamanan dan persetujuan institusi.

Blueprint mengatur `SIMCPL_CLOUD=1`, `SIMCPL_DB=/var/data/simcpl.sqlite3`, health check `/healthz`. Render menetapkan PORT dan RENDER_EXTERNAL_URL; jika menggunakan domain lain, isi `SIMCPL_ORIGIN` dengan origin HTTPS yang tepat (tanpa path, tanpa slash akhir). Kode menolak POST dengan Origin selain origin tersebut dan menggunakan cookie Secure/HttpOnly/SameSite=Strict. Akses hanya melalui HTTPS setelah deployment. Server berjalan pada satu instance; disk persisten tidak mendukung scaling multi-instance pada rancangan ini.

Dokumentasi resmi: https://render.com/docs/infrastructure-as-code ; https://render.com/docs/disks ; https://render.com/docs/environment-variables ; https://render.com/docs/configure-environment-variables . GitHub Pages tidak menjalankan backend Python: https://docs.github.com/en/pages/getting-started-with-github-pages/creating-a-github-pages-site .

## 3. Akun dan data
- Administrator menyetujui akun, memutus sesi, mencabut/mengaktifkan akses dan mengelola fakultas/prodi, kode serta audit. Username pengguna: `fmipa-pmat.nama`, `fmipa-bio.nama`, `fmipa-kim.nama` setelah pendaftaran dengan kode masing-masing. Password pribadi; kode prodi bukan password bersama. Akun yang belum disetujui tidak dapat masuk. Pengguna prodi tidak dapat mengakses API admin atau data prodi lain.
- Data tersimpan terpusat dalam SQLite, bukan Google Sheets atau GitHub. Google OAuth belum tersedia. Tidak ada data akademik yang ditulis ke repository saat pengguna menyimpan nilai. Simpan data menggunakan menu yang sesuai; perubahan dikendalikan nomor revisi; konflik memerlukan muat ulang.
- Untuk membawa data uji dari HTML v3.2, ekspor JSON **akademik** dari panel admin, lalu impor melalui panel admin server. Jangan mengimpor akun/password lokal. Buat akun melalui panel server. Periksa skema dan hasil impor sebelum penggunaan. Cadangan akademik JSON tidak mencakup akun maupun audit.
- Cadangan database lengkap melalui mekanisme SQLite online backup: `python backup.py /lokasi/privat/simcpl-backup.sqlite3` pada lingkungan server yang memiliki akses ke DB (mis. shell layanan jika tersedia). Salin hasil ke penyimpanan privat terenkripsi dan uji pemulihan secara terpisah. Jangan commit file backup. Snapshot disk hosting bukan pengganti backup independen. Disk berbayar harus tetap terpasang dan layanan tidak dihapus.

## 4. Uji lokal
Python >= 3.10. Jalankan `python3 server.py` di terminal (Windows: `py server.py`). Pada database baru, server meminta password admin awal lewat terminal jika env tidak diatur. Buka http://127.0.0.1:8765. Gunakan password baru khusus uji. Data tersimpan di `private/simcpl.sqlite3` secara default. Jangan gunakan `SIMCPL_CLOUD=1` untuk akses HTTP lokal biasa.

## 5. Status dan batasan
- Uji API lokal dengan konfigurasi cloud (origin HTTPS disimulasikan): health check, pemeriksaan Origin, atribut Secure pada cookie, bootstrap admin dan ganti password, pendaftaran, akun pending ditolak, approval, pemisahan prodi, API admin ditolak untuk pengguna, penyimpanan state, revoke dan logout berhasil. TLS, login browser end-to-end, persistensi redeploy dan deployment Render nyata belum diuji.
- Antarmuka dan algoritma asesmen diwarisi dari versi sebelumnya; belum seluruhnya diuji ulang. Server berbasis Python standard library dan belum di-hardening untuk penggunaan produksi. Belum ada MFA, Google OAuth, pemulihan akun mandiri, audit yang tahan manipulasi, penilaian akses per mata kuliah, atau pengujian penetrasi. Pengguna prodi memiliki hak pengelolaan seluruh data akademik prodinya. Lakukan audit XSS/CSRF, pembatasan percobaan dan registrasi yang sesuai reverse proxy, backup/restore, kebijakan retensi, pemisahan kewenangan, dan penilaian perlindungan data sebelum menggunakan data resmi. Untuk skala universitas, migrasikan ke backend framework produksi dan PostgreSQL terkelola dengan kebijakan akses teruji.
- GitHub hanya repository kode; deployment dan billing harus diotorisasi oleh pemilik. Repository sedang disiapkan di GitHub; deployment Render belum dilakukan.
