# Penjelasan Implementasi: TKT-752-17: Dukungan Kuota Gemini 4 Argon, Persentase Berbobot Proporsional, & Perbaikan UX Inspector

## 📌 Feature Overview
Ticket ini menyelesaikan bug struktural dan visual pada `agy-switch` v2.0 yang dilaporkan pengguna terkait limit kuota model, akurasi perenderan progress bar, pembobotan akun, dan navigasi penghapusan akun:

1. **Pemisahan Parsing Gemini Models vs Gemini 4 Argon:**
   - Antigravity versi terbaru mengembalikan 3 grup: `Gemini Models`, `Claude and GPT models`, dan `Gemini 4 Argon`.
   - Sebelumnya, pengecekan `strings.Contains(gName, "gemini")` membuat `Gemini 4 Argon` salah terdeteksi sebagai `Gemini Models` dan menimpa kuota mingguan `Gemini Models` menjadi 100%.
   - Sekarang grup `Gemini 4 Argon` diparsing ke field khusus `ArgonWeek`, dan kuota mingguan `Gemini Models` tetap utuh.

2. **Pembagian Persentase Berbobot Proporsional (Realistic Weighted Availability):**
   - Sebelumnya, kolom daftar akun di sebelah kiri menampilkan `LowestLimit` secara kaku. Karena jatah kuota Claude sangat kecil dan cepat habis (12.4% atau 0%), seluruh akun langsung ditampilkan seolah-olah kosong (0% / 1 pip), padahal kapasitas Gemini dan Argon masih 100%.
   - Diperkenalkan `CalculateWeightedPercentage()` dengan pembobotan realistis sesuai beban kerja coding developer harian:
     - **Gemini 5-Hour:** 40% (Buffer kerja utama sehari-hari)
     - **Gemini Weekly:** 30% (Kapasitas mingguan paket akun)
     - **Gemini 4 Argon Weekly:** 15% (Buffer model reasoning khusus)
     - **Claude & GPT 5-Hour:** 10% (Burst sekunder)
     - **Claude & GPT Weekly:** 5% (Buffer mingguan sekunder)
   - Akun yang kuota Claude-nya habis tidak lagi nol secara drastis, melainkan tetap menampilkan sisa kapasitas Gemini/Argon riil (~85%+).

3. **Perbaikan Glitch Visual Progress Bar (0.6% Kelihatan Penuh):**
   - Pada implementasi lama di `FormatProgressBar` dan `buildMiniBar`, seluruh string bar dibungkus satu warna `ColorBoldRed`. Di Windows Terminal, karakter shade kosong `░` (U+2591) dirender dengan garis arsir merah menyala, sehingga kuota 0.6% terlihat seperti bar penuh 100%.
   - Sekarang, karakter blok kosong `░` (dan `-` pada ASCII mode) dirender redup dengan `ColorDim`, dan kurung `[` `]` juga redup. Hanya blok terisi `█` yang menyala. Kuota 0.6% kini terlihat kosong total dengan jelas.

4. **Slot Tampilan Lengkap di Panel Inspector:**
   - Menambahkan baris **Gemini 4 Argon** (`Gemini 4 Argon: [██████████] 100.0%`).
   - Menambahkan baris **Claude Weekly** (`Claude Weekly: [█░░░░░░░░░] 12.4% (Resets in ...)`).

5. **Navigasi & Konfirmasi Hapus Akun (`[d] Delete`):**
   - Menambahkan petunjuk shortcut `[d] Delete` pada navigation legend di footer TUI (`[↑/↓] Focus [ENTER/1-9] Switch [b] Best [r] Refresh [s] Sync [d] Delete [a] Add [w] Watcher [q] Quit`).
   - Membersihkan penanganan `ActionRemove` agar tidak mencetak output CLI mentah ke `stdout` di tengah TUI, melainkan menggunakan banner interaktif bersih dengan konfirmasi 2x tekan untuk mencegah salah hapus: `Tekan [d] sekali lagi untuk menghapus <email>`.

6. **Pencegahan Kaskade `ACTIVE: None` & Token Expired:**
   - Pada `getActiveCLIEmail()` dan `InspectAccountQuota`: bila token kedaluwarsa dan `FetchUserInfo` mengembalikan 401, sistem secara cerdas mencocokkan `RefreshToken` dan `AccessToken` terhadap vault lokal sebagai fallback, sehingga email akun aktif tidak hilang (`ACTIVE: None`) dan proses rotasi inspeksi kuota tidak macet.

---

## 🔍 Changes Breakdown

### 1. `quota.go`
- Menambahkan field `ArgonWeek float64` pada struct `AccountQuota`.
- Menambahkan method `HasArgon() bool` dan `CalculateWeightedPercentage() float64`.
- Memperbarui `ParseQuotaJSON`:
  - `isArgon := strings.Contains(gNameLower, "argon")`
  - `isGemini := !isArgon && strings.Contains(gNameLower, "gemini")`
  - Memetakan bucket `weekly` Argon ke `aq.ArgonWeek`.
- Memperbarui `FormatProgressBar`:
  - Blok terisi `█` diberi warna sesuai persentase (`ColorBoldGreen`/`Yellow`/`Red`).
  - Blok kosong `░` diberi warna `ColorDim`.
- Memperbarui payload `FormatQuotaJSON` dan `FormatUsageAllJSON` dengan `argon_weekly` dan `weighted_pct`.

### 2. `smart_switch.go`
- Mengupgrade `CalculateAccountScore`:
  - Memperhitungkan kuota `ArgonWeek` dan `ClaudeWeek` saat akun memiliki grup Argon.
  - Mempertahankan backward compatibility formula 45%/40%/15% bila akun tidak memiliki grup Argon.

### 3. `tui.go`
- Memperbarui `getModelQuotaDetail`:
  - Menambahkan dukungan untuk `targetModel == "argon"` pada window `weekly`.
  - Menambahkan dukungan untuk `targetModel == "claude_gpt"` pada window `weekly`.
  - Memastikan pencarian `"gemini"` tidak menabrak grup Argon.
- Memperbarui `buildMiniBar`:
  - Blok kosong `░` (atau `-` pada ASCII) dibungkus `ColorDim`, mencegah ilusi optik bar penuh saat kuota rendah.
- Memperbarui kolom kiri (Accounts List) pada `renderSplitView`, `renderStackedView`, dan `renderUltraCompactView` agar menggunakan `CalculateWeightedPercentage()` alih-alih `LowestLimit`.
- Memperbarui `buildInspectorLines`:
  - Menambahkan baris Gemini 4 Argon Weekly dan Claude Weekly.
- Memperbarui `navLegend` di seluruh tampilan TUI untuk mencantumkan tombol `[d] Delete`.

### 4. `main.go`
- Memperbarui `getActiveCLIEmail`:
  - Menambahkan fallback pencocokan token terhadap vault jika `emailFromCred` mengembalikan string kosong akibat token expired.
- Memperbarui penanganan `ActionRemove` di `interactiveLoop`:
  - Memanggil `vault.Remove` dan `vault.Save` secara langsung tanpa mencetak log terminal mentah ke `stdout`.

### 5. `quota_cache.go`
- Pada `InspectAccountQuota`:
  - Menambahkan pencocokan `origEmail` dari vault jika `emailFromCred(origCred)` gagal.
  - Menambahkan refresh proaktif jika akun aktif memiliki token yang kedaluwarsa atau mendekati kedaluwarsa (< 2 menit).

### 6. `quota_test.go`
- Menambahkan unit test `TestParseQuotaJSON_Gemini4Argon` untuk memvalidasi bahwa Argon tidak menimpa kuota mingguan Gemini.
- Menambahkan unit test `TestFormatProgressBar_EmptyBlocksDimmed` untuk memvalidasi bahwa blok kosong `░` tidak berwarna merah pada persentase 0.6%.

---

## 💡 Architectural Rationale ("The Why")

1. **Kenapa tidak tetap memakai `LowestLimit` di kolom akun?**
   `LowestLimit` mengambil nilai minimum mutlak dari seluruh bucket. Model Claude di Antigravity memiliki kuota yang jauh lebih ketat daripada Gemini. Ketika Claude habis (0%), jika switcher menampilkan 0.0%, developer akan mengira seluruh akun sudah tidak bisa dipakai, padahal kuota Gemini Pro/Flash dan Argon masih 100%. Dengan persentase berbobot (weighted), angka di sebelah kiri mencerminkan daya guna akun sesungguhnya.
2. **Kenapa `░` harus redup (`ColorDim`)?**
   Karakter Unicode `░` adalah shade 25% raster. Terminal emulator modern merendernya dengan piksel foreground yang rapat. Ketika foreground berwarna merah tebal, ia mendominasi area visual karakter sehingga mata manusia melihatnya sebagai blok padat. Dengan mewarnainya dengan warna redup abu-abu (`\x1b[2m`), blok kosong segera terbedakan dari blok padat `█`.
3. **Kenapa konfirmasi hapus akun menggunakan double-press [d]?**
   TUI tidak memiliki cursor mouse atau popup dialog native OS. Pola double-press pada target yang sama adalah standar industri pada terminal tools (seperti `dd` di Vim) untuk mencegah penghapusan akun yang tidak disengaja.

---

## 🧪 Testing & Verification Evidence

1. **Unit Test Suite:**
   ```text
   ok   agy-switch   12.173s (100% tests passing)
   ```
2. **Live Usage Inspection (`agy-switch usage --json`):**
   ```json
   {
     "argon_weekly": 100,
     "claude_5h": 100,
     "claude_weekly": 12.4,
     "email": "ifnuu01@gmail.com",
     "gemini_5h": 94.9,
     "gemini_weekly": 78.7,
     "lowest_limit": 12.4,
     "status": "ok",
     "weighted_pct": 87.2
   }
   ```
   - `gemini_weekly`: 78.7% (terjaga, tidak tertimpa Argon 100%).
   - `argon_weekly`: 100%.
   - `weighted_pct`: 87.2% (proporsional dan realistis).
3. **Live Usage Dashboard (`agy-switch usage`):**
   ```text
   Gemini Models:
     5-Hour Limit  : [█████████░]  94.9% (Resets in 4h 41m)
     Weekly Limit  : [████████░░]  78.7% (Resets in 6d 18h)
   Claude and GPT models:
     5-Hour Limit  : [██████████] 100.0%
     Weekly Limit  : [█░░░░░░░░░]  12.4% (Resets in 2d 12h)
   Gemini 4 Argon:
     Weekly Limit  : [██████████] 100.0%
   ```
4. **Binary Build & Deployment:**
   Kompilasi `build.bat` selesai sukses, file `agy-switch.exe` 64-bit terpasang di `%LOCALAPPDATA%\agy\bin`, ekstensi `agy-ide-switch` tersinkronisasi.

---

## 🛡️ Security & Breaking Changes Check
- **Zero Token Leakage:** Seluruh operasi parsing kuota dan token refresh hanya memproses data secara lokal.
- **Backward Compatibility:** Struktur JSON `AccountQuota` mempertahankan seluruh field yang sudah ada, hanya menambahkan `argon_weekly` dan `weighted_pct`.
- **Integrity Vault:** Operasi `Remove` tetap mempertahankan lock file dan backup atomik `.bak`.
