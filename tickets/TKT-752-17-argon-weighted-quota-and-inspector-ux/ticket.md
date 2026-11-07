# TKT-752-17: Argon Quota Support, Balanced Account Weighting & Inspector UX Fixes

**Status:** DONE  
**Priority:** P1 (High)  
**Worktree:** `C:\Users\rivol\orca\workspaces\Script\ticket-17-argon-weighted-quota`  
**Branch:** `ticket-17-argon-weighted-quota` (Merged into `main`)  

---

## 📌 Context & Motivation

Pengguna menemukan beberapa anomali dan bug kritis pada `agy-switch` v2.0:
1. **Gemini 4 Argon Overwriting & Missing:**
   - Antigravity CLI terbaru (`agy -p "/quota" --output-format json`) memiliki grup `Gemini 4 Argon` (`gemini-argon-wtu-weekly`).
   - Parser di `quota.go` menggunakan `strings.Contains(strings.ToLower(g.Name), "gemini")` sehingga grup `Gemini 4 Argon` salah terdeteksi sebagai `Gemini Models` dan menimpa kuota mingguan `Gemini Models` menjadi 100%.
   - Field kuota Argon belum tersedia di `AccountQuota` dan tidak ditampilkan sama sekali di panel Inspector TUI.
2. **Account List Percentage Disproportionate (Claude Domination):**
   - Kolom daftar akun di sebelah kiri menampilkan `LowestLimit`.
   - Claude memiliki kuota yang sangat kecil dan cepat habis (0%), sehingga akun yang masih memiliki kuota Gemini & Argon 100% langsung dicap `0.0%` dengan bar kosong.
   - Pengguna meminta agar persentase total disesuaikan secara proporsional (Gemini sebagai modal kerja utama berbobot dominan ~70%, Argon ~15%, dan Claude hanya porsi kecil ~15%).
3. **Bar Rendering Visual Bug (0.6% Terlihat Penuh 100%):**
   - Di `FormatProgressBar` dan `buildMiniBar`, seluruh string bar `[%s%s]` dibungkus ANSI color `ColorBoldRed`.
   - Karakter shade kosong `░` (U+2591) dirender merah menyala di Windows Terminal/PowerShell sehingga tampak seperti blok arsir penuh.
   - Blok kosong `░` harus menggunakan `ColorDim` agar saat kuota 0.6%, bar terlihat jelas kosong.
4. **Hapus Akun (UX Navigation & Deletion):**
   - Shortcut `[d] Delete` tidak ada di footer navigation bar (`navLegend`), sehingga pengguna kebingungan cara menghapus akun.
   - `interactiveLoop` pada `main.go` mencetak log CLI ke `stdout` di tengah TUI saat menghapus akun. Perlu banner konfirmasi rapi tanpa merusak layar TUI.
5. **Token Proactive Refresh saat Inspeksi:**
   - Saat token kedaluwarsa, `emailFromCred` gagal (`ACTIVE: None`), menghentikan penarikan kuota untuk seluruh akun.
   - Tambahkan pemanggilan `EnsureAccountTokenValid` pada target akun sebelum inspeksi swap dilakukan.

---

## 🛠️ What to Build

### 1. `quota.go`
- Perbaiki `ParseQuotaJSON`: Bedakan secara eksplisit grup `"Gemini Models"` vs `"Gemini 4 Argon"`.
- Tambahkan field `ArgonWeek` dan `ClaudeWeek` di `AccountQuota`.
- Perbarui `FormatProgressBar` agar blok kosong `░` menggunakan `ColorDim`, dan hanya blok terisi `█` yang menggunakan warna dinamis (hijau/kuning/merah).
- Tambahkan perhitungan `WeightedPercentage` di `AccountQuota` dengan pembagian:
  - Gemini (5h + Weekly): 70%
  - Argon (Weekly): 15%
  - Claude (5h + Weekly): 15%
- Update serialization JSON dan fungsi helper dashboard.

### 2. `smart_switch.go`
- Perbarui `CalculateAccountScore`:
  - Masukkan faktor `ArgonWeek` dan `ClaudeWeek`.
  - Berikan bobot yang realistis: Gemini 5h (40%), Gemini Week (25%), Argon Week (15%), Claude 5h (10%), Claude Week (10%).

### 3. `tui.go`
- Ganti persentase di daftar akun sebelah kiri dari `LowestLimit` mentah menjadi persentase berbobot seimbang (`WeightedPercentage`), sehingga kuota kecil Claude tidak membuat akun terlihat 0.0% saat Gemini masih penuh.
- Perbarui `buildMiniBar` agar blok kosong `░` berwarna redup (`ColorDim`), bukan ikut warna terisi.
- Tambahkan baris di Inspector untuk:
  - `Gemini 4 Argon:   [████████] 100.0% (Resets in ...)`
  - `Claude Weekly:    [████████]  12.4% (Resets in ...)`
- Tambahkan `[d] Delete` pada `navLegend` di footer.

### 4. `main.go`
- Rapikan penanganan `ActionRemove` di `interactiveLoop` agar tidak mencetak output CLI mentah ke `stdout` selama TUI aktif.
- Berikan pesan konfirmasi ganda di banner: `Tekan [d] sekali lagi untuk menghapus <email> (tombol lain membatalkan)`.

### 5. `quota_cache.go`
- Pada `InspectAccountQuota`, panggil `EnsureAccountTokenValid` untuk target akun agar token yang kedaluwarsa otomatis di-refresh sebelum `FetchActiveQuota`.

---

## 🧪 Acceptance Criteria
1. `go test ./...` lulus 100%.
2. Output `agy -p /quota` dengan grup `Gemini 4 Argon` ter-parse dengan benar tanpa merusak `GeminiWeek`.
3. Panel Inspector menampilkan baris Gemini 5h, Gemini Weekly, Gemini 4 Argon, Claude 5h, dan Claude Weekly.
4. Bar 0.6% menampilkan blok kosong redup, bukan merah pekat.
5. Kolom kiri akun menampilkan persentase berbobot realistis.
6. Footer TUI menampilkan petunjuk `[d] Delete`.
7. `build.bat` berhasil mengompilasi binary amd64 tanpa error.

