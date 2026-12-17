# vault/v1/others — bucket adaptor vault tambahan

Status: **bucket**.

Tempat adaptor vault baru yang belum punya direktori sendiri. Satu adaptor =
satu direktori **langsung** di sini (mis.
`vault/v1/others/aws-secrets-manager/`) dan satu modul Go sendiri.

Jangan menaruh kode atau `go.mod` di root `others/`.

## Menambah

1. Buat `vault/v1/others/<backend>/`.
2. Isi `go.mod` dengan module path
   `github.com/maulana-12/secret-adaptor/vault/v1/others/<backend>`.
3. Implementasikan `secret.Adaptor` (`Name` + `Get`) dan capability opsional
   yang didukung backend (`Writer`, `Versioner`, `Watcher`, `Rotator`).
4. Tambahkan test conformance:

   ```go
   func TestConformance(t *testing.T) {
       adaptortest.Conformance(t, New(/* ... */))
   }
   ```

5. Daftarkan modul di `go.work`, tulis `readme.md`, dan update matriks root.

Checklist lengkap ada di root `readme.md` (payload opaque, key absen → error +
payload nil, `Put` roundtrip byte-identical, `Watch` metadata-only, rotasi &
grace: `Get` per versi, jangan hapus versi lama, `Version` konsisten, retensi
backend ≥ grace window, dst.).
