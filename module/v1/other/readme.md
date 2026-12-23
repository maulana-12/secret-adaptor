# module/v1/other — bucket module adaptor tambahan

Status: **bucket**.

Tempat module adaptor (`secret.OpAdaptor`) baru yang belum punya direktori
sendiri. Satu operasi = satu direktori **langsung** di sini (mis.
`module/v1/other/hmac-sha256/` atau `module/v1/other/jwt-rs256/`) dan satu
modul Go sendiri.

Jangan menaruh kode atau `go.mod` di root `other/`.

## Menambah

1. Buat `module/v1/other/<op>/`.
2. Isi `go.mod` dengan module path
   `github.com/maulana-12/secret-adaptor/module/v1/other/<op>`.
3. Implementasikan `secret.OpAdaptor` lengkap: `Name`, `Ref` (eksklusif per
   Hub), `SecretSpec`, `Lifecycle`, dan `Run` — plaintext hanya lewat
   `plain.Reveal`, kembalikan hasil jadi, fail-closed pada buffer destroyed.
4. Tambahkan test conformance:

   ```go
   func TestConformanceOp(t *testing.T) {
       adaptortest.ConformanceOp(t, Op{}, []byte("sample-secret-material"))
   }
   ```

5. Daftarkan modul di `go.work`, tulis `readme.md`, dan update matriks root.
