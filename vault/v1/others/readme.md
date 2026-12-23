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
3. Implementasikan `secret.Adaptor` (`Name` + `Get` + `Put` + `Rotate`); bila
   backend mendukung versioning, tambahkan `secret.VersionStore`
   (`ListVersions`/`DeleteVersion`).
4. Tambahkan test conformance:

   ```go
   func TestConformance(t *testing.T) {
       adaptortest.Conformance(t, New(/* ... */))
   }
   ```

5. Daftarkan modul di `go.work`, tulis `readme.md`, dan update matriks root.

Checklist lengkap ada di root `readme.md` dan
`.knowledges/docs/how-to-add-adaptor.md` (payload opaque, key/versi absen →
error membungkus `secret.ErrSecretNotFound` + payload `nil`, `Put`/`Rotate`
roundtrip byte-identical, `Rotate` mengembalikan ID versi baru, rotasi & grace:
`Get` per versi, jangan hapus versi lama, retensi lewat `VersionStore` sesuai
`LifecyclePolicy` module, dst.).
