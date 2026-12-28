# vault/v1/google-secret — Google Secret Manager

Status: **implemented** — `Name`, `Get`, `Put`, `Rotate`, `VersionStore`
(`ListVersions`/`DeleteVersion`), test conformance/grace/retensi, dan
integration test (`//go:build integration`) sudah ada.

Adaptor vault untuk
[Google Secret Manager](https://cloud.google.com/secret-manager).
Registry name: `gsm`, package Go `gsm`.

## Kontrak

| Method | Status | Perilaku |
| --- | --- | --- |
| `Name()` | selesai | `gsm` |
| `Get(ctx, ref)` | selesai | `AccessSecretVersion`; payload envelope dikembalikan apa adanya; key/versi absen → `ErrNotFound` (membungkus `secret.ErrSecretNotFound`) + payload `nil` |
| `Put(ctx, ref, buf)` | selesai | inisialisasi awal: `AddSecretVersion`; auto-create secret bila belum ada; ciphertext dikirim apa adanya |
| `Rotate(ctx, ref, buf)` | selesai | `AddSecretVersion` untuk secret yang ada; mengembalikan ID versi baru non-empty; versi lama tidak dihapus |
| `ListVersions(ctx, ref)` | selesai | versi non-DESTROYED, terurut terlama→terbaru + `CreatedAt`; key absen → `nil` slice + `ErrNotFound` (membungkus `secret.ErrSecretNotFound`) |
| `DeleteVersion(ctx, ref, v)` | selesai | destroy versi (ireversibel, semantik GSM); versi tak dikenal gagal tanpa efek samping |

`Adaptor` mengimplementasikan `secret.Adaptor` dan `secret.VersionStore`.
Tidak ada `Watcher` (Pub/Sub) maupun `Version`; perubahan versi dilaporkan
oleh `Rotate` dan dapat dibaca lewat `ListVersions`.

## Pemetaan

- `ref.Key` → secret ID di `ProjectID` (`projects/<project>/secrets/<id>`).
  - Key yang sudah valid sebagai GSM secret ID (huruf, angka, `-`, `_`, ≤255
    karakter) dan tidak berawalan `spa-` dipakai apa adanya.
  - Key lain (mis. mengandung `/`) atau berawalan `spa-` dipetakan reversible
    menjadi `spa-` + base64url tanpa padding. Helper publik: `SecretID(key)`.
- `ref.Version` → version ID; kosong berarti `latest`.
- `Get` mengembalikan `payload.data` byte apa adanya. SDK protobuf `bytes`
  menangani encoding base64 JSON API secara otomatis, jadi adaptor tidak
  melakukan base64 manual (menghindari double-encode).
- `Put`/`Rotate` mengirim byte envelope apa adanya ke `AddSecretVersion`; SDK
  yang meng-encode ke base64 di wire JSON.
- `Rotate` mengembalikan nomor versi (`1`, `2`, ...) dari nama resource
  backend. `Put` dipakai untuk inisialisasi awal dan toleran terhadap secret
  yang belum ada (auto-create dengan `Config.Replication`, `AlreadyExists`
  ditoleransi untuk race). `Rotate` tidak auto-create.
- Versi `DESTROYED`/`DISABLED` tidak dapat diakses; `Get` gagal closed dengan
  error backend.

## Rotasi & grace period

- Rotasi nilai: `hub.Rotate`/`hub.RotateFor` → `Adaptor.Rotate`
  (`AddSecretVersion`) membuat versi baru; versi lama tetap disimpan.
- Tidak ada `Rotator`: GSM tidak menghasilkan nilai baru sendiri; Hub yang
  menghasilkan plaintext baru, men-seal, lalu memanggil `Put`/`Rotate`.
- Grace: `Get(ref.Version = <lama>)` tetap berhasil selama versi ada; versi
  yang sudah dihancurkan/kedaluwarsa → error yang membungkus `ErrNotFound` +
  payload `nil` (tidak fallback ke latest).
- Retensi versi: module mendeklarasikan `LifecyclePolicy`
  (`MaxKeep`/`TTL`/`GraceTTL`); adaptor hanya menyediakan primitif
  `ListVersions`/`DeleteVersion` (destroy GSM) dan Hub yang memutuskan serta
  mengeksekusi penghapusan (`Hub.Prune`/`Hub.RotateNotify`). Versi latest
  selalu dilindungi dari penghapusan karena umur; urutan `ListVersions` yang
  tidak valid membuat Hub fail-closed (`ErrInvalidVersionOrder`). Adaptor tidak
  memakai `version_destroy_ttl` GSM.
- Ciphertext hasil re-seal `hub.Rewrap` disimpan byte-identical sebagai versi
  baru. Sejak upstream v0.2.1 rewrap bersifat persisten: Hub **selalu**
  menulis envelope ter-enkripsi-ulang ke backend sebagai versi baru (nilai
  secret tidak berubah) sebelum mempromosikan kunci baru; kegagalan tulis
  backend membatalkan transisi tanpa mengubah state.

## Konfigurasi

```go
type Config struct {
    ProjectID   string
    Client      Client                 // interface; *secretmanager.Client memenuhinya
    Retention   VersionRetention       // opsional; subset VersionStore (default: client/SDK)
    Replication *secretmanagerpb.Replication // opsional; nil = automatic
}

func New(ctx context.Context, cfg Config) (*Adaptor, error)
func SecretID(key string) (string, error)
```

- Bila `Client` nil, `New` membuat `*secretmanager.Client` dengan Application
  Default Credentials. Panggil `Close()` saat shutdown; client yang di-inject
  tidak ditutup.
- `Retention` opsional meng-override subset `ListVersions`/`DestroyVersion`;
  bila nil, `Client` yang juga mengimplementasikan `VersionRetention` dipakai,
  atau client SDK dibungkus `NewSDKRetention`.
- `Replication` dipakai saat `Put` auto-create secret yang belum ada. Nil
  berarti automatic replication; isi dengan replication user-managed/CMEK
  bila kebijakan project mensyaratkannya (nilai tidak dimutasi adaptor).
- Tidak ada kunci envelope di sini: itu milik `KeyProvider` Hub.

## Error sentinel

- `ErrNotFound` — key/versi tidak ada, terhapus, atau kedaluwarsa; membungkus
  `secret.ErrSecretNotFound` sehingga `errors.Is` untuk keduanya benar.
- `ErrInvalidRef` — key/version/project ID tidak valid.

## Test

- `adaptortest.Conformance(t, adaptor)` lulus dengan fake client in-memory
  (`gsm_test.go`), termasuk `Rotate` dan `VersionStore`.
- Unit test pemetaan `Ref` → `SecretID`/resource name, versi eksplisit,
  `NotFound` + payload `nil`, `Rotate` mengembalikan versi baru dan payload
  baru, buffer destroyed, `ctx` batal, dan akses konkuren (`-race`).
- Rotasi & grace: versi lama tetap terbaca setelah `Rotate`; versi destroyed →
  `ErrNotFound` + payload `nil`; `Put`/`Rotate` tidak men-destroy versi;
  ciphertext re-seal roundtrip byte-identical; default vs custom CMEK
  replication teruji.
- Retensi (`TestVersionStoreListAndDelete`, `TestVersionStoreTracksRotations`,
  `TestConformance`): list terurut terlama→terbaru dengan `CreatedAt`, destroy
  versi terhapus dari list, pinned read gagal, dan key absen mengembalikan
  `nil` slice + `ErrNotFound`.
- Integration test (`//go:build integration`) ada di `integration_test.go`;
  butuh `GOOGLE_CLOUD_PROJECT` + ADC, skip bila env tidak ada, dan tidak jalan
  di CI default. Jalankan:
  `GOOGLE_CLOUD_PROJECT=my-project go test -tags integration -run TestIntegrationGSM ./...`
- Workflow CI `.github/workflows/integration.yml` menjalankan integration test
  ini secara terjadwal/manual bila secret tersedia.

## Status TODO

- [x] `go.mod` + SDK (`cloud.google.com/go/secretmanager`, upstream `v0.2.1`)
- [x] implementasi `Name`/`Get`/`Put`/`Rotate`
- [x] `VersionStore` (`ListVersions`/`DeleteVersion`)
- [x] conformance test + test rotasi/grace + retensi
- [x] integration test (`//go:build integration`)
