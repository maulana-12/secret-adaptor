# vault/v1/google-secret — Google Secret Manager

Status: **implemented** — `Name`, `Get`, `Version`, `Put`, `Watch` (Pub/Sub),
`Pruner` (list/destroy versi), test conformance/grace/watcher/retensi, dan
integration test (`//go:build integration`) sudah ada.

Adaptor vault untuk
[Google Secret Manager](https://cloud.google.com/secret-manager).
Registry name: `gsm`, package Go `gsm`.

## Kontrak

| Method | Status | Perilaku |
| --- | --- | --- |
| `Name()` | selesai | `gsm` |
| `Get(ctx, ref)` | selesai | `AccessSecretVersion`; payload envelope dikembalikan apa adanya |
| `Version(ctx, ref)` | selesai | `GetSecretVersion`; mengembalikan nomor versi terbaru (atau versi eksplisit) |
| `Put(ctx, ref, buf)` | selesai | `AddSecretVersion`; auto-create secret bila belum ada; ciphertext dikirim apa adanya |
| `Watch(ctx, ref)` | selesai | Pub/Sub `SECRET_VERSION_ADD` → `secret.Event{Reason: EventNotify}` metadata-only |
| `RetentionPolicy()` | selesai | policy retensi dari `Config.RetentionPolicy` |
| `ListVersions(ctx, ref)` | selesai | versi non-DESTROYED, terurut terlama→terbaru + `CreatedAt` |
| `DeleteVersion(ctx, ref, v)` | selesai | destroy versi (ireversibel, semantik GSM) |
| `Rotate` | tidak | GSM tidak menghasilkan nilai baru sendiri |

`Adaptor` mengimplementasikan `secret.Adaptor`, `secret.Writer`,
`secret.Versioner`, `secret.Watcher`, dan `secret.Pruner`.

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
- `Put` mengirim byte envelope apa adanya ke `AddSecretVersion`; SDK yang
  meng-encode ke base64 di wire JSON.
- `Version` mengembalikan nomor versi (`1`, `2`, ...) dari nama resource
  backend; `ErrVersionDestroyed` bila state `DESTROYED`, `ErrVersionDisabled`
  bila state `DISABLED`.
- Secret belum ada saat `Put` → `CreateSecret` (replication dari
  `Config.Replication`, default automatic), lalu retry `AddSecretVersion`.
  `AlreadyExists` ditoleransi untuk race.

## Rotasi & grace period

- Rotasi nilai: `hub.Rotate` → `Writer.Put` (`AddSecretVersion`) membuat versi
  baru; versi lama tetap disimpan. Deteksi perubahan: `Watcher` Pub/Sub
  `SECRET_VERSION_ADD` dan `Versioner` polling.
- Tidak ada `Rotator`: GSM tidak menghasilkan nilai baru sendiri.
- Grace: `Get(ref.Version = <lama>)` tetap berhasil selama versi ada; versi
  yang sudah dihancurkan/kedaluwarsa → error `ErrNotFound` + payload `nil`
  (tidak fallback ke latest).
- Retensi versi: module mendeklarasikan `Config.RetentionPolicy`
  (`KeepVersions`/`MaxAge`, nol = nonaktif) lewat `RetentionPolicy()`; adaptor
  hanya menyediakan primitif `ListVersions`/`DeleteVersion` (destroy GSM) dan
  Hub yang memutuskan serta mengeksekusi penghapusan. Versi latest selalu
  dilindungi dari penghapusan karena umur; urutan `ListVersions` yang tidak
  valid membuat Hub fail-closed (`ErrInvalidVersionOrder`). Adaptor tidak
  memakai `version_destroy_ttl` GSM.
- Ciphertext hasil re-seal `hub.Rewrap` disimpan byte-identical sebagai versi
  baru.

## Konfigurasi

```go
type Config struct {
    ProjectID       string
    Client          Client                 // interface; *secretmanager.Client memenuhinya
    Retention       VersionRetention       // opsional; subset Pruner (default: client/SDK)
    RetentionPolicy secret.RetentionPolicy // opsional; policy retensi versi yang dideklarasikan module
    Subscription    string                 // opsional; ID pendek atau projects/<p>/subscriptions/<id>
    Receiver        NotificationReceiver   // opsional untuk test (default: Pub/Sub v2 client)
    Replication     *secretmanagerpb.Replication // opsional; nil = automatic
    OnWatchError    func(error)            // opsional: observability hook saat receive error
}

func New(ctx context.Context, cfg Config) (*Adaptor, error)
func SecretID(key string) (string, error)
```

- Bila `Client` nil, `New` membuat `*secretmanager.Client` dengan Application
  Default Credentials; bila `Subscription` diisi dan `Receiver` nil, `New` juga
  membuat `*pubsub.Client` (v2) dengan ADC. Panggil `Close()` saat shutdown;
  client yang di-inject tidak ditutup.
- `Replication` dipakai saat `Put` auto-create secret yang belum ada. Nil
  berarti automatic replication; isi dengan replication user-managed/CMEK
  bila kebijakan project mensyaratkannya (nilai tidak dimutasi adaptor).
- `Subscription` menerima ID pendek (project = `ProjectID`) atau resource name
  penuh `projects/<project>/subscriptions/<id>` (boleh beda project). Format
  lain ditolak dengan `ErrInvalidSubscription`.
- Tidak ada kunci envelope di sini: itu milik `KeyProvider` Hub.

## Watcher (Pub/Sub)

- `Watch(ctx, ref)` berlangganan event `SECRET_VERSION_ADD`; event untuk secret
  lain / tipe event lain diabaikan. Atribut `secretId` dan `versionId` dipetakan
  ke `secret.Event{Ref, OldVersion, NewVersion, Reason: EventNotify}`.
- `OldVersion` di-seed dari `Version(ctx, ref)` best-effort saat `Watch` dimulai
  (kosong bila belum diketahui/secret belum ada) dan diperbarui dari event
  berikutnya.
- Satu subscription hanya menjalankan **satu** `Receive` aktif per adaptor
  (aturan Pub/Sub); semua `Watch` berbagi receive loop itu dan event di-fan-out
  ke watcher dengan secret ID yang cocok.
- Jika `Receive` gagal/kembali saat masih ada watcher aktif, shared loop
  retry dengan exponential backoff (100ms → maks 30s, cap) dan memanggil
  `OnWatchError` bila di-set; error tidak lagi mematikan notifikasi diam-diam.
  `OnWatchError` berjalan sinkron di goroutine receive, jadi harus cepat dan
  tidak boleh memanggil `Watch`/`stop`.
- Event metadata-only (data pesan diabaikan), pengiriman ke channel
  non-blocking (buffer 16; event bisa di-drop bila subscriber lambat — polling
  `Versioner` tetap menjadi fallback), `stop` idempoten, dan `ctx` batal
  menutup channel otomatis.
- Bila `Subscription` kosong, `Watch` tetap mengembalikan channel idle yang
  tidak pernah mengirim event sampai `stop`/`ctx` batal (valid menurut
  conformance; Hub memakai `Versioner` polling).

## Test

- `adaptortest.Conformance(t, adaptor)` lulus dengan fake client in-memory
  (`gsm_test.go`).
- Unit test pemetaan `Ref` → `SecretID`/resource name, versi eksplisit,
  `NotFound` + payload `nil`, `Version` berubah setelah rotasi, buffer
  destroyed, `ctx` batal, dan akses konkuren (`-race`).
- Rotasi & grace: versi lama tetap terbaca setelah `Put` versi baru; versi
  destroyed → `ErrNotFound` + payload `nil`; `Version` menolak state
  `DESTROYED`/`DISABLED`; `Put` tidak men-destroy versi; ciphertext re-seal
  roundtrip byte-identical; default vs custom CMEK replication teruji.
- Retensi (`TestPrunerListAndDelete`, `TestRetentionPolicyConfig`,
  `TestConformance`): list terurut terlama→terbaru dengan `CreatedAt`,
  destroy versi terhapus dari list, pinned read gagal, dan policy dari
  `Config` diteruskan apa adanya.
- Test watcher: event metadata-only untuk secret yang cocok, filter secret/event
  lain, old/new version, shared receive/fan-out, `stop` idempoten, `ctx` batal,
  retry setelah error `Receive` + hook `OnWatchError`, dan mode idle saat
  `Subscription` kosong.
- Integration test (`//go:build integration`) ada di `integration_test.go`;
  butuh `GOOGLE_CLOUD_PROJECT` + ADC, skip bila env tidak ada, dan tidak jalan
  di CI default. Jalankan:
  `GOOGLE_CLOUD_PROJECT=my-project go test -tags integration -run TestIntegrationGSM ./...`
- Workflow CI `.github/workflows/integration.yml` menjalankan integration test
  ini secara terjadwal/manual bila secret tersedia.

## Status TODO

- [x] `go.mod` + SDK (`cloud.google.com/go/secretmanager`, `cloud.google.com/go/pubsub/v2`, upstream)
- [x] implementasi `Name`/`Get`
- [x] `Versioner` + `Writer`
- [x] `Watcher` Pub/Sub (shared receive + fan-out + test)
- [x] conformance test + test rotasi/grace + test watcher
- [x] integration test (`//go:build integration`)
