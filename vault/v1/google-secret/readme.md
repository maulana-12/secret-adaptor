# vault/v1/google-secret — Google Secret Manager

Status: **core implemented** — `Name`, `Get`, `Version`, `Put`, dan test
conformance/grace sudah ada. `Watcher` (Pub/Sub) belum diimplementasikan.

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
| `Watch(ctx, ref)` | pending (opsional) | Pub/Sub `SECRET_VERSION_ADDED` → `secret.EventNotify` |
| `Rotate` | tidak | GSM tidak menghasilkan nilai baru sendiri |

`Adaptor` mengimplementasikan `secret.Adaptor`, `secret.Writer`, dan
`secret.Versioner`.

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
  backend; `ErrVersionDestroyed` bila versi dalam state `DESTROYED`.
- Secret belum ada saat `Put` → `CreateSecret` (replication automatic), lalu
  retry `AddSecretVersion`. `AlreadyExists` ditoleransi untuk race.

## Rotasi & grace period

- Rotasi nilai: `hub.Rotate` → `Writer.Put` (`AddSecretVersion`) membuat versi
  baru; versi lama tetap disimpan. Deteksi perubahan: `Watcher` Pub/Sub
  `SECRET_VERSION_ADDED` (opsional, pending) dan `Versioner` polling.
- Tidak ada `Rotator`: GSM tidak menghasilkan nilai baru sendiri.
- Grace: `Get(ref.Version = <lama>)` tetap berhasil selama versi ada; versi
  yang sudah dihancurkan/kedaluwarsa → error `ErrNotFound` + payload `nil`
  (tidak fallback ke latest).
- Adaptor **tidak pernah** memanggil destroy versi. Destruction policy/TTL
  project harus ≥ grace window (disarankan minimal 24 jam atau sepanjang
  rollout aplikasi).
- Ciphertext hasil re-seal `hub.Rewrap` disimpan byte-identical sebagai versi
  baru.

## Konfigurasi

```go
type Config struct {
    ProjectID    string
    Client       Client // interface; *secretmanager.Client memenuhinya
    Subscription string // opsional, reserved untuk Watcher
}

func New(ctx context.Context, cfg Config) (*Adaptor, error)
func SecretID(key string) (string, error)
```

- Bila `Client` nil, `New` membuat `*secretmanager.Client` dengan Application
  Default Credentials; panggil `Close()` saat shutdown.
- Bila `Client` di-inject (fake/emulator), adaptor tidak menutupnya.
- Tidak ada kunci envelope di sini: itu milik `KeyProvider` Hub.

## Test

- `adaptortest.Conformance(t, adaptor)` lulus dengan fake client in-memory
  (`gsm_test.go`).
- Unit test pemetaan `Ref` → `SecretID`/resource name, versi eksplisit,
  `NotFound` + payload `nil`, `Version` berubah setelah rotasi, buffer
  destroyed, `ctx` batal, dan akses konkuren (`-race`).
- Rotasi & grace: versi lama tetap terbaca setelah `Put` versi baru; versi
  destroyed → `ErrNotFound` + payload `nil`; `Put` tidak men-destroy versi;
  ciphertext re-seal roundtrip byte-identical.
- Integration test (build tag `integration`) belum ditambahkan; rencananya
  hanya jika `GOOGLE_CLOUD_PROJECT` tersedia dan tidak jalan di CI default.

## TODO

- [x] `go.mod` + SDK (`cloud.google.com/go/secretmanager`, upstream)
- [x] implementasi `Name`/`Get`
- [x] `Versioner` + `Writer`
- [ ] `Watcher` Pub/Sub (opsional; butuh `cloud.google.com/go/pubsub`)
- [x] conformance test + test rotasi/grace
- [ ] integration test (`//go:build integration`)
