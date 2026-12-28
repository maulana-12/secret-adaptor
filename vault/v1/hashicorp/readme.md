# vault/v1/hashicorp — HashiCorp Vault (KV v2)

Status: **implemented** — `Name`, `Get`, `Put`, `Rotate`, `VersionStore`
(`ListVersions`/`DeleteVersion`) lulus conformance, roundtrip biner,
versi/grace, fail-closed, dan test retensi.

Adaptor vault untuk [HashiCorp Vault](https://developer.hashicorp.com/vault)
dengan secret engine **KV v2**. Registry name: `vault`.

## Kontrak

| Method | Status | Perilaku |
| --- | --- | --- |
| `Name()` | implemented | `vault` |
| `Get(ctx, ref)` | implemented | baca KV v2; payload envelope dikembalikan apa adanya; key/versi absen → `ErrNotFound` (membungkus `secret.ErrSecretNotFound`) + payload `nil` |
| `Put(ctx, ref, buf)` | implemented | inisialisasi awal: tulis versi baru; ciphertext dikirim apa adanya |
| `Rotate(ctx, ref, buf)` | implemented | tulis versi baru; mengembalikan ID versi yang dibuat Vault; versi lama tidak dihapus |
| `ListVersions(ctx, ref)` | implemented | metadata versi aktif, terurut terlama→terbaru + `CreatedAt` (UTC); key absen → `nil` slice + `ErrNotFound` (membungkus `secret.ErrSecretNotFound`) |
| `DeleteVersion(ctx, ref, v)` | implemented | soft-delete KV v2 (`/delete/<key>`, body `versions`); versi tak dikenal gagal tanpa efek samping |

`Adaptor` mengimplementasikan `secret.Adaptor` dan `secret.VersionStore`.
Tidak ada `Watcher` maupun `Version`; versi baru dilaporkan oleh `Rotate` dan
dapat dibaca lewat `ListVersions`.

Error sentinel yang diekspor:

- `ErrNotFound` — secret atau versi yang diminta tidak ada/terhapus/expired;
  payload selalu `nil` (tidak fallback ke latest); membungkus
  `secret.ErrSecretNotFound`.
- `ErrInvalidRef` — key/version/mount tidak valid.
- `ErrInvalidPayload` — field `value` hilang/bukan string/bukan base64 valid,
  atau metadata tidak punya versi yang valid.
- `secret.ErrBufferDestroyed` — buffer `Put`/`Rotate` nil atau sudah
  dihancurkan.

## Konfigurasi

```go
type Config struct {
    Address    string
    Token      string
    TokenFunc  func(ctx context.Context) (string, error) // opsional, per-request
    Namespace  string
    Mount      string // default "secret"
    HTTPClient *http.Client
}

func New(cfg Config) (*Adaptor, error)
```

- `Address` wajib. `Token` dan `Namespace` di-set eksplisit dari config,
  **bukan** dibaca diam-diam dari `VAULT_TOKEN`/`VAULT_NAMESPACE`; env
  tersebut di-override (termasuk namespace dikosongkan bila config kosong).
- `TokenFunc` opsional untuk token short-lived/renewable: dipanggil pada
  setiap `Get`/`Put`/`Rotate`/`ListVersions`/`DeleteVersion`, lalu token
  diterapkan ke clone client per-request sehingga aman konkuren dan tidak
  memutasi client bersama. Jika diisi, `Token` statis diabaikan; error atau
  token kosong gagal-closed sebelum menghubungi Vault.
- `HTTPClient` opsional untuk TLS/proxy kustom atau test (`httptest`).
- `Mount` boleh berisi slash (mis. `team/kv`); leading/trailing slash
  dinormalisasi. Mount kosong memakai `secret`.

## Pemetaan

- `ref.Key` → path di mount, mis. `service/jwt-key`. Setiap segmen di-escape
  dengan `url.PathEscape` sambil mempertahankan `/`; key kosong, leading/
  trailing `/`, segmen kosong/`.`/`..`, atau karakter kontrol ditolak dengan
  `ErrInvalidRef`.
- `ref.Version` → nomor versi KV v2 positif dalam desimal kanonik (mis. `1`,
  bukan `01`); kosong berarti versi terbaru. Versi invalid → `ErrInvalidRef`.
- Payload disimpan di field `value` sebagai **base64 standar** (dengan
  padding) agar byte envelope (yang bisa biner) roundtrip byte-identical:

  ```json
  { "data": { "value": "c3BhMXwxfC4uLg==" } }
  ```

- `Get` membaca `data.data.value`, decode base64, kembalikan byte apa adanya
  (termasuk payload kosong non-nil). `Ref.Version` eksplisit dikirim sebagai
  query `?version=<v>`.
- `Put`/`Rotate` menulis `POST /v1/<mount>/data/<key>` dengan body
  `{"data":{"value":<base64>}}`; byte dibaca lewat `Buffer.Reveal` lalu
  disalin keluar scope. Semua versi lama dibiarkan utuh. `Rotate`
  mengembalikan `data.version` dari respons (fallback membaca
  `current_version` metadata bila server kompatibel tidak menyertakannya).

## Rotasi & grace period

- Rotasi nilai: `hub.Rotate`/`hub.RotateFor` → `Adaptor.Rotate` menulis versi
  baru; tidak ada `Watcher` (tidak ada push native) maupun `Rotator` (KV v2
  tidak self-rotate).
- Grace: `Get` dengan `?version=<lama>` tetap berhasil selama versi ada;
  versi yang sudah dihapus/destroyed/kedaluwarsa → `ErrNotFound` + payload
  `nil` (tidak fallback ke latest).
- Retensi versi: module mendeklarasikan `LifecyclePolicy`
  (`MaxKeep`/`TTL`/`GraceTTL`); adaptor hanya menyediakan primitif
  `ListVersions`/`DeleteVersion` (soft-delete KV v2) dan Hub yang memutuskan
  serta mengeksekusi penghapusan (`Hub.Prune`/`Hub.RotateNotify`), bukan
  `delete_version_after` metadata Vault. `ListVersions` mengabaikan versi
  terhapus/destroyed; versi latest selalu dilindungi dari penghapusan karena
  umur, dan timestamp yang mundur membuat Hub fail-closed
  (`ErrInvalidVersionOrder`).
- Bila operator tetap memasang `max_versions`/`delete_version_after` native,
  setel ≥ grace window karena itu penghapusan tambahan di luar kendali Hub.
- Ciphertext hasil re-seal `hub.Rewrap` disimpan byte-identical sebagai versi
  baru di field `value` (base64). Sejak upstream v0.2.1 rewrap bersifat
  persisten: Hub **selalu** menulis envelope ter-enkripsi-ulang ke backend
  sebagai versi baru (nilai secret tidak berubah) sebelum mempromosikan
  kunci baru; kegagalan tulis backend membatalkan transisi tanpa mengubah
  state.

## Test

- `adaptortest.Conformance(t, adaptor)` dengan fake server KV v2 (`httptest`)
  yang meniru `/v1/<mount>/data/<key>` dan `/v1/<mount>/metadata/<key>`,
  termasuk `Rotate` dan `VersionStore`.
- Unit test pemetaan path/mount/versi, base64 biner, payload kosong, error 404,
  payload tersimpan invalid, ref invalid tanpa memanggil backend, isolasi
  env/token/namespace, custom HTTP client, buffer destroyed, ctx cancel,
  `TokenFunc` per-request/fail-closed/konkuren, dan akses konkuren (`-race`).
- Rotasi & grace: `Get ?version=<lama>` setelah `Rotate` versi baru,
  `Rotate` mengembalikan versi baru, `Put`/`Rotate` tidak pernah memanggil
  delete, tiga versi tetap ada, versi terhapus/destroyed/missing →
  `ErrNotFound` (membungkus `secret.ErrSecretNotFound`) + payload nil,
  ciphertext re-seal roundtrip byte-identical.
- Integration test (`//go:build integration`) membutuhkan `VAULT_ADDR` dan
  `VAULT_TOKEN` (`VAULT_NAMESPACE`, `VAULT_MOUNT` opsional); skip bila env
  tidak ada:

  ```bash
  VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root \
    go test -tags integration -run TestIntegrationVaultKVv2 ./...
  ```

- Retensi (`TestVersionStoreListAndDelete`): `ListVersions` terurut terlama→terbaru
  dengan `CreatedAt`, versi yang di-soft-delete/destroyed tidak ter-list,
  pinned read gagal `ErrNotFound` + payload nil, delete versi tak dikenal gagal
  tanpa efek samping, dan key absen mengembalikan `nil` slice + `ErrNotFound`.
- Uji end-to-end Hub upstream (`e2e/`) memakai adaptor ini bersama fake server
  KV v2 untuk `Rotate`/`Relay`/`Rewrap` + grace period, `RotateFor`/
  `RotateNotify`, dan `Hub.Prune` (`TestEndToEndHubPruneProtectsLatest`: latest
  dilindungi meski semua versi melewati `GraceTTL`).

## Status TODO

- [x] `go.mod` + SDK `github.com/hashicorp/vault/api` + upstream `v0.2.1`
- [x] implementasi `Name`/`Get`/`Put`/`Rotate`
- [x] `VersionStore` (`ListVersions`/`DeleteVersion`)
- [x] conformance test + test rotasi/grace + fail-closed
