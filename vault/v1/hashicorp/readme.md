# vault/v1/hashicorp — HashiCorp Vault (KV v2)

Status: **planned** (belum ada implementasi).

Adaptor vault untuk [HashiCorp Vault](https://developer.hashicorp.com/vault)
dengan secret engine **KV v2**. Registry name: `vault`.

## Kontrak

| Method | Status | Perilaku |
| --- | --- | --- |
| `Name()` | wajib | `vault` |
| `Get(ctx, ref)` | wajib | baca KV v2; payload envelope dikembalikan apa adanya |
| `Version(ctx, ref)` | planned | `data.current_version` dari endpoint metadata |
| `Put(ctx, ref, buf)` | planned | tulis versi baru; ciphertext dikirim apa adanya |
| `Watch` | tidak | Vault tidak punya push native; Hub memakai polling `Versioner` |
| `Rotate` | tidak | KV v2 tidak menghasilkan nilai baru sendiri |

## Pemetaan

- `ref.Key` → path di mount, mis. `service/jwt-key`.
- `ref.Version` → nomor versi KV v2; kosong berarti versi terbaru.
- Payload disimpan di field `value` sebagai **base64** agar byte envelope
  (yang bisa biner) roundtrip byte-identical:

  ```json
  { "data": { "value": "c3BhMXwxfC4uLg==" } }
  ```

- `Get` membaca `data.data.value`, decode base64, kembalikan byte apa adanya.
- `Put` menulis `POST /v1/<mount>/data/<key>` dan memakai `data.version`
  dari respons sebagai versi baru.
- `Version` membaca `GET /v1/<mount>/metadata/<key>` → `data.current_version`.

## Rotasi & grace period

- Rotasi nilai: `hub.Rotate` → `Writer.Put` menulis versi baru; `Versioner`
  melaporkan `current_version` untuk polling. Tidak ada `Watcher` (tidak ada
  push native) maupun `Rotator` (KV v2 tidak self-rotate).
- Grace: `Get` dengan `?version=<lama>` harus tetap berhasil selama versi ada;
  versi yang sudah dihapus/kedaluwarsa → error jelas + payload `nil`
  (jangan fallback ke latest).
- Adaptor **tidak pernah** menghapus versi. Retensi diatur di metadata secret:
  `max_versions` (default 10) dan `delete_version_after` harus ≥ grace window
  (atau `delete_version_after` tidak diset), agar versi lama tidak hilang
  sebelum rollout selesai.
- Ciphertext hasil re-seal `hub.Rewrap` disimpan byte-identical sebagai versi
  baru di field `value` (base64).

## Konfigurasi (rencana)

```go
type Config struct {
    Address    string
    Token      string
    Namespace  string
    Mount      string // default "secret"
    HTTPClient *http.Client
}
```

Token/namespace di-inject lewat config, bukan dibaca diam-diam dari env.
Dukungan `TokenSource` bisa ditambahkan untuk auth yang berputar.

## Test

- `adaptortest.Conformance(t, adaptor)` dengan server KV v2 palsu (`httptest`).
- Unit test pemetaan path, base64, versi, dan error 404.
- Integration test (build tag `integration`) hanya jika `VAULT_ADDR` dan
  `VAULT_TOKEN` tersedia.
- Rotasi & grace: baca `?version=<lama>` setelah `Put` versi baru, `Version` =
  `current_version`, versi terhapus → error + payload nil, `Put` tidak
  menghapus versi, ciphertext re-seal roundtrip byte-identical.

## TODO

- [ ] `go.mod` + `go get` SDK
- [ ] implementasi `Name`/`Get`
- [ ] `Versioner` + `Writer`
- [ ] conformance test + test rotasi/grace
