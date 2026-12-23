# secret-adaptor

Kumpulan **adaptor pihak ketiga** untuk
[`secret-plugable-adaptor`](https://github.com/maulana-12/secret-plugable-adaptor).
Repo ini adalah rumah untuk dua jenis adaptor:

| Peran | Interface upstream | Melihat plaintext? | Lokasi |
| --- | --- | --- | --- |
| **Vault adaptor** | `secret.Adaptor` (+ `secret.VersionStore` opsional) | Tidak — hanya memindahkan ciphertext | `vault/v1/...` |
| **Module adaptor** | `secret.OpAdaptor` | Ya, hanya di dalam scope `Run` di enclave Hub | `module/v1/...` |

Core, locked-RAM enclave, envelope `spa1`, dan `KeyProvider` tetap milik
upstream. Repo ini **tidak** menyalin atau mem-fork core; setiap adaptor
mengimpor API publik upstream sebagai library.

> **Status: adaptor inti lengkap — ter-pin upstream `v0.2.0` (kontrak M7).**
> GSM (`vault/v1/google-secret`) dengan
> `Name`/`Get`/`Put`/`Rotate` + `VersionStore`, HashiCorp Vault KV v2
> (`vault/v1/hashicorp`) dengan `Name`/`Get`/`Put`/`Rotate` + `VersionStore`,
> dan JWT HS256 (`module/v1/jwt`) dengan `Name`/`Ref`/`SecretSpec`/`Lifecycle`/
> `Run` (sign + verify, 256-bit raw) semuanya implemented dan lulus
> conformance. Uji end-to-end dengan Hub upstream (`e2e/`) lulus, termasuk
> `OpCall`/`OpRunner`/`WatchResult`, `Hub.RotateFor`, `Hub.RotateNotify`,
> `Hub.Prune` (melindungi versi latest), `Relay`, dan `Rewrap` dengan
> `TransitionPolicy`. Bucket `others`/`other` siap untuk adaptor berikutnya.
> Lihat [matriks adaptor](#matriks-adaptor).

## Layout

```
.
├── readme.md
├── go.work                      # workspace untuk semua modul adaptor
├── scripts/check.sh             # build/vet/test semua modul
├── .github/workflows/
│   ├── ci.yml                   # check semua modul tanpa kredensial
│   └── integration.yml          # integration test opsional (terjadwal/manual)
├── e2e/                         # uji end-to-end dengan Hub upstream (test-only)
├── vault/
│   └── v1/
│       ├── google-secret/       # GSM (Get/Put/Rotate + VersionStore)
│       ├── hashicorp/           # HashiCorp Vault KV v2 (Get/Put/Rotate + VersionStore)
│       └── others/              # bucket: adaptor vault baru
└── module/
    └── v1/
        ├── jwt/                 # op JWT HS256 (implemented)
        └── other/               # bucket: module adaptor baru
```

Setiap direktori adaptor adalah **modul Go sendiri** (`go.mod`), punya
`readme.md`, dan didaftarkan di `go.work`. `vault/v1/others/` dan
`module/v1/other/` adalah bucket; adaptor baru diletakkan langsung di
dalamnya sebagai satu direktori = satu modul.

## Penamaan dan versi

- `v1` adalah versi major **kontrak adaptor upstream**. Selama kontraknya
  kompatibel, adaptor baru masuk ke `v1/`. Jika upstream merilis kontrak yang
  tidak kompatibel, buat `v2/`; jangan mengubah arti `v1/`.
- Nama direktori mengikuti backend/operasi. Nama registry (`Name()`) adalah
  kunci yang dipakai `Ref.Adaptor` / `Hub.Register`, jadi harus unik dan bebas
  `|`, `\r`, `\n`, `\x00`.
- Module path mengikuti path repo:
  `github.com/maulana-12/secret-adaptor/vault/v1/google-secret`.
- `vault/v1/others/` dan `module/v1/other/` adalah **bucket** untuk adaptor
  baru. Buat satu direktori adaptor langsung di dalamnya (mis.
  `vault/v1/others/aws-secrets-manager/`)—jangan bertingkat lagi dan jangan
  menaruh kode atau `go.mod` di root bucket.

## Matriks adaptor

| Path | Registry (`Name()`) | Kontrak wajib | Capability opsional | Status |
| --- | --- | --- | --- | --- |
| `vault/v1/google-secret` | `gsm` | `Name`, `Get`, `Put`, `Rotate` | `VersionStore` (destroy versi) | implemented |
| `vault/v1/hashicorp` | `vault` | `Name`, `Get`, `Put`, `Rotate` | `VersionStore` (soft-delete) | implemented |
| `vault/v1/others/<backend>` | pilih sendiri | `Name`, `Get`, `Put`, `Rotate` | sesuai backend | bucket |
| `module/v1/jwt` | `jwt-hs256`, `jwt-hs256-verify` | `Name`, `Ref`, `SecretSpec`, `Lifecycle`, `Run` | — | implemented |
| `module/v1/other/<op>` | pilih sendiri | `Name`, `Ref`, `SecretSpec`, `Lifecycle`, `Run` | — | bucket |

Catatan:

- **Vault adaptor (M7):** `Get`/`Put`/`Rotate` adalah kontrak wajib.
  `Rotate` menulis versi baru dan mengembalikan ID versi non-empty; `Put`
  hanya untuk inisialisasi awal. `VersionStore` (`ListVersions`/`DeleteVersion`)
  opsional. `Get` dan `ListVersions` untuk key absen **wajib** membungkus
  `secret.ErrSecretNotFound` dan mengembalikan `nil` bytes/slice.
- **Module adaptor (M7):** seluruh deklarasi `Name`, `Ref`, `SecretSpec`, dan
  `Lifecycle` wajib divalidasi fail-closed saat `RegisterOp`. `Ref` eksklusif
  per module per Hub: dua module dengan `Ref` sama ditolak
  `ErrDuplicateModuleRef`. `LifecyclePolicy` mengatur `MaxKeep >= 1`, `TTL >= 0`,
  `GraceTTL >= 0` (`GraceTTL > 0` bila `MaxKeep > 1`). `SecretSpec` memilih
  `raw`/`hex`/`base64url` dengan `EntropyBits > 0` kelipatan 8.
- **Alur BE:** `runner, err := hub.RegisterOp(op)` mengembalikan `OpRunner`;
  BE membuat `call := secret.NewOpCall(ctx, in)`, memanggil
  `runner.Exec(call)`, lalu membaca hasil one-shot lewat
  `call.WatchResult(fn)` (`OpResult{SecretVersion, Out}`). `hub.Execute` sudah
  dihapus.
- **Rotasi & lifecycle:** Hub memiliki `Rotate` (manual/generator),
  `RotateFor(ctx, opName, targets...)` (memakai `SecretSpec` module),
  `RotateNotify(ctx)` (TTL module → Put/Rotate + prune), `Prune(ctx, ref,
  targets...)` (memakai `LifecyclePolicy` module pemilik ref), `Relay`, dan
  `Rewrap`. Kebijakan retensi milik module adaptor, bukan vault adaptor.
- **JWT:** `SignOp` dan `VerifyOp` berbagi `DefaultRefKey` karena memakai kunci
  HMAC yang sama. Karena satu Hub hanya menerima satu module per `Ref`, proses
  yang melayani sign dan verify sekaligus menjalankan keduanya di Hub terpisah
  (atau mendaftarkan op yang dibutuhkan saja).
- Integrasi Hub upstream (Rotate/RotateFor/RotateNotify/Relay/Rewrap/Prune +
  JWT) diuji end-to-end di modul `e2e/` memakai adaptor HashiCorp nyata dengan
  fake server KV v2 serta module adaptor JWT.

## Rotasi & transition grace period

Rotasi adalah masalah inti repo adaptor ini:

- **Dua lapis rotasi:** rotasi **nilai secret** (versi baru di backend lewat
  `Adaptor.Put`/`Adaptor.Rotate` dan `VersionStore`) dan rotasi **kunci
  envelope** (`hub.Rewrap`: dual-read → reencrypt → retire dengan
  `secret.TransitionPolicy` `immediate`|`duration`, default 24 jam).
- **Grace period:** setelah versi baru dibuat, versi lama harus tetap bisa
  dibaca lewat `Ref.Version` selama window retensi. Adaptor:
  - tidak menghapus versi saat `Put`/`Rotate`; module mendeklarasikan
    `LifecyclePolicy` (`MaxKeep`/`TTL`/`GraceTTL`), lalu Hub mengevaluasi dan
    menghapus lewat primitif `VersionStore` (`ListVersions`/`DeleteVersion`);
  - versi **latest** (elemen terakhir `ListVersions`) selalu dilindungi dari
    penghapusan karena umur; `CreatedAt` yang dilaporkan harus non-decreasing
    (oldest-first) atau Hub fail-closed dengan `ErrInvalidVersionOrder`;
  - pemicu retensi: `hub.Prune(ctx, ref, targets...)` manual/cron,
    `hub.RotateNotify(ctx)` untuk TTL module, atau ticker `WithPruneInterval(d)`;
  - melayani `Get` per versi; versi hilang → error yang membungkus
    `secret.ErrSecretNotFound` + payload `nil` (bukan fallback ke latest);
  - tidak punya cache internal "latest";
  - menyimpan ciphertext hasil re-seal `Rewrap` byte-identical.
- **Retensi backend:** kebijakan jumlah/umur utama diatur di `LifecyclePolicy`
  module dan dieksekusi Hub lewat `VersionStore`; adaptor tidak memakai TTL
  native (`version_destroy_ttl` GSM / `delete_version_after` Vault). Bila
  operator tetap memasang TTL/destruction policy native, nilainya harus ≥ grace
  window karena itu penghapusan tambahan di luar kendali Hub.
- **JWT:** kedua op mendeklarasikan `SecretSpec` 256-bit raw (kunci HMAC
  seukuran output SHA-256), `Lifecycle{MaxKeep: 2, TTL: 24h, GraceTTL: 1h}`,
  dan `Ref` yang sama. `hub.RotateFor(ctx, jwt.SignOpName, targets...)`
  menghasilkan kunci 32-byte raw; verifikasi token lama selama grace memakai
  dual-ref (`Ref` latest lalu `Ref{Version: lama}`). `VerifyOp` memvalidasi
  `exp`/`nbf` (opsional leeway, `RequireExp`, `ExpectedIssuer`,
  `ExpectedAudience`); token invalid tetap `valid:false` dengan error nil.

Detail lengkap ada di knowledge base
(`.knowledges/features/adaptor-collection/rotation-and-grace.md`).

## Modul Go

Root repo **tidak** punya `go.mod`; `go.work` menyatukan modul-modul di bawah
ini untuk pengembangan lokal:

| Modul | Import path |
| --- | --- |
| GSM | `github.com/maulana-12/secret-adaptor/vault/v1/google-secret` |
| HashiCorp | `github.com/maulana-12/secret-adaptor/vault/v1/hashicorp` |
| JWT | `github.com/maulana-12/secret-adaptor/module/v1/jwt` |
| E2E (test-only) | `github.com/maulana-12/secret-adaptor/e2e` |

Rilis per modul memakai tag berprefiks path (mis.
`vault/v1/google-secret/v0.1.1`, `vault/v1/hashicorp/v0.1.1`,
`module/v1/jwt/v0.1.1`). Modul `e2e` test-only tidak dirilis sebagai library.

Adaptor baru di bucket mendapat module path mengikuti path-nya, mis.
`github.com/maulana-12/secret-adaptor/vault/v1/others/<backend>`.

Semua modul memakai Go `1.27.5`, sama dengan upstream, dan saat ini ter-pin
pada upstream `v0.2.0`. Saat mulai mengimplementasikan adaptor:

```bash
cd vault/v1/google-secret
go get github.com/maulana-12/secret-plugable-adaptor@latest
go mod tidy
```

Saat upstream merilis versi baru, naikkan pin-nya bersamaan di semua modul
dan selaraskan dokumen (lihat milestone sinkronisasi di knowledge base).

Karena root bukan modul, `go build ./...` dari root memang gagal. Jalankan
perintah di dalam direktori modul, atau pakai `scripts/check.sh`.

## Kebijakan dependensi dan keamanan

1. **API publik saja.** Adaptor hanya mengimpor package publik upstream
   (`secret`, `adaptortest`). Jangan mengimpor `internal/...` dan jangan
   menyalin kode core.
2. **SDK di modul adaptor.** SDK backend (Google Cloud, Vault) hanya boleh
   hidup di `go.mod` adaptor masing-masing. Core tetap stdlib-only.
3. **Payload opaque.** Vault adaptor tidak boleh mem-parse, mendekripsi,
   mendekompresi, atau mengubah byte `Get`/`Put`/`Rotate`. Envelope `spa1`
   adalah monopoli Hub.
4. **Plaintext hanya di `OpAdaptor.Run`.** Akses lewat `plain.Reveal`; jangan
   `string(raw)`, `append` salinan, `json.Marshal(raw)`, atau `%s` pada raw.
   Kembalikan hasil jadi, dan fail-closed (`secret.ErrBufferDestroyed`) bila
   buffer nil/destroyed.
5. **Kunci envelope bukan urusan adaptor.** `KeyProvider` dipegang integrator;
   adaptor tidak membaca env untuk kunci envelope. Kredensial backend boleh
   memakai credential chain SDK (ADC/token Vault), tetapi harus bisa
   di-inject untuk test.
6. **Hormati `ctx`, aman konkuren.** Tidak ada channel event/watch di kontrak
   M7; adaptor vault tetap aman dipanggil konkuren.
7. **Versioning & grace.** Jangan hapus versi lama saat `Put`/`Rotate`; layani
   `Ref.Version` eksplisit selama versi ada; versi hilang → error yang membungkus
   `secret.ErrSecretNotFound` + payload nil; tanpa cache internal "latest";
   retensi backend ≥ grace window.

Audit keamanan memastikan kode produksi di ketiga modul adaptor tidak
mengandung `string(raw)` untuk plaintext, salinan heap plaintext, log nilai
secret, kredensial produksi hard-coded, atau import `internal/...` upstream.
`Put`/`Rotate` hanya menyalin ciphertext opaque keluar `Reveal` lalu
membersihkannya; `jwt` hanya mengakses kunci di dalam `Reveal` dan men-decode
segmen token langsung dari byte tanpa konversi ke string.

## Menambah adaptor baru

1. Buat direktori baru langsung di bucket yang sesuai:
   - vault: `vault/v1/others/<backend>/`
   - module: `module/v1/other/<op>/`
2. Buat `go.mod` dengan module path mengikuti path repo (mis.
   `github.com/maulana-12/secret-adaptor/vault/v1/others/<backend>`), lalu
   tentukan nama package dan nama registry.
3. Implementasikan kontrak wajib (`Name`/`Get`/`Put`/`Rotate` untuk vault,
   `Name`/`Ref`/`SecretSpec`/`Lifecycle`/`Run` untuk module), lalu tambahkan
   `VersionStore` hanya jika backend mendukung.
4. Tambahkan test conformance:

   ```go
   func TestConformance(t *testing.T) {
       adaptortest.Conformance(t, New(/* config test */))
   }

   func TestConformanceOp(t *testing.T) {
       adaptortest.ConformanceOp(t, SignOp{}, []byte("sample-secret-material"))
   }
   ```

5. `go get` upstream, `go mod tidy`, lalu `go test -race ./...`.
6. Tulis `readme.md` adaptor (registry, config, pemetaan ref, kontrak,
   test plan), daftarkan modul di `go.work`, dan tambahkan baris di matriks
   root.

## Menjalankan pemeriksaan

```bash
./scripts/check.sh          # semua modul: build, vet, test -race
cd module/v1/jwt && go test -race ./...
```

`scripts/check.sh` melewati `vet`/`test` untuk modul yang belum punya file Go,
jadi repo ini tetap hijau selama tahap struktur. Skrip ini juga menjalankan
uji end-to-end `e2e/` dengan Hub upstream.

Catatan produksi:

- Vault mendukung `Config.TokenFunc` untuk token short-lived/renewable per
  request; tanpa itu `Config.Token` statis dipakai sampai adaptor dibuat ulang.
- GSM fail-closed pada versi `DISABLED`/`DESTROYED` (akses gagal) dan
  mendukung `Config.Replication` untuk policy replikasi secret yang dibuat
  `Put` (default automatic; set user-managed/CMEK bila project policy menuntut).
- Retensi versi: module mendeklarasikan `LifecyclePolicy` dan adaptor
  menyediakan `secret.VersionStore`; Hub yang mengevaluasi/menghapus (versi
  latest dilindungi, urutan timestamp tidak valid → `ErrInvalidVersionOrder`).
  `DeleteVersion` GSM bersifat destroy ireversibel; Vault memakai soft-delete.
- Provisioning IAM dan TTL/destruction policy native backend
  (`version_destroy_ttl` GSM, `max_versions`/`delete_version_after` Vault) tetap
  tanggung jawab operator; bila dipasang, set nilainya ≥ grace window.

Integration test backend asli berada di balik build tag `integration` dan
tidak berjalan di CI default. Workflow
`.github/workflows/integration.yml` menjalankannya secara terjadwal mingguan
atau manual bila secret `GOOGLE_CLOUD_PROJECT` +
`GOOGLE_APPLICATION_CREDENTIALS_JSON` (GSM) dan `VAULT_ADDR` + `VAULT_TOKEN`
(Vault; opsional `VAULT_NAMESPACE`, `VAULT_MOUNT`) tersedia; bila tidak,
step terkait dilewati.

## Referensi

- [README upstream](https://github.com/maulana-12/secret-plugable-adaptor)
- [Panduan custom adaptor](https://github.com/maulana-12/secret-plugable-adaptor/blob/main/docs/custom-adaptor.md)
- `adaptortest.Conformance` / `adaptortest.ConformanceOp`
- [Knowledge base desain upstream](https://github.com/maulana-12/secret-plugable-adaptor/tree/main/.knowledges)
