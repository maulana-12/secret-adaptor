# secret-adaptor

Kumpulan **adaptor pihak ketiga** untuk
[`secret-plugable-adaptor`](https://github.com/maulana-12/secret-plugable-adaptor).
Repo ini adalah rumah untuk dua jenis adaptor:

| Peran | Interface upstream | Melihat plaintext? | Lokasi |
| --- | --- | --- | --- |
| **Vault adaptor** | `secret.Adaptor` (+ capability opsional) | Tidak — hanya memindahkan ciphertext | `vault/v1/...` |
| **Module adaptor** | `secret.OpAdaptor` | Ya, hanya di dalam scope `Run` di enclave Hub | `module/v1/...` |

Core, locked-RAM enclave, envelope `spa1`, dan `KeyProvider` tetap milik
upstream. Repo ini **tidak** menyalin atau mem-fork core; setiap adaptor
mengimpor API publik upstream sebagai library.

> **Status: adaptor inti lengkap (v0.1.1) + ter-pin upstream `v0.1.5` —
> API retensi dan deklarasi secret rotasi upstream (`SecretSpecProvider`)
> tersinkron.** GSM
> (`vault/v1/google-secret`) dengan
> `Get`/`Put`/`Version`/`Watch`/`Pruner`, HashiCorp Vault KV v2
> (`vault/v1/hashicorp`) dengan `Get`/`Put`/`Version`/`Pruner`, dan JWT HS256
> (`module/v1/jwt`) dengan sign + verify + `SecretSpec` (256-bit raw)
> semuanya implemented dan lulus conformance. Uji end-to-end dengan Hub
> upstream (`e2e/`) lulus, termasuk `Hub.Prune` yang melindungi versi
> latest dan `Hub.RotateFor`/`RotateForOps` yang mengikuti spec modul;
> audit keamanan selesai, dan setiap modul adaptor punya tag rilis. Bucket
> `others`/`other` siap untuk adaptor berikutnya. Lihat
> [matriks adaptor](#matriks-adaptor).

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
│       ├── google-secret/       # GSM (implemented: Get/Put/Version/Watch/Pruner)
│       ├── hashicorp/           # HashiCorp Vault KV v2 (implemented: .../Pruner)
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
  kunci yang dipakai `Ref.Adaptor` / `hub.Execute`, jadi harus unik dan bebas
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
| `vault/v1/google-secret` | `gsm` | `Name`, `Get` | `Versioner`, `Writer`, `Watcher` (Pub/Sub), `Pruner` (destroy) | implemented |
| `vault/v1/hashicorp` | `vault` | `Name`, `Get` | `Versioner`, `Writer`, `Pruner` (soft-delete) | implemented |
| `vault/v1/others/<backend>` | pilih sendiri | `Name`, `Get` | sesuai backend | bucket |
| `module/v1/jwt` | `jwt-hs256`, `jwt-hs256-verify` | `Name`, `Run` | `SecretSpecProvider` (256-bit raw) | implemented |
| `module/v1/other/<op>` | pilih sendiri | `Name`, `Run` | — | bucket |

Catatan:

- Capability hanya ditambahkan jika backend benar-benar mendukungnya. Adaptor
  read-only dua method tetap valid.
- Module adaptor (op) boleh mendeklarasikan kebutuhan secret rotasinya lewat
  capability opsional `SecretSpecProvider` (`SecretSpec{EntropyBits, Format}`,
  dibaca sekali saat `RegisterOp`; deklarasi malformed ditolak fail-closed
  dengan `ErrInvalidSecretSpec`). Rotasi memakai spec modul lewat
  `hub.RotateFor`/`hub.RotateForOps` atau CLI `rotate --op <module>`;
  prioritas generator: `Generator` eksplisit > `SecretSpec` modul > config
  `rotate` CLI > `DefaultGenerator` (256-bit/base64url). Spesifikasi antar
  modul yang konflik format gagal closed dengan `ErrSecretSpecConflict`.
- `Rotator` tidak direncanakan untuk GSM maupun Vault KV v2: keduanya tidak
  menghasilkan nilai baru sendiri; rotasi lewat `Writer` (`hub.Rotate`).
- `Watcher` Vault tidak direncanakan karena tidak ada push native; Hub memakai
  polling `Versioner`.
- Integrasi Hub upstream (Rotate/RotateFor/RotateForOps/Relay/Rewrap/Prune +
  JWT) diuji end-to-end di
  modul `e2e/` memakai adaptor HashiCorp nyata dengan fake server KV v2 serta
  module adaptor JWT. `Hub.Prune` diuji dengan `RetentionPolicy` module dan
  wajib melindungi versi latest dari TTL; `RotateFor`/`RotateForOps` diuji
  mengikuti `SecretSpec` modul JWT (256-bit raw).

## Rotasi & transition grace period

Rotasi adalah masalah inti repo adaptor ini:

- **Dua lapis rotasi:** rotasi **nilai secret** (versi baru di backend lewat
  `Writer`/`Rotator`, dideteksi `Watcher`/`Versioner`) dan rotasi **kunci
  envelope** (`hub.Rewrap`: dual-read → reencrypt → retire dengan
  `secret.TransitionPolicy` `immediate`|`duration`, default 24 jam).
- **Grace period:** setelah versi baru dibuat, versi lama harus tetap bisa
  dibaca lewat `Ref.Version` selama window retensi. Adaptor:
  - tidak menghapus versi saat `Put`/`Rotate`/event; module hanya
    mendeklarasikan `RetentionPolicy` (`KeepVersions`/`MaxAge`, nol = nonaktif)
    lewat `Pruner.RetentionPolicy()`, lalu Hub yang mengevaluasi dan menghapus
    lewat primitif `ListVersions`/`DeleteVersion` (dibaca sekali saat
    `Register`; bound negatif ditolak);
  - versi **latest** (elemen terakhir `ListVersions`) selalu dilindungi dari
    penghapusan karena umur/TTL, bahkan bila seluruh versi sudah melewati
    `MaxAge`; `CreatedAt` yang dilaporkan harus non-decreasing (oldest-first)
    atau Hub fail-closed dengan `ErrInvalidVersionOrder`;
  - pemicu retensi: setelah `Rotate`/`Relay` sukses, ticker
    `WithPruneInterval(d)`, `hub.Prune(ctx, ref, targets...)` manual/cron, atau
    CLI `secret-adaptor prune`;
  - melayani `Get` per versi; versi hilang → error jelas + payload `nil`
    (bukan fallback ke latest);
  - tidak punya cache internal "latest"; `Version` berubah setelah rotasi;
  - menyimpan ciphertext hasil re-seal `Rewrap` byte-identical.
- **Retensi backend:** kebijakan jumlah/umur utama diatur di
  `Config.RetentionPolicy` masing-masing module dan dieksekusi Hub lewat
  `Pruner`; adaptor tidak memakai TTL native (`version_destroy_ttl` GSM /
  `delete_version_after` Vault). Bila operator tetap memasang TTL/destruction
  policy native, nilainya harus ≥ grace window karena itu penghapusan
  tambahan di luar kendali Hub.
- **JWT:** kedua op mendeklarasikan `SecretSpec` 256-bit raw (kunci HMAC
  seukuran output SHA-256), jadi rotasi kunci HMAC lewat `Writer` bisa tanpa
  generator eksplisit (`hub.RotateFor`/`hub.RotateForOps`/CLI `--op`);
  verifikasi token lama selama grace memakai dual-ref (`Ref` latest lalu
  `Ref{Version: lama}`). `VerifyOp`
  memvalidasi `exp`/`nbf` (opsional leeway, `RequireExp`, `ExpectedIssuer`,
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
pada upstream `v0.1.5`. Saat mulai mengimplementasikan adaptor:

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
   mendekompresi, atau mengubah byte `Get`/`Put`. Envelope `spa1` adalah
   monopoli Hub.
4. **Plaintext hanya di `OpAdaptor.Run`.** Akses lewat `plain.Reveal`; jangan
   `string(raw)`, `append` salinan, `json.Marshal(raw)`, atau `%s` pada raw.
   Kembalikan hasil jadi, dan fail-closed (`secret.ErrBufferDestroyed`) bila
   buffer nil/destroyed.
5. **Kunci envelope bukan urusan adaptor.** `KeyProvider` dipegang integrator;
   adaptor tidak membaca env untuk kunci envelope. Kredensial backend boleh
   memakai credential chain SDK (ADC/token Vault), tetapi harus bisa
   di-inject untuk test.
6. **Hormati `ctx`, aman konkuren, event metadata-only.** `Watch.stop` harus
   idempoten; channel tidak boleh membawa nilai secret.
7. **Versioning & grace.** Jangan hapus versi lama; layani `Ref.Version`
   eksplisit selama versi ada; versi hilang → error + payload nil; tanpa cache
   internal "latest"; retensi backend ≥ grace window.

Audit keamanan A5 memastikan kode produksi di ketiga modul adaptor tidak
mengandung `string(raw)` untuk plaintext, salinan heap plaintext, log nilai
secret, kredensial produksi hard-coded, atau import `internal/...` upstream.
`Put` hanya menyalin ciphertext opaque keluar `Reveal` lalu membersihkannya;
`jwt` hanya mengakses kunci di dalam `Reveal` dan men-decode segmen token
langsung dari byte tanpa konversi ke string.

## Menambah adaptor baru

1. Buat direktori baru langsung di bucket yang sesuai:
   - vault: `vault/v1/others/<backend>/`
   - module: `module/v1/other/<op>/`
2. Buat `go.mod` dengan module path mengikuti path repo (mis.
   `github.com/maulana-12/secret-adaptor/vault/v1/others/<backend>`), lalu
   tentukan nama package dan nama registry.
3. Implementasikan kontrak wajib, lalu tambahkan capability opsional hanya
   jika backend mendukung.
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
6. Tulis `readme.md` adaptor (registry, config, pemetaan ref, capability,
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
- Watcher GSM retry dengan exponential backoff saat `Receive` error dan
  memanggil `Config.OnWatchError`; polling `Versioner` tetap fallback.
- GSM fail-closed pada versi `DISABLED` (`ErrVersionDisabled` — akses akan
  gagal `FAILED_PRECONDITION`) dan mendukung `Config.Replication` untuk
  policy replikasi secret yang dibuat `Put` (default automatic; set
  user-managed/CMEK bila project policy menuntut).
- Retensi versi: module mendeklarasikan `Config.RetentionPolicy` dan adaptor
  menyediakan `secret.Pruner`; Hub yang mengevaluasi/menghapus (versi latest
  dilindungi dari TTL, urutan timestamp tidak valid → `ErrInvalidVersionOrder`).
  `DeleteVersion` GSM bersifat destroy ireversibel; Vault memakai soft-delete.
- Provisioning Pub/Sub/IAM dan TTL/destruction policy native backend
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
