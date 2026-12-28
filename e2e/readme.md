# e2e — Integrasi dengan Hub upstream

Status: **implemented** — uji end-to-end memakai `secret.Hub` asli dari
`secret-plugable-adaptor v0.2.1` (kontrak M7 + remediasi audit 2026-12-28),
tanpa kredensial produksi.

Modul ini adalah modul Go test-only (`github.com/maulana-12/secret-adaptor/e2e`)
yang merangkai adaptor nyata dengan Hub upstream:

- `vault/v1/hashicorp` sebagai vault adaptor default, diarahkan ke fake server
  KV v2 (`httptest`) sehingga tidak butuh Vault asli.
- `module/v1/jwt` (`jwt-hs256` dan `jwt-hs256-verify`) sebagai module adaptor.
  Karena keduanya berbagi `Ref`, test menjalankan sign dan verify di dua Hub
  terpisah yang menunjuk vault dan envelope key yang sama.
- `adaptortest.FakeAdaptor` upstream sebagai adaptor kedua untuk alur
  `Relay`.
- `secret.FileKeyProvider` dengan file kunci envelope sementara (mode `0600`).
- `adaptortest.NewFakeOpAdaptor` untuk module uji lifecycle pruning.

## Skenario

- `TestEndToEndRotateForUsesModuleSecretSpec`
  - `hub.RotateFor(ctx, jwt.SignOpName, hashicorp.RegistryName)` tanpa
    generator eksplisit: kunci yang di-generate Hub mengikuti `SecretSpec`
    modul — 256-bit raw (32 byte, diverifikasi lewat probe op metadata-only),
    token tetap bisa ditandatangani/diverifikasi, token lama gagal di latest
    tetapi lolos lewat `Ref{Version: "1"}`, dan nama op yang tidak dikenal
    gagal closed dengan `ErrOpNotFound`.
- `TestEndToEndRotateJWTGraceAndDurationRewrap`
  1. `Hub.RotateFor` pertama membuat secret di Vault dan mem-publikasikan event
     metadata-only; JWT ditandatangani dan diverifikasi lewat Hub
     (`OpCall` + `OpRunner.Exec` + `WatchResult`).
  2. `Hub.RotateFor` kedua menulis versi baru tanpa menghapus versi lama; event
     berisi `OldVersion`/`NewVersion`; token lama gagal dengan kunci terbaru
     tetapi tetap terverifikasi lewat `Ref{Version: "1"}` (grace period).
  3. `Hub.Rewrap` dengan `TransitionPolicy{Mode: TransitionDuration}`
     (upstream v0.2.1, rewrap persisten): envelope ter-enkripsi-ulang ditulis
     ke backend sebagai **versi baru** (nilai secret tidak berubah) sebelum
     kunci baru dipromosikan — backend latest ter-seal kunci baru, token
     pra-rewrap identik dengan token pasca-rewrap, dan retensi module
     (`MaxKeep`) memangkas versi terlama. Selama window, latest melayani
     `Refresh` + `Exec` seperti biasa; setelah window kunci lama di-wipe dari
     keyring tetapi secret **tetap terbaca** dari envelope yang ter-persist
     (fail-closed hanya untuk envelope versi lama).
- `TestEndToEndRelayVaultAndFakeAdaptor`
  - `Hub.Relay` dua arah Vault ↔ fake adaptor menyalin ciphertext `spa1`
    byte-identical, dan token tetap terverifikasi dari tujuan relay.
- `TestEndToEndHubPruneProtectsLatest`
  - `Hub.Prune(ctx, ref)` memakai `LifecyclePolicy{MaxKeep: 2, GraceTTL: 1h}`
    milik module pemilik ref pada adaptor HashiCorp nyata: versi di luar count
    window dan yang melewati `GraceTTL` dihapus, tetapi versi latest tetap
    dilindungi meskipun semua versi sudah lebih tua; pinned read versi terhapus
    gagal `ErrNotFound` yang membungkus `secret.ErrSecretNotFound`.

## Menjalankan

```bash
cd e2e
go test -race -v ./...
```

`./scripts/check.sh` dari root ikut menjalankan modul ini. Tidak ada build tag
atau secret CI yang dibutuhkan.
