# e2e — Integrasi dengan Hub upstream

Status: **implemented** — uji end-to-end memakai `secret.Hub` asli dari
`secret-plugable-adaptor`, tanpa kredensial produksi.

Modul ini adalah modul Go test-only (`github.com/maulana-12/secret-adaptor/e2e`)
yang merangkai adaptor nyata dengan Hub upstream:

- `vault/v1/hashicorp` sebagai vault adaptor default, diarahkan ke fake server
  KV v2 (`httptest`) sehingga tidak butuh Vault asli.
- `module/v1/jwt` (`jwt-hs256` dan `jwt-hs256-verify`) sebagai module adaptor.
- `adaptortest.FakeAdaptor` upstream sebagai adaptor kedua untuk alur
  `Relay`.
- `secret.FileKeyProvider` dengan file kunci envelope sementara (mode `0600`).

## Skenario

- `TestEndToEndRotateJWTGraceAndDurationRewrap`
  1. `Hub.Rotate` pertama membuat secret di Vault dan mem-publikasikan event
     metadata-only; JWT ditandatangani dan diverifikasi lewat Hub.
  2. `Hub.Rotate` kedua menulis versi baru tanpa menghapus versi lama; event
     berisi `OldVersion`/`NewVersion`; token lama gagal dengan kunci terbaru
     tetapi tetap terverifikasi lewat `Ref{Version: "1"}` (grace period).
  3. `Hub.Rewrap` dengan `TransitionPolicy{Mode: TransitionDuration}`:
     cache terbaru di-seal ulang dengan kunci envelope baru, versi lama tetap
     bisa di-refresh dan dibuka dalam mode dual-read selama window, lalu
     gagal closed (`secret.ErrKeyNotFound`) setelah window habis dan kunci
     lama di-wipe. Jumlah versi backend tetap dua.
- `TestEndToEndRelayVaultAndFakeAdaptor`
  - `Hub.Relay` dua arah Vault ↔ fake adaptor menyalin ciphertext `spa1`
    byte-identical, dan token tetap terverifikasi dari tujuan relay.

## Menjalankan

```bash
cd e2e
go test -race -v ./...
```

`./scripts/check.sh` dari root ikut menjalankan modul ini. Tidak ada build tag
atau secret CI yang dibutuhkan.
