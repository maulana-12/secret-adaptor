# module/v1/jwt — JWT HS256

Status: **implemented** — `SignOp` dan `VerifyOp` lulus conformance, vektor
HS256, tamper test, fail-closed buffer, dan test grace dual-ref.

Module adaptor untuk menandatangani dan memverifikasi JWT HS256. Plaintext
adalah kunci HMAC; kunci tidak pernah keluar dari enclave.

Registry:

- `jwt-hs256` — menandatangani payload menjadi compact JWT.
- `jwt-hs256-verify` — memverifikasi signature dan mengembalikan payload.

## Kontrak

| Op | Input (`in`) | Output | Error |
| --- | --- | --- | --- |
| `jwt-hs256` | JSON object claims, atau byte apa pun | compact JWT `header.payload.signature` | `ErrBufferDestroyed`, `ErrEmptyKey`, error ctx |
| `jwt-hs256-verify` | compact JWT | payload JSON hasil verifikasi, atau `{"valid":false,"reason":"..."}` | `ErrBufferDestroyed`, `ErrEmptyKey`, error ctx |

Aturan:

- Kunci hanya diakses di `plain.Reveal`; `hmac.New(sha256.New, key)`.
- Header tetap `{"alg":"HS256","typ":"JWT"}`.
- Input non-JSON dibungkus menjadi `{"data":"<base64url>"}` supaya op menerima
  byte apa pun dan tetap lolos `ConformanceOp`.
- Verifikasi memakai `hmac.Equal` (constant-time); token invalid (malformed,
  signature salah, `alg` selain HS256, payload bukan JSON valid/object,
  klaim temporal invalid) menghasilkan `valid:false` tanpa error, bukan panic.
- Buffer nil/destroyed → `secret.ErrBufferDestroyed`; kunci kosong →
  `ErrEmptyKey` (fail-closed, dicek sebelum parsing token).
- `VerifyOp` zero value memvalidasi klaim temporal `exp` dan `nbf` bila ada
  (tanpa leeway). Field opsional: `Leeway` (toleransi clock skew),
  `ExpectedIssuer`, `ExpectedAudience` (string atau array), `RequireExp`,
  dan `Now` (clock injection untuk test). Klaim lain (mis. `iat`) tidak
  divalidasi.
- Type yang diekspor: `SignOp{}`, `VerifyOp{}` (dengan field validasi
  opsional), konstanta `SignOpName` (`jwt-hs256`), `VerifyOpName`
  (`jwt-hs256-verify`), `ErrEmptyKey`.
- Kedua op mengimplementasikan `secret.SecretSpecProvider`: `SecretSpec()`
  mendeklarasikan kebutuhan kunci rotasi **256-bit raw**
  (`secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}`) —
  ukuran kunci setara output SHA-256. Deklarasi dibaca sekali saat
  `RegisterOp` dan divalidasi fail-closed upstream (`ErrInvalidSecretSpec`);
  generasi material tetap monopoli Hub.

## Rotasi & grace period

- Rotasi kunci HMAC dilakukan lewat `hub.Rotate` (adaptor vault sebagai
  `Writer`): nilai baru adalah kunci HMAC baru.
- Karena kedua op mendeklarasikan `SecretSpec` 256-bit raw, rotasi tanpa
  generator eksplisit kini bisa memakai spec modul (urutan prioritas:
  `Generator` eksplisit > `SecretSpec` modul > `DefaultGenerator`):
  - `hub.RotateFor(ctx, ref, jwt.SignOpName, targets...)` — kunci baru
    256-bit raw;
  - `hub.RotateForOps(ctx, ref, []string{jwt.SignOpName, jwt.VerifyOpName},
    targets...)` — kedua op mendeklarasikan spec identik, jadi rekonsiliasi
    menghasilkan kunci yang sama;
  - CLI `secret-adaptor rotate --ref ... --op jwt-hs256`;
  - `hub.Rotate(ctx, ref, nil, targets...)` tetap berlaku dan memakai
    `DefaultGenerator` (base64url) — kunci lama berformat itu tetap valid
    karena HMAC menerima kunci dengan panjang apa pun.
- Karena satu `Execute` hanya menerima satu plaintext buffer, verifikasi token
  lama selama grace memakai pola **dual-ref**: coba verifikasi dengan `Ref`
  versi terbaru; jika gagal, coba `Ref{Version: <versi lama>}` selama versi
  lama masih tersedia di vault dan masih bisa dibuka Hub (mode transisi
  `duration`).
- Verifikasi multi-key dalam satu op (key set + `kid`) adalah kandidat
  lanjutan, bukan v1.

## Test

- `adaptortest.ConformanceOp(t, SignOp{}, []byte("sample-secret-material"))`.
- `ConformanceOp` juga valid untuk verify karena token invalid menghasilkan
  hasil `valid:false`, bukan error.
- Vektor uji HS256 (jwt.io), token tampered/wrong key/malformed/`alg:none`,
  payload non-JSON wrapper, buffer destroyed, kunci kosong, ctx batal, akses
  konkuren (`-race`), dan pemastian hasil tidak mengandung byte kunci.
- Validasi klaim: `exp`/`nbf` kedaluwarsa/belum berlaku, leeway, `RequireExp`,
  `iss`, `aud` string/array, tipe klaim invalid, dan payload bukan object.
- Grace: token dari kunci versi lama gagal dengan kunci baru lalu
  terverifikasi lewat `Ref{Version: lama}`; token baru terverifikasi dengan
  latest. Ini pola dual-ref di caller.
- `TestSecretSpecDeclaration`: kedua op memenuhi `secret.SecretSpecProvider`,
  mendeklarasikan `{EntropyBits: 256, Format: SecretFormatRaw}`, dan spec-nya
  lolos aturan validasi upstream (bits > 0, kelipatan 8, format dikenal).
- Uji end-to-end dengan Hub upstream di `e2e/` mencakup `Rotate` → event →
  grace dual-ref → `Rewrap` dengan `TransitionPolicy` duration, serta
  `RotateFor`/`RotateForOps` tanpa generator eksplisit yang menghasilkan
  kunci 256-bit raw sesuai spec modul.

## Status TODO

- [x] `go.mod` + upstream `secret-plugable-adaptor`
- [x] `SignOp` (`jwt-hs256`)
- [x] `VerifyOp` (`jwt-hs256-verify`)
- [x] conformance + vector test + fail-closed + grace dual-ref
- [x] `SecretSpecProvider` (256-bit raw) + uji `RotateFor`/`RotateForOps` e2e
