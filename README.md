<div align="center">

<img src="assets/logo.svg" width="96" height="96" alt="envcheck logo">

# envcheck

**Validasi file `.env` terhadap kontrak `.env.schema` sebelum aplikasimu
crash jam 2 pagi gara-gara `PORT=banana`. Satu binary, nol dependensi.**

[![CI](https://github.com/ezargg64-lgtm/env-contract-validator/actions/workflows/ci.yml/badge.svg)](https://github.com/ezargg64-lgtm/env-contract-validator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-24B3A7.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-zero--dependency-0E4440.svg)](Cargo.toml)
[![Version](https://img.shields.io/badge/version-0.2.1-F2AA31.svg)](Cargo.toml)

</div>

<img src="assets/demo.svg" width="100%" alt="Demo terminal envcheck: env valid OK, env rusak FAIL dengan secret ter-mask">

## Kenapa envcheck?

Masalah `.env` yang salah itu berulang: variabel lupa diset di Vercel,
port di luar range, URL typo, placeholder `changeme` lolos ke production,
atau secret tidak sengaja ter-commit. `envcheck` menyelesaikan tepat
masalah itu — binary Rust kecil tanpa dependensi eksternal, cukup cepat
untuk CI dan pre-commit hook.

Idenya sederhana: tulis kontraknya sekali di `.env.schema`, commit file
itu (isinya tidak ada secret), lalu periksa `.env` lokalmu terhadapnya
kapan pun.

## Fitur

- **Variabel wajib** yang hilang atau kosong langsung error
- **Tipe**: `string`, `url`, `port` (1–65535), `int`, `bool`, `email` —
  termasuk URL IPv6 dan skema seperti `mongodb+srv`
- **Variabel tak dikenal** (tidak ada di schema) dan **duplikat** jadi warning
- **Deteksi risiko secret ter-commit**: nilai yang mirip API key, token,
  password — termasuk password yang tertanam di URL seperti
  `postgres://user:pass@host` — di file env yang tidak tercakup
  `.gitignore` adalah error
- **Placeholder tidak memenuhi variabel wajib**: `changeme`, `TODO`,
  `your-api-key-here` dan sejenisnya ditolak. Pencocokan placeholder
  eksak, bukan substring, jadi key asli yang kebetulan mengandung kata
  `test` tetap terdeteksi sebagai secret
- **Baris rusak adalah error**, bukan diam-diam diabaikan: tanpa `=`,
  kunci tidak valid, quote tak tertutup, sampah setelah quote penutup —
  semua dilaporkan dengan nomor baris
- Exit code jelas untuk scripting: `0` valid, `1` error validasi,
  `2` error pemakaian/IO

## Instalasi

### Cargo (satu perintah)

```sh
cargo install --git https://github.com/ezargg64-lgtm/env-contract-validator
```

### npx (wrapper Node)

Wrapper di [`npm/`](npm/) mengunduh binary native dari GitHub Releases,
memverifikasi checksum SHA-256-nya, lalu menjalankannya. Nama paket npm-nya
**`envguard`** (nama `envcheck` di npm sudah dipakai paket lain), sedangkan
nama binary/perintahnya tetap `envcheck`. Paketnya **belum terpublish ke
registry npm**, jadi untuk sekarang jalankan dari clone repo; setelah
terpublish perintahnya `npx envguard` (install global: `npm i -g envguard`,
lalu perintahnya tetap `envcheck`):

```sh
git clone https://github.com/ezargg64-lgtm/env-contract-validator
node env-contract-validator/npm/bin/envcheck.js --help
```

Binary release tersedia di [GitHub Releases](https://github.com/ezargg64-lgtm/env-contract-validator/releases)
beserta `SHA256SUMS`; jalur unduh wrapper sudah aktif dan terverifikasi.

### Dari source

```sh
git clone https://github.com/ezargg64-lgtm/env-contract-validator
cd env-contract-validator
cargo build --release   # binary di target/release/envcheck
```

## Cara pakai

Tulis kontraknya:

```ini
# .env.schema
DATABASE_URL=url:required
PORT=port:required
DEBUG=bool:optional
ADMIN_EMAIL=email:optional
API_KEY=string:required
```

Lalu periksa `.env` kamu:

```console
$ envcheck
OK     .env matches .env.schema (0 warning(s))
```

Env rusak? Satu baris per masalah, exit code non-zero:

```console
$ envcheck
ERROR  PORT: port: not a valid port (1-65535)
ERROR  DEBUG: bool: not a boolean (true/false/1/0/yes/no)
ERROR  API_KEY: missing required variable (string)
WARN   EXTRA_THING: not in schema (unknown variable)
FAIL   3 error(s), 1 warning(s)
```

Contoh siap jalan ada di [`examples/`](examples/):

```sh
envcheck --env examples/.env.example --schema examples/.env.schema
```

### Format schema

Satu variabel per baris: `KEY=type:required` atau `KEY=type:optional`
(tanpa suffix berarti required). `#` memulai komentar, termasuk inline:
`PORT=port:required # komentar`. Kunci duplikat ditolak.

### Opsi CLI

```console
envcheck [--env <path>] [--schema <path>] [--gitignore <path>]
```

Default: `.env`, `.env.schema`, dan `.gitignore` terdekat di atau di atas
file env. Bentuk `--flag=<path>` didukung; flag berulang adalah error.
File input dibatasi 1 MiB dan finding tercetak dibatasi 100 baris
(sisanya diringkas). Cocok langsung dipasang di CI atau pre-commit hook.

## Keamanan

- **Secret tidak pernah dicetak utuh** — selalu ter-mask (`sk****`,
  maksimal 2 karakter awal), termasuk di pesan error parsing.
- Di dalam repo git, **git yang memutuskan** apakah file env ter-ignore
  atau tracked (`git check-ignore` / `git ls-files`). Negasi `!` di
  `.gitignore` dihormati, dan file env yang sudah **tracked** adalah
  error walau `.gitignore` cocok dengannya — `.gitignore` tidak bisa
  melindungi file yang sudah ter-commit.
- Di luar repo git, parser pola `.gitignore` berurutan (pola terakhir
  yang cocok menentukan, termasuk pola subdirektori seperti
  `config/.env`) jadi fallback.
- Output disanitasi dari karakter kontrol, jadi nama kunci jahat tidak
  bisa menyamarkan baris `ERROR` di log CI.

`envcheck` memeriksa risiko secret ter-commit, bukan menggantikan
secret manager. Kalau secret sudah terlanjur ter-commit, rotasi
secret-nya — menghapus dari repo saja tidak cukup.

## Pengembangan

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Test mencakup kasus adversarial: negasi `.gitignore`, bypass
placeholder, password di URL, IPv6, email multi-`@`, BOM, quote rusak,
schema duplikat.

## Kontribusi

Issue dan pull request diterima. Untuk perubahan perilaku, sertakan
test yang membuktikan kasusnya — repo ini lahir dari audit adversarial,
jadi kasus tepi adalah mata uangnya.

## Lisensi

MIT — lihat [LICENSE](LICENSE).
