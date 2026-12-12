# envcheck — Env Contract Validator

Validate a `.env` file against a `.env.schema` contract before your app
crashes at 2 a.m. because `PORT=banana`.

One small Rust binary, **zero dependencies**, fast enough for CI and
pre-commit hooks.

## Install (one command)

```sh
cargo install --git https://github.com/ezargg64-lgtm/env-contract-validator
```

## Quick start

Write the contract once, commit it (it contains no secrets):

```ini
# .env.schema
DATABASE_URL=url:required
PORT=port:required
DEBUG=bool:optional
ADMIN_EMAIL=email:optional
API_KEY=string:required
```

Then check your local `.env` against it:

```sh
envcheck
# OK     .env matches .env.schema (0 warning(s))
```

Broken env? You get one line per problem and a non-zero exit code:

```console
$ envcheck --env examples/.env.bad --schema examples/.env.schema
ERROR  DATABASE_URL: url: not a valid URL (expected scheme://host[:port][/path])
ERROR  PORT: port: not a valid port (1-65535)
ERROR  DEBUG: bool: not a boolean (true/false/1/0/yes/no)
WARN   EXTRA_THING: not in schema (unknown variable)
FAIL   3 error(s), 1 warning(s)
```

## What it checks

- **Missing / empty required variables**
- **Types**: `string`, `url`, `port` (1–65535), `int`, `bool`, `email`
- **Unknown variables** not present in the schema (warning)
- **Duplicate definitions** (warning, last value wins)
- **Secret-commit risk**: a value that looks like a real API key / token /
  password in an env file that `.gitignore` does **not** cover is an error.
  Secrets are always masked in output (`sk****ef`), never printed in full.
  Placeholders like `your-api-key-here` or `changeme` are ignored.

## Schema format

One variable per line: `KEY=type:required` or `KEY=type:optional`
(no suffix = required). `#` starts a comment.

## Usage

```console
envcheck [--env <path>] [--schema <path>] [--gitignore <path>]
```

Defaults: `.env`, `.env.schema`, and `.gitignore` next to the env file.
Exit codes: `0` valid, `1` validation errors, `2` usage/IO error —
drop it into CI or a pre-commit hook as-is.

## Kenapa? (Why)

Masalah `.env` yang salah itu berulang: variabel lupa diset di Vercel,
port di luar range, URL typo, atau secret tidak sengaja ter-commit.
`envcheck` menyelesaikan satu masalah itu dengan satu binary kecil.

## License

MIT
