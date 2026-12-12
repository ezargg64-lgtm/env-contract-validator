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
$ envcheck   # with a broken .env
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
  password (including a password embedded in a URL like
  `postgres://user:pass@host`) in an env file that `.gitignore` does
  **not** cover is an error. Inside a git repository, git itself decides
  (`git check-ignore` / `git ls-files`), so `!` negations are honoured and
  a **tracked** env file is an error even if `.gitignore` matches it;
  outside a repository an ordered pattern parser (last match wins,
  subdirectory patterns like `config/.env` / `config/`) is the fallback.
  Secrets are masked in output (`sk****`, at most 2 leading characters),
  never printed in full — including in parse errors.
- **Placeholders**: exact placeholder values (`changeme`, `TODO`, `null`,
  `undefined`, `your-api-key-here`, …) do not satisfy a required variable.
  Placeholder matching is exact, never substring, so a real key that merely
  contains `test` or `EXAMPLE` is still detected as a secret.
- **Malformed lines are errors** (missing `=`, invalid key, unterminated
  quote, garbage after a closing quote), reported with line numbers.

## Schema format

One variable per line: `KEY=type:required` or `KEY=type:optional`
(no suffix = required). `#` starts a comment, including inline:
`PORT=port:required # komentar`. Duplicate keys are rejected.

## Usage

```console
envcheck [--env <path>] [--schema <path>] [--gitignore <path>]
```

Defaults: `.env`, `.env.schema`, and the nearest `.gitignore` at or above
the env file (fallback only — inside a git repo git decides, see above).
`--flag=<path>` form is supported; repeating a flag is an error.
Input files are capped at 1 MiB and printed findings at 100 lines
(the rest are summarized). Exit codes: `0` valid, `1` validation errors,
`2` usage/IO error — drop it into CI or a pre-commit hook as-is.

## Kenapa? (Why)

Masalah `.env` yang salah itu berulang: variabel lupa diset di Vercel,
port di luar range, URL typo, atau secret tidak sengaja ter-commit.
`envcheck` menyelesaikan satu masalah itu dengan satu binary kecil.

## License

MIT
