# envguard (npm wrapper for envcheck)

Thin Node wrapper that downloads the native `envcheck` binary from
[GitHub Releases](https://github.com/ezargg64-lgtm/env-contract-validator/releases),
verifies its SHA-256 checksum, caches it, and runs it.

The npm package is named `envguard` (the name `envcheck` on npm belongs to
an unrelated package); the installed command is still `envcheck`.

Not yet published to the npm registry. Once published:

```sh
npx envguard --help
# or install globally, then run envcheck:
npm install -g envguard
envcheck --help
```

Until then, install with Cargo:
`cargo install --git https://github.com/ezargg64-lgtm/env-contract-validator`
