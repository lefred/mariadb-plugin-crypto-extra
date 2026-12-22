# AI Changes

This file tracks changes made to this repository by an AI assistant.

## 2026-12-22 — claude-opus-5-5 (Claude Code)

Switched the build to the MariaDB Foundry external-plugin SDK, modelled on
`mariadb-plugin-gtid-info`.

- **`CMakeLists.txt`**: Standalone project using
  `find_package(mariadb-plugin)` + `MARIADB_ADD_PLUGIN(... AUTHOR VERSION
  DESCRIPTION LINK_LIBRARIES ...)` and `include(CPack)`. OpenSSL is found via
  `find_package(OpenSSL COMPONENTS Crypto)` and libargon2 via
  `find_path`/`find_library`, since the CI cannot pass `-DWITH_SSL`. The
  legacy in-tree `MYSQL_ADD_PLUGIN` path is kept as a fallback.
- **`crypto_extra.cc`**: Plugin author, version and hex version now come
  from `PLUGIN_AUTHOR`, `PLUGIN_VERSION` and `PLUGIN_HEX_VERSION` (set by
  CMake, with defaults). The hex version changed from `0x0100` to `0x0200`
  to match `0.2.0`.
- **`.github/workflows/build-foundry.yml`** (replaces `build.yml`): Uses
  `lefred/mariadb-plugin-ci` `build-plugin-new.yml@v1`, with argon2 and
  OpenSSL dev packages added through `extra_packages_deb`/`extra_packages_rpm`,
  and runs the `crypto_extra` mtr suite.
- **`mysql-test/crypto_extra/`**: Moved to the standard suite layout
  (`t/basic.test`, `r/basic.result`) and added `suite.pm`, which skips the
  suite when `CRYPTO_EXTRA_SO` is unset or on the embedded server.

## 2026-07-27 — claude-sonnet-5 (Claude Code)

Follow-up fixes from a code review of `crypto_extra.cc`.

- **`crypto_extra.cc`**: `get_cipher()` now rejects AEAD ciphers (e.g.
  `aes-256-gcm`, `chacha20-poly1305`) by checking
  `EVP_CIPHER_flags() & EVP_CIPH_FLAG_AEAD_CIPHER`. `Item_func_raw_cipher`
  never manages an authentication tag (no `EVP_CTRL_GET_TAG`/`SET_TAG`), so
  previously an AEAD cipher name would silently produce ciphertext missing
  its tag on encrypt, and would fail to decrypt. `CRYPTO_ENCRYPT`/
  `CRYPTO_DECRYPT` (and the `_IV` variants) now return `NULL` for such
  cipher names instead.
- **`crypto_extra.cc`**: Removed the redundant `parameters_end == 0` check
  in `Item_func_argon2id_verify::val_bool` — the preceding
  `sscanf(...) != 4` check already guarantees the trailing `%n` fired, and
  `parameters_end` was otherwise unused. Dropped the `%n` specifier and the
  variable entirely.
- **`crypto_extra.cc`**: Added a comment on
  `Item_func_argon2id_hash::fix_length_and_dec` explaining the derivation
  of the `max_length = 256` constant (worst case PHC string at the
  documented caps is ~150 bytes).
- **`README.md`**: Documented that the Argon2id override caps (256 MiB /
  16 lanes / 10 iterations) are memory- and CPU-hard and that `EXECUTE`
  on `ARGON2ID_HASH`/`ARGON2ID_VERIFY` should be restricted in
  multi-tenant deployments. Documented that AEAD ciphers are rejected by
  `CRYPTO_ENCRYPT`/`CRYPTO_DECRYPT`.
- **`mysql-test/crypto_extra/basic.test`** / **`basic.result`**: Added a
  test case asserting `CRYPTO_ENCRYPT(..., 'aes-256-gcm')` returns `NULL`.

## 2026-07-27 — claude-sonnet-5 (Claude Code)

- **`README.md`**: Added a "Comparison with PostgreSQL and MySQL" section:
  a per-function table mapping `crypto_extra` functions to their
  `pgcrypto` and MySQL/MariaDB built-in equivalents (or lack thereof), plus
  notes on algorithm coverage, cipher mode/padding conventions, password
  hashing, constant-time comparison, and OpenPGP support.
