# Maintainer keys for tag signing

`scripts/release/verify_tag.sh` and `.github/workflows/release.yml`
verify pushed tags against the keys committed in this directory before
any signed release artifacts are produced.

Two formats are supported, in line with Git's signed-tag protocols:

## OpenPGP

* Place each maintainer's ASCII-armored OpenPGP public key as
  `docs/maintainer-keys/<short-id-or-name>.asc`.
* The release workflow imports every `*.asc` file into a scratch GnuPG
  homedir before running `git tag --verify`.

## SSH (Git ≥ 2.34)

* Place each maintainer's SSH public key (one line per key) into
  `docs/maintainer-keys/allowed_signers` using the
  [allowed-signers file format](https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS_FILE_FORMAT)
  expected by `git config gpg.ssh.allowedSignersFile`. Example:

  ```text
  alice@flowwarden.dev,maintainer ssh-ed25519 AAAAC3Nza... alice
  ```

* The release workflow points `gpg.ssh.allowedSignersFile` at this
  file before running `git tag --verify`.

## Rotation

Adding, removing, or rotating a key is a normal pull request. The PR
diff and merge audit trail is the source of truth for who can sign a
flowwarden release. See [`docs/RELEASING.md`](../RELEASING.md#maintainer-keys)
for the policy.

> NOTE
>
> Until the project ships its first signed tag, this directory is
> intentionally empty. A maintainer must commit their first
> `<id>.asc` (or extend `allowed_signers`) **before** pushing a
> `vX.Y.Z` tag, otherwise the `verify-tag` job in the release
> workflow will fail closed.
