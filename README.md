# Granthia client updates

The signed update repository for the Granthia client. Granthia clients fetch their updates from
<https://updates.granthia.ai>, which this repository publishes, and verify everything they download
with [TUF](https://theupdateframework.io/) before installing it.

It runs [TUF-on-CI](https://github.com/theupdateframework/tuf-on-ci):

- **root** and **targets** are signed offline, on a hardware key held by a person. Every release,
  promotion and rollback of the `stable` and `beta` channels needs that signature; nothing in CI
  can produce it.
- **snapshot** and **timestamp** are re-signed automatically by an online key that can only vouch
  for freshness, not add or change a file.
- **qa** is a delegated role, signed automatically by its own online key, and may sign only files
  under `qa/`. Only Granthia's internal machines follow it.

Changes arrive as signing events: a `sign/<event>` branch and a pull request, which publish to the
site once signed and merged. Do not commit to `main` by hand.
