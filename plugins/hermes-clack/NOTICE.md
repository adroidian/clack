# License and vendored source

The plugin is Apache-2.0, under the same license as the Clack repository.
The complete license is in LICENSE (copied from ../../LICENSE).

vendor/e2ee.py and vendor/ed25519.py are unmodified copies of the repository
root modules at base commit 09e3a9d. Their original attribution and security
posture remain in their module docstrings. ed25519.py derives from the
public-domain Bernstein et al. reference implementation. No dependency is
fetched at runtime and no claim of an independent cryptographic audit is made.

Pure-Python cryptographic arithmetic is not constant-time. Do not use where
a local timing adversary is in scope. Review upstream security fixes and
update the vendored copies through normal reviewed plugin releases.
