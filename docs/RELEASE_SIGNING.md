# RELEASE SIGNING

Releases carry a signed manifest: payload `version:artifact:sha256`,
Ed25519 signature. Public key is embedded in
`src/sys_optimizer/hardening.py` (RELEASE_PUBLIC_KEY_HEX) and committed
to this repo. Private key: held OUTSIDE the repo by the maintainer at
`~/workspace/projects/orbit-ai/release-signing-key.pem` on the build VM
(chmod 600) — Aryan: back this file up securely; losing it means rotating
the public key in a new release, leaking it means anyone can sign.
Updater/installer must verify BOTH sha256 and signature
(`hardening.verify_release`) before applying; no verification, no update.
Apple code signing/notarization remains BLOCKED (no Developer credentials).
