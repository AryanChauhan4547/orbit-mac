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

## v2.5.2 manifest v2 + installer enforcement
- `orbit-manifest.json` (payload manifest) binds per-file SHA-256 of the
  install payload; Ed25519 signature over canonical JSON. `install.sh`
  embeds the verifier (pinned public key, never imports payload code)
  and verifies before backup/overwrite. `quick-install.sh` pins the
  signed tag. DMG manifest additionally binds the DMG SHA-256 + files.
- Old releases v2.2.0-v2.2.2 have no signed manifests; CI-built
  ORBIT-*-macOS.dmg assets in some releases are unsigned build proofs,
  not canonical. Canonical asset is Orbit-vX.dmg + its manifest.
  Release workflow no longer uploads a second DMG.
- Trust root honesty: verifier+key in the same payload protects against
  tampered mirrors/partial compromise only when the installer itself
  came from a trusted copy. Apple signing/notarization remains blocked
  (no Developer credentials).
