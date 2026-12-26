# WARP mode — Aether core notice (AGPL-3.0)

WGF Tunnel's WARP mode runs the **Aether core v2.5.0** by CluvexStudio as a
separate process. Aether is licensed under the **GNU Affero General Public
License v3.0 (AGPL-3.0-only)**; it is not part of WGF Tunnel's MIT-licensed
code, and no Aether source code was copied into this repository. The core is
invoked only through its documented command-line interface
(`--masque --h3 --handshake-via socks5://…` / `--masque --h2 --upstream …`).

- Corresponding source for the exact core version shipped:
  https://github.com/CluvexStudio/Aether/releases/tag/v2.5.0
  (repository: https://github.com/CluvexStudio/Aether)
- Full AGPL-3.0 text and third-party notices are bundled in the app at
  `assets/warp/aether-LICENSE-AGPL-3.0.txt` and
  `assets/warp/aether-THIRD-PARTY-NOTICES.txt`, and are viewable in-app under
  Settings → WARP mode → «درباره‌ی هسته‌ی Aether و مجوز AGPL».
- The bundled binary `app/src/main/jniLibs/arm64-v8a/libaether.so` is the
  unmodified `aether` executable from the official release archive
  `aether-android-arm64.tar.gz` (v2.5.0):
  - archive SHA-256: `24e5ada7cab528da4c876c6686c3b67f3500a70e4a146139f18a620800c12c5f`
    (matches the release's published `.sha256` file)
  - binary SHA-256: `116ba398d5fd83fd95732293a233ba5a5c25753620f1678ccbd096501cef72a1`
- The optional Tor/Psiphon pluggable-transport helpers from that archive are
  **not** bundled; WARP mode does not use them.

If you redistribute WGF Tunnel with the Aether core included, keep this
notice, the bundled license texts, and the source link above so recipients
can obtain the corresponding source of the core under AGPL-3.0.
