# Third-party notices

## sing-box

ZeusVPN desktop builds bundle the official, unmodified
[sing-box](https://github.com/SagerNet/sing-box) core binary (pinned version
see `desktop/scripts/fetch-core.js`), downloaded from SagerNet's GitHub
releases and verified by SHA-256 at build time.

ZeusVPN Android builds bundle the sing-box core as `libbox.aar`, built
unmodified from the pinned sing-box source tag (v1.12.12, see
`scripts/build-libbox.sh`) with gomobile during CI/local builds. The AAR
itself is not committed to this repository.

sing-box is Copyright (C) 2022 by nekohasekai and licensed under the
GNU General Public License v3.0 or later (GPL-3.0-or-later). The full license
text is available at https://www.gnu.org/licenses/gpl-3.0.html and in the
sing-box repository. Corresponding source code for the bundled binary is
available from https://github.com/SagerNet/sing-box at the pinned release tag.

Because ZeusVPN distributes the sing-box binary/core, ZeusVPN desktop and
Android releases are distributed under GPL-3.0-or-later terms.

## Other components

- Electron (MIT) — https://github.com/electron/electron
- Vazirmatn font (OFL-1.1), loaded from Google Fonts in the web build.
- qrcodejs (MIT), vendored as `qrcode.min.js`.
