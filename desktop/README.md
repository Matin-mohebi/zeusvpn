# ZeusVPN Desktop (Windows / macOS / Linux)

Electron shell around the shared purple/navy web UI. It bundles the pinned
official sing-box core, supervises it, sets/restores the OS system proxy,
supports TUN mode (admin/root required), tray controls and live traffic via
the sing-box Clash API.

```bash
npm install
npm run fetch-core        # pinned sing-box + SHA256 verification
npm start                 # dev run
npm run dist:win          # Windows NSIS x64
npm run dist:mac:arm64    # macOS DMG (Apple Silicon)
npm run dist:mac:x64      # macOS DMG (Intel)
npm run dist:linux        # Linux AppImage + deb x64
```

Updating sing-box: bump `SING_BOX_VERSION` and every hash in
`scripts/fetch-core.js` from the digests on the SagerNet GitHub release page,
then re-run the core tests and `sing-box check` on generated configs.

Installers are unsigned: Windows SmartScreen "More info → Run anyway";
macOS right-click → Open.
