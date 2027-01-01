'use strict';
const fs = require('fs'); const path = require('path');
const root = path.join(__dirname, '..', '..');
const dest = path.join(__dirname, '..', 'web');
fs.rmSync(dest, { recursive: true, force: true });
fs.mkdirSync(dest, { recursive: true });
for (const f of ['index.html','app.js','core.js','style.css','qrcode.min.js','manifest.webmanifest','sw.js']) {
  fs.copyFileSync(path.join(root, f), path.join(dest, f));
}
fs.cpSync(path.join(root, 'icons'), path.join(dest, 'icons'), { recursive: true });
console.log('web UI copied to desktop/web');
