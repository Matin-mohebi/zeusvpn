'use strict';
/* Downloads the pinned official sing-box release and verifies its SHA256.
   Update SING_BOX_VERSION + HASHES together from the GitHub release digests. */
const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const https = require('https'); const { execFileSync } = require('child_process');
const SING_BOX_VERSION = '1.12.12';
const HASHES = {
  'win32-x64': '352c69526b76cd199539c0e02b4042d1acc109cde3a0a671a40af4e24290faa4',
  'darwin-arm64': 'b85881fdb9a10fbe2bc0dedb6c36a03af9c31aec870654d0bb49bab2b8e1f58a',
  'darwin-x64': 'd01ebfd7c1ad3ea559b89451a3643b662eb90ed4c78bca93bb4ddecdeb2bb01a',
  'linux-x64': '7c103cb2f9a7dc54cb82962043596718ed27989a478d6405f0939a9b775f889f',
};
function arg(name, fallback) {
  const i = process.argv.indexOf('--' + name);
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const platform = arg('platform', process.platform);
const arch = arg('arch', process.arch);
const key = platform + '-' + arch;
const hash = HASHES[key];
if (!hash) { console.error('No pinned sing-box build for ' + key); process.exit(1); }
const osName = { win32: 'windows', darwin: 'darwin', linux: 'linux' }[platform];
const archName = arch === 'x64' ? 'amd64' : arch;
const ext = platform === 'win32' ? 'zip' : 'tar.gz';
const asset = `sing-box-${SING_BOX_VERSION}-${osName}-${archName}.${ext}`;
const url = `https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${asset}`;
const coreDir = path.join(__dirname, '..', 'core');
const archive = path.join(coreDir, asset);
function download(u, dest, redirects = 0) {
  return new Promise((resolve, reject) => {
    https.get(u, { headers: { 'User-Agent': 'ZeusVPN-build' } }, res => {
      if ([301,302,303,307,308].includes(res.statusCode) && res.headers.location && redirects < 6) {
        res.resume(); return resolve(download(res.headers.location, dest, redirects + 1));
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('HTTP ' + res.statusCode + ' for ' + u)); }
      const out = fs.createWriteStream(dest);
      res.pipe(out); out.on('finish', () => out.close(resolve)); out.on('error', reject);
    }).on('error', reject);
  });
}
(async () => {
  fs.mkdirSync(coreDir, { recursive: true });
  console.log('Downloading', url);
  await download(url, archive);
  const digest = crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
  if (digest !== hash) { fs.rmSync(archive, { force: true }); throw new Error(`SHA256 mismatch for ${asset}: ${digest} != ${hash}`); }
  console.log('SHA256 verified:', digest);
  const extractDir = path.join(coreDir, 'extract');
  fs.rmSync(extractDir, { recursive: true, force: true }); fs.mkdirSync(extractDir, { recursive: true });
  if (ext === 'zip') {
    if (process.platform === 'win32') execFileSync('powershell', ['-NoProfile','-Command',`Expand-Archive -Force '${archive}' '${extractDir}'`], { stdio: 'inherit' });
    else execFileSync('unzip', ['-o', archive, '-d', extractDir], { stdio: 'inherit' });
  } else {
    execFileSync('tar', ['xzf', archive, '-C', extractDir], { stdio: 'inherit' });
  }
  const binName = platform === 'win32' ? 'sing-box.exe' : 'sing-box';
  let found = null;
  (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p); else if (e.name === binName) found = p;
  } })(extractDir);
  if (!found) throw new Error(binName + ' not found in ' + asset);
  const dest = path.join(coreDir, binName);
  fs.copyFileSync(found, dest);
  if (platform !== 'win32') fs.chmodSync(dest, 0o755);
  fs.rmSync(extractDir, { recursive: true, force: true });
  fs.rmSync(archive, { force: true });
  console.log('sing-box core ready:', dest);
})().catch(e => { console.error(e.message); process.exit(1); });
