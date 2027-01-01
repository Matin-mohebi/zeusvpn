'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('ZeusNative', {
  platform: process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux',
  connect: (configJson, options) => ipcRenderer.invoke('zeus:connect', configJson, options || {}),
  disconnect: () => ipcRenderer.invoke('zeus:disconnect'),
  status: () => ipcRenderer.invoke('zeus:status'),
  setSystemProxy: enabled => ipcRenderer.invoke('zeus:system-proxy', !!enabled),
  setAutostart: enabled => ipcRenderer.invoke('zeus:autostart', !!enabled),
  onLog: cb => { const h = (_e, line) => cb(line); ipcRenderer.on('zeus:log', h); return () => ipcRenderer.removeListener('zeus:log', h); },
  onTraffic: cb => { const h = (_e, t) => cb(t); ipcRenderer.on('zeus:traffic', h); return () => ipcRenderer.removeListener('zeus:traffic', h); },
});
