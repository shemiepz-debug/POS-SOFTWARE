'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('ElectronBridge', {
  getMachineId: () => ipcRenderer.invoke('license:get-machine-id'),
  getLicenseStatus: () => ipcRenderer.invoke('license:get-status'),
  activate: (branchName, licenseKey) => ipcRenderer.invoke('license:activate', branchName, licenseKey),
  getServerUrl: () => ipcRenderer.invoke('server:get-url'),
  getRemoteStatus: (url) => ipcRenderer.invoke('remote:get-status', url),
  exitApp: () => ipcRenderer.invoke('app:exit'),
  setKioskMode: (enabled) => ipcRenderer.invoke('app:set-kiosk', enabled),
  saveFile: (suggestedName, mime, content) => ipcRenderer.invoke('file:save', suggestedName, [{ name: 'File', extensions: [suggestedName.split('.').pop()] }], content),
  printPage: () => ipcRenderer.invoke('file:print'),
  openMailto: (url) => ipcRenderer.invoke('email:open-mailto', url),
  onRequestExitCheck: (cb) => ipcRenderer.on('request-exit-check', () => cb())
});
