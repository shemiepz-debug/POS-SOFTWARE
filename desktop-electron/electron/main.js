'use strict';
const { app, BrowserWindow, ipcMain, Menu, dialog, session, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const { machineIdSync } = require('node-machine-id');
const licenseStore = require('./license-store');
const remoteControl = require('./remote-control');
const FIXED_SERVER_URL = 'https://pos-software-production-2ea4918b.up.railway.app';

// Only one copy of the app running per machine.
if (!app.requestSingleInstanceLock()) { app.quit(); }

let win = null;
let readyToClose = false; // flips true only after the renderer completes the Exit POS flow
const machineId = machineIdSync(true); // stable, hashed - not reversible to real hardware serials

function createWindow() {
  win = new BrowserWindow({
    width: 1280, height: 800, show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false
    }
  });
  Menu.setApplicationMenu(null); // remove File/Edit/View/Reload/DevTools menu in production

  // Lock the CSP down further at the Electron layer too (belt & braces with
  // the <meta> CSP already baked into the page).
  session.defaultSession.webRequest.onHeadersReceived((details, cb) => {
    cb({ responseHeaders: { ...details.responseHeaders, 'Content-Security-Policy': ["default-src 'self' 'unsafe-inline' data: blob:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*"] } });
  });

  // Block navigating away from the app and block window.open() popups.
  win.webContents.on('will-navigate', (e, url) => { if (!url.startsWith('file://')) e.preventDefault(); });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  win.loadFile(path.join(__dirname, '..', 'app', 'index.html'));
  win.once('ready-to-show', () => win.show());

  // THIS is the real OS-level close interception a browser can't do:
  // the window will not close until the renderer tells us it's safe to.
  win.on('close', (e) => {
    if (readyToClose) return;
    e.preventDefault();
    win.webContents.send('request-exit-check');
  });
}

ipcMain.handle('license:get-machine-id', () => machineId);
ipcMain.handle('license:get-status', () => licenseStore.getStatus(app.getPath('userData'), machineId));
ipcMain.handle('license:activate', (e, branchName, licenseKey) => licenseStore.activate(app.getPath('userData'), machineId, branchName, licenseKey));

ipcMain.handle('server:get-url', () => FIXED_SERVER_URL);
ipcMain.handle('remote:get-status', async (e, remoteControlUrl) => remoteControl.refresh(app.getPath('userData'), remoteControlUrl || (FIXED_SERVER_URL + '/api/client-config')));

ipcMain.handle('app:exit', () => { readyToClose = true; app.quit(); });
ipcMain.handle('app:set-kiosk', (e, enabled) => { if (win) { win.setFullScreen(!!enabled); win.setKiosk(!!enabled); } });

ipcMain.handle('file:save', async (e, suggestedName, filters, content) => {
  const { canceled, filePath } = await dialog.showSaveDialog(win, { defaultPath: suggestedName, filters });
  if (canceled || !filePath) return { ok: false };
  fs.writeFileSync(filePath, content, 'utf8');
  return { ok: true, filePath };
});
ipcMain.handle('file:print', () => { if (win) win.webContents.print({ silent: false }); });
ipcMain.handle('email:open-mailto', async (e, url) => {
  if (typeof url !== 'string' || !url.startsWith('mailto:')) return { ok: false };
  await shell.openExternal(url);
  return { ok: true };
});

app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.whenReady().then(() => {
  createWindow();
  if (app.isPackaged) {
    try {
      const { autoUpdater } = require('electron-updater');
      autoUpdater.on('update-downloaded', () => {
        dialog.showMessageBox(win, { type: 'info', buttons: ['Restart now', 'Later'], message: 'A security update has been downloaded. Restart to install it?' })
          .then((r) => { if (r.response === 0) autoUpdater.quitAndInstall(); });
      });
      autoUpdater.checkForUpdatesAndNotify().catch(() => {});
    } catch (e) { /* electron-updater not installed in dev */ }
  }
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
