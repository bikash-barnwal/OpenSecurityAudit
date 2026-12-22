const { BrowserWindow, shell } = require('electron');

const win = new BrowserWindow({
  webPreferences: {
    nodeIntegration: true, // expect: electron.node-in-page
    contextIsolation: false, // expect: electron.no-isolation
  },
});
win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; }); // expect: electron.open-any
