const fs = require('fs');
const path = require('path');
const unzipper = require('unzipper');
const { WebSocketServer } = require('ws');

const sockets = new WebSocketServer({ port: 8080, verifyClient: ({ origin }) => origin === 'https://app.example.org' });
const BASE = path.resolve('/srv/out');

function unpack(stream) {
  stream.pipe(unzipper.Parse()).on('entry', (entry) => {
    const full = path.resolve(BASE, entry.path);
    if (!full.startsWith(BASE + path.sep)) return entry.autodrain();
    entry.pipe(fs.createWriteStream(full));
  });
}

module.exports = (app) => {
  app.get('/label', (req, res) => {
    res.setHeader('X-Label', encodeURIComponent(req.query.label));
    console.log('label', JSON.stringify(req.query.label));
    res.end();
  });
  app.get('/broken', (req, res) => {
    try { work(); } catch (err) { console.error(err); res.status(500).json({ error: 'internal error' }); }
  });
};
