const fs = require('fs');
const path = require('path');
const unzipper = require('unzipper');
const { WebSocketServer } = require('ws');

const sockets = new WebSocketServer({ port: 8080 }); // expect: api.ws-no-origin
sockets.on('connection', (ws, req) => ws.send(req.headers.cookie));

function unpack(stream) {
  stream.pipe(unzipper.Parse()).on('entry', (entry) => {
    entry.pipe(fs.createWriteStream(path.join('/srv/out', entry.path))); // expect: file.zip-slip
  });
}

module.exports = (app) => {
  app.get('/label', (req, res) => {
    res.setHeader('X-Label', req.query.label); // expect: inj.header
    console.log(`label ${req.query.label}`); // expect: log.injection
    res.end();
  });
  app.get('/broken', (req, res) => {
    try { work(); } catch (err) { res.status(500).json({ error: err.stack }); } // expect: api.error-detail
  });
};
