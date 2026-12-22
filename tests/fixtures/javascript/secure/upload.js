const crypto = require('crypto');
const multer = require('multer');

const storage = multer.diskStorage({
  destination: '/srv/uploads',
  filename: (req, file, cb) => cb(null, crypto.randomUUID()),
});
const apiKey = req => crypto.timingSafeEqual(Buffer.from(req.headers['x-api-key'] || ''), Buffer.from(process.env.API_KEY));
module.exports = { storage, apiKey };
