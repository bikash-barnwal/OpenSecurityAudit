const multer = require('multer');

const storage = multer.diskStorage({
  destination: '/srv/uploads',
  filename: (req, file, cb) => cb(null, file.originalname), // expect: file.upload-name
});
const apiKey = req => req.headers['x-api-key'] === process.env.API_KEY; // expect: crypto.timing
module.exports = { storage, apiKey };
