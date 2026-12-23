import crypto from 'node:crypto';

export function start(res, id, previewToken) {
  res.setHeader('Set-Cookie', `kiosk_session=${id}; Path=/`); // expect: auth.cookie-httponly expect: auth.cookie-secure
  res.cookie('preview', previewToken, { maxAge: 900000 }); // expect: auth.cookie-httponly expect: auth.cookie-secure
}

export async function rates(host, apiKey, code) {
  return fetch(`http://${host}/v2/rates?code=${code}&api_key=${apiKey}`); // expect: crypto.plain-http
}

export function open(key, iv, data) {
  const box = crypto.createDecipheriv('aes-256-cbc', key, iv); // expect: crypto.no-integrity
  return Buffer.concat([box.update(data), box.final()]).toString('utf8');
}
