import crypto from 'node:crypto';

export function start(res, id, previewToken) {
  res.setHeader('Set-Cookie', `kiosk_session=${id}; Path=/; HttpOnly; Secure; SameSite=Lax`);
  res.cookie('preview', previewToken, { maxAge: 900000, httpOnly: true, secure: true });
}

export function stop(res, id) {
  res.setHeader('Set-Cookie', `kiosk_session=${id}; Path=/; Max-Age=0`);
}

export async function rates(host, apiKey, code) {
  await fetch(`http://localhost:9400/v2/rates?api_key=${apiKey}`);
  return fetch(`https://${host}/v2/rates?code=${code}`, { headers: { Authorization: `Bearer ${apiKey}` } });
}

export function open(key, macKey, iv, data, seal) {
  const right = crypto.createHmac('sha256', macKey).update(iv).update(data).digest();
  if (!crypto.timingSafeEqual(right, seal)) throw new Error('The data was changed');
  const box = crypto.createDecipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([box.update(data), box.final()]).toString('utf8');
}
