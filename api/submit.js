const crypto = require('crypto');

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Метод не поддерживается' });
  }

  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) {
    return res.status(500).json({ error: 'Нет токена на сервере' });
  }

  const { initData, nickname, grade } = req.body || {};
  if (typeof initData !== 'string' || !nickname || !grade) {
    return res.status(400).json({ error: 'Заполни все поля' });
  }

  const params = new URLSearchParams(initData);
  const hash = params.get('hash') || '';
  params.delete('hash');

  const data = [...params.entries()]
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([key, value]) => `${key}=${value}`)
    .join('\n');

  const secret = crypto.createHmac('sha256', 'WebAppData')
    .update(token).digest();

  const expected = crypto.createHmac('sha256', secret)
    .update(data).digest('hex');

  const authDate = Number(params.get('auth_date'));
  const age = Date.now() / 1000 - authDate;

  if (!/^[a-f0-9]{64}$/i.test(hash) ||
      !crypto.timingSafeEqual(
        Buffer.from(hash, 'hex'),
        Buffer.from(expected, 'hex')
      ) ||
      !Number.isFinite(age) || age < -60 || age > 86400) {
    return res.status(401).json({ error: 'Открой приложение заново в Telegram' });
  }

  return res.status(200).json({ ok: true });
};
