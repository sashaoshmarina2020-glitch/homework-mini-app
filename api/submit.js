```javascript
const crypto = require('crypto');

function verifyTelegram(initData, token) {
  if (typeof initData !== 'string') return null;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash') || '';
  params.delete('hash');

  if (!/^[a-f0-9]{64}$/i.test(hash)) return null;

  const data = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join('\n');

  const secret = crypto
    .createHmac('sha256', 'WebAppData')
    .update(token)
    .digest();

  const expected = crypto
    .createHmac('sha256', secret)
    .update(data)
    .digest();

  if (!crypto.timingSafeEqual(Buffer.from(hash, 'hex'), expected)) {
    return null;
  }

  const age = Date.now() / 1000 - Number(params.get('auth_date'));

  if (!Number.isFinite(age) || age < -60 || age > 86400) return null;

  try {
    const user = JSON.parse(params.get('user'));
    return Number.isSafeInteger(user.id) ? user.id : null;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Метод не поддерживается' });
  }

  const token = process.env.TELEGRAM_BOT_TOKEN;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!token || !url || !key) {
    return res.status(500).json({ error: 'Не настроены переменные сервера' });
  }

  const { initData, nickname, grade, photo, photoType } = req.body || {};
  const telegramId = verifyTelegram(initData, token);

  if (!telegramId) {
    return res.status(401).json({ error: 'Открой приложение заново в Telegram' });
  }

  if (
    typeof nickname !== 'string' ||
    !nickname.trim() ||
    nickname.trim().length > 50 ||
    typeof grade !== 'string' ||
    !/^(?:[1-9]|10|11) класс$/.test(grade) ||
    photoType !== 'image/jpeg' ||
    typeof photo !== 'string' ||
    photo.length > 2000000 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(photo)
  ) {
    return res.status(400).json({ error: 'Проверь данные формы' });
  }

  const image = Buffer.from(photo, 'base64');

  if (
    image.length > 1500000 ||
    image.length < 3 ||
    image[0] !== 0xff ||
    image[1] !== 0xd8 ||
    image[2] !== 0xff
  ) {
    return res.status(400).json({ error: 'Выбери другое фото до 1,5 МБ' });
  }

  const base = url.replace(/\/+$/, '');
  const headers = {
    apikey: key,
    'Content-Type': 'application/json'
  };

  if (!key.startsWith('sb_')) {
    headers.Authorization = `Bearer ${key}`;
  }

  let stage = 'parents';

  async function request(path, options = {}) {
    const response = await fetch(`${base}${path}`, {
      ...options,
      headers: { ...headers, ...(options.headers || {}) }
    });

    if (!response.ok) {
      const details = await response.text();

      console.error('Supabase error:', {
        stage,
        status: response.status,
        details
      });

      const error = new Error(details);
      error.httpStatus = response.status;
      error.details = details;
      throw error;
    }

    return response;
  }

  async function insert(table, body) {
    stage = table;

    const response = await request(`/rest/v1/${table}`, {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: JSON.stringify(body)
    });

    const rows = await response.json();

    if (!rows[0]?.id) throw new Error('Не получен ID записи');

    return rows[0];
  }

  try {
    const lookup = await request(
      `/rest/v1/parents?telegram_id=eq.${telegramId}&select=id`
    );

    const parents = await lookup.json();
    let parent = parents[0];

    if (!parent) {
      parent = await insert('parents', { telegram_id: telegramId });
    }

    const child = await insert('children', {
      parent_id: parent.id,
      nickname: nickname.trim(),
      grade
    });

    stage = 'storage';

    const path = `${parent.id}/${crypto.randomUUID()}.jpg`;

    await request(`/storage/v1/object/homework-photos/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'image/jpeg' },
      body: image
    });

    await insert('homework_submissions', {
      child_id: child.id,
      photo_path: path
    });

    return res.status(200).json({ ok: true });

  } catch (error) {
    console.error('Submit failed:', stage, error.httpStatus, error.details);

    return res.status(500).json({
      error: `Не удалось сохранить данные: ${stage}`,
      details: error.details || error.message,
      httpStatus: error.httpStatus || null
    });
  }
};
```
