const crypto = require('crypto');

function verifyTelegram(initData, token) {
  if (typeof initData !== 'string') return null;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash') || '';
  params.delete('hash');

  if (!/^[a-f0-9]{64}$/i.test(hash)) return null;

  const data = [...params.entries()]
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([key, value]) => `${key}=${value}`)
    .join('\n');

  const secret = crypto.createHmac('sha256', 'WebAppData')
    .update(token).digest();

  const expected = crypto.createHmac('sha256', secret)
    .update(data).digest('hex');

  if (!crypto.timingSafeEqual(
    Buffer.from(hash, 'hex'),
    Buffer.from(expected, 'hex')
  )) return null;

  const age = Date.now() / 1000 - Number(params.get('auth_date'));
  if (!Number.isFinite(age) || age < -60 || age > 86400) return null;

  try {
    const user = JSON.parse(params.get('user'));
    return Number.isSafeInteger(user.id) && user.id > 0
      ? user.id : null;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Метод не поддерживается' });
  }

  const token = process.env.TELEGRAM_BOT_TOKEN;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!token || !url || !key) {
    return res.status(500).json({ error: 'Не настроен сервер' });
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
    !/^[A-Za-z0-9+/]+={0,2}$/.test(photo)
  ) {
    return res.status(400).json({ error: 'Проверь данные формы' });
  }

  const image = Buffer.from(photo, 'base64');

  if (image.length > 1500000) {
    return res.status(400).json({ error: 'Фото должно быть меньше 1,5 МБ' });
  }

  const base = url.replace(/\/$/, '');
  const headers = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json'
  };

  let stage = 'parents';

  async function insert(table, body, upsert = false) {
    stage = table;
    const query = upsert ? '?on_conflict=telegram_id' : '';

    const response = await fetch(`${base}/rest/v1/${table}${query}`, {
      method: 'POST',
      headers: {
        ...headers,
        Prefer: upsert
          ? 'resolution=merge-duplicates,return=representation'
          : 'return=representation'
      },
      body: JSON.stringify(body)
    });

    if (!response.ok) {
      throw new Error(`Database ${table}: HTTP ${response.status}`);
    }

    return (await response.json())[0];
  }

  try {
    const parent = await insert('parents', {
      telegram_id: telegramId
    }, true);

    const child = await insert('children', {
      parent_id: parent.id,
      nickname: nickname.trim(),
      grade
    });

    stage = 'storage';
    const path = `${parent.id}/${crypto.randomUUID()}.jpg`;

    const upload = await fetch(
      `${base}/storage/v1/object/homework-photos/${path}`,
      {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'image/jpeg' },
        body: image
      }
    );

    if (!upload.ok) {
      throw new Error(`Storage: HTTP ${upload.status}`);
    }

    await insert('homework_submissions', {
      child_id: child.id,
      photo_path: path
    });

    return res.status(200).json({ ok: true });
  } catch (error) {
    console.error('Submit failed:', stage, error.message);
    return res.status(500).json({
      error: `Не удалось сохранить данные: ${stage}`
    });
  }
};
