const crypto = require('crypto');

function verifyTelegram(initData, token) {
  if (!initData || !token) return false;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash');

  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return false;

  params.delete('hash');

  const authDate = Number(params.get('auth_date'));

  if (!authDate || Date.now() / 1000 - authDate > 86400) {
    return false;
  }

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join('\n');

  const secretKey = crypto
    .createHmac('sha256', 'WebAppData')
    .update(token)
    .digest();

  const calculatedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  return crypto.timingSafeEqual(
    Buffer.from(hash, 'hex'),
    Buffer.from(calculatedHash, 'hex')
  );
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Метод не поддерживается' });
  }

  const url = process.env.SUPABASE_URL;
  const key =
    process.env.SUPABASE_SECRET_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY;
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const adminId = process.env.ADMIN_TELEGRAM_ID;

  if (!url || !key || !token || !adminId) {
    return res.status(500).json({ error: 'Не настроены переменные сервера' });
  }

  const { initData, submissionId } = req.body || {};

  if (!verifyTelegram(initData, token)) {
    return res.status(401).json({ error: 'Не удалось проверить Telegram' });
  }

  const params = new URLSearchParams(initData);
  const user = JSON.parse(params.get('user') || '{}');

  if (String(user.id) !== String(adminId)) {
    return res.status(403).json({ error: 'Доступ запрещён' });
  }

  if (
    typeof submissionId !== 'string' ||
    !/^[0-9a-f-]{36}$/i.test(submissionId)
  ) {
    return res.status(400).json({ error: 'Неверный номер задания' });
  }

  const headers = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json'
  };

  try {
    const baseUrl = url.replace(/\/$/, '');

    const recordResponse = await fetch(
      `${baseUrl}/rest/v1/homework_submissions?id=eq.${encodeURIComponent(submissionId)}&select=photo_path&limit=1`,
      { headers }
    );

    const records = await recordResponse.json();

    if (!recordResponse.ok) {
      throw new Error('Не удалось найти задание');
    }

    if (!records || !records.length || !records[0].photo_path) {
      return res.status(404).json({ error: 'Фотография не найдена' });
    }

    const photoPath = records[0].photo_path
      .split('/')
      .map(encodeURIComponent)
      .join('/');

    const signResponse = await fetch(
      `${baseUrl}/storage/v1/object/sign/homework-photos/${photoPath}`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ expiresIn: 300 })
      }
    );

    const signed = await signResponse.json();

    if (!signResponse.ok) {
      throw new Error(
        signed.message || 'Не удалось открыть фотографию'
      );
    }

    const signedPath = signed.signedURL || signed.signedUrl;

    if (!signedPath) {
      throw new Error('Не получена ссылка на фотографию');
    }

    const photoUrl = signedPath.startsWith('http')
      ? signedPath
      : `${baseUrl}/storage/v1${signedPath.startsWith('/') ? '' : '/'}${signedPath}`;

    return res.status(200).json({ photoUrl });

  } catch (error) {
    console.error('Admin photo error:', error.message);

    return res.status(500).json({
      error: 'Не удалось открыть фотографию',
      details: error.message
    });
  }
};
