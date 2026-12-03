const crypto = require('crypto');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY =
  process.env.SUPABASE_SECRET_KEY ||
  process.env.SUPABASE_SERVICE_ROLE_KEY;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;

function send(res, status, data) {
  return res.status(status).json(data);
}

function verifyTelegram(initData) {
  if (!initData || !TELEGRAM_BOT_TOKEN) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;

  params.delete('hash');

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join('\n');

  const secretKey = crypto
    .createHmac('sha256', 'WebAppData')
    .update(TELEGRAM_BOT_TOKEN)
    .digest();

  const calculatedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  const a = Buffer.from(calculatedHash, 'hex');
  const b = Buffer.from(hash, 'hex');

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  const authDate = Number(params.get('auth_date'));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || now - authDate > 86400 || authDate > now + 60) {
    return null;
  }

  try {
    return JSON.parse(params.get('user') || 'null');
  } catch {
    return null;
  }
}

function headers() {
  return {
    apikey: SUPABASE_KEY,
    Authorization: `Bearer ${SUPABASE_KEY}`,
    'Content-Type': 'application/json'
  };
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Метод не поддерживается' });
  }

  if (!SUPABASE_URL || !SUPABASE_KEY || !TELEGRAM_BOT_TOKEN) {
    return send(res, 500, { error: 'Не настроены переменные окружения' });
  }

  try {
    const { initData, questionCount } = req.body || {};
    const user = verifyTelegram(initData);

    if (!user?.id) {
      return send(res, 401, { error: 'Не удалось подтвердить Telegram' });
    }

    const count = Number(questionCount);

    if (![3, 5, 10].includes(count)) {
      return send(res, 400, { error: 'Выберите пакет из 3, 5 или 10 вопросов' });
    }

    const parentResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/parents?telegram_id=eq.${encodeURIComponent(user.id)}&select=id`,
      { headers: headers() }
    );

    if (!parentResponse.ok) {
      return send(res, 500, { error: 'Не удалось проверить аккаунт' });
    }

    const parents = await parentResponse.json();

    if (!parents.length) {
      return send(res, 404, { error: 'Сначала отправьте домашнее задание' });
    }

    const response = await fetch(
      `${SUPABASE_URL}/rest/v1/tutor_orders`,
      {
        method: 'POST',
        headers: {
          ...headers(),
          Prefer: 'return=representation'
        },
        body: JSON.stringify({
          parent_id: parents[0].id,
          question_count: count,
          status: 'pending'
        })
      }
    );

    if (!response.ok) {
      console.error('Tutor order error:', await response.text());
      return send(res, 500, { error: 'Не удалось создать заявку на пакет' });
    }

    const orders = await response.json();

    return send(res, 200, {
      success: true,
      order: orders[0]
    });
  } catch (error) {
    console.error('parent-tutor-order error:', error);
    return send(res, 500, { error: 'Внутренняя ошибка сервера' });
  }
};
