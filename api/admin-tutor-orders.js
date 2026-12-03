const crypto = require('crypto');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY =
  process.env.SUPABASE_SECRET_KEY ||
  process.env.SUPABASE_SERVICE_ROLE_KEY;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const ADMIN_TELEGRAM_ID = process.env.ADMIN_TELEGRAM_ID;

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

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Метод не поддерживается' });
  }

  if (
    !SUPABASE_URL ||
    !SUPABASE_KEY ||
    !TELEGRAM_BOT_TOKEN ||
    !ADMIN_TELEGRAM_ID
  ) {
    return send(res, 500, {
      error: 'Не настроены переменные окружения'
    });
  }

  try {
    const { initData } = req.body || {};
    const user = verifyTelegram(initData);

    if (!user?.id) {
      return send(res, 401, {
        error: 'Не удалось подтвердить Telegram'
      });
    }

    if (String(user.id) !== String(ADMIN_TELEGRAM_ID)) {
      return send(res, 403, {
        error: 'Доступ запрещён'
      });
    }

    const response = await fetch(
      `${SUPABASE_URL}/rest/v1/tutor_orders?select=id,parent_id,question_count,status,created_at,confirmed_at,parents(telegram_id)&order=created_at.desc`,
      {
        headers: {
          apikey: SUPABASE_KEY,
          Authorization: `Bearer ${SUPABASE_KEY}`,
          'Content-Type': 'application/json'
        }
      }
    );

    const data = await response.json();

    if (!response.ok) {
      console.error('Supabase error:', data);

      return send(res, 500, {
        error: 'Не удалось загрузить заявки'
      });
    }

    return send(res, 200, {
      success: true,
      orders: data
    });

  } catch (error) {
    console.error('admin-tutor-orders error:', error);

    return send(res, 500, {
      error: 'Внутренняя ошибка сервера'
    });
  }
};
