const crypto = require('crypto');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const ADMIN_TELEGRAM_ID = process.env.ADMIN_TELEGRAM_ID;

function send(res, status, data) {
  return res.status(status).json(data);
}

function verifyTelegram(initData) {
  if (!initData || !TELEGRAM_BOT_TOKEN) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  const authDate = Number(params.get('auth_date'));

  if (!hash || !authDate) return null;

  if (Math.abs(Date.now() / 1000 - authDate) > 86400) {
    return null;
  }

  const dataCheckString = [...params.entries()]
    .filter(([key]) => key !== 'hash')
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

  const hashBuffer = Buffer.from(hash, 'hex');
  const calculatedBuffer = Buffer.from(calculatedHash, 'hex');

  if (
    hashBuffer.length !== calculatedBuffer.length ||
    !crypto.timingSafeEqual(hashBuffer, calculatedBuffer)
  ) {
    return null;
  }

  try {
    return JSON.parse(params.get('user') || 'null');
  } catch {
    return null;
  }
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Method not allowed' });
  }

  if (
    !SUPABASE_URL ||
    !SUPABASE_KEY ||
    !TELEGRAM_BOT_TOKEN ||
    !ADMIN_TELEGRAM_ID
  ) {
    return send(res, 500, {
      error: 'Server configuration error'
    });
  }

  const user = verifyTelegram(req.body?.initData);

  if (
    !user ||
    String(user.id) !== String(ADMIN_TELEGRAM_ID)
  ) {
    return send(res, 403, { error: 'Access denied' });
  }

  const submissionId = req.body?.submissionId;
  const result = req.body?.result;

  const uuidPattern =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

  if (
    typeof submissionId !== 'string' ||
    !uuidPattern.test(submissionId)
  ) {
    return send(res, 400, {
      error: 'Некорректный ID задания'
    });
  }

  const allowedResults = [
    'understood',
    'partial',
    'needs_help'
  ];

  if (!allowedResults.includes(result)) {
    return send(res, 400, {
      error: 'Некорректный результат проверки'
    });
  }

  try {
    const baseUrl = SUPABASE_URL.replace(/\/+$/, '');
    const url = new URL(
      `${baseUrl}/rest/v1/homework_submissions`
    );

    url.searchParams.set('id', `eq.${submissionId}`);

    const response = await fetch(url.toString(), {
      method: 'PATCH',
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${SUPABASE_KEY}`,
        'Content-Type': 'application/json',
        Prefer: 'return=representation'
      },
      body: JSON.stringify({
        understanding_result: result,
        status: 'completed'
      })
    });

    const responseText = await response.text();

    if (!response.ok) {
      return send(res, 500, {
        error: 'Не удалось сохранить результат',
        details: responseText
      });
    }

    const data = responseText ? JSON.parse(responseText) : [];

    if (!data.length) {
      return send(res, 404, {
        error: 'Задание не найдено'
      });
    }

    return send(res, 200, {
      success: true,
      message: 'Результат сохранён'
    });

  } catch (error) {
    return send(res, 500, {
      error: 'Ошибка сервера',
      details: error.message
    });
  }
};
