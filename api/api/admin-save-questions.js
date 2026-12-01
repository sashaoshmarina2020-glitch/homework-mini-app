```javascript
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

  if (
    hash.length !== calculatedHash.length ||
    !crypto.timingSafeEqual(
      Buffer.from(hash),
      Buffer.from(calculatedHash)
    )
  ) {
    return null;
  }

  try {
    return JSON.parse(params.get('user') || '{}');
  } catch {
    return null;
  }
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Method not allowed' });
  }

  if (!SUPABASE_URL || !SUPABASE_KEY || !TELEGRAM_BOT_TOKEN) {
    return send(res, 500, { error: 'Не настроены переменные окружения' });
  }

  const user = verifyTelegram(req.body?.initData);

  if (!user || String(user.id) !== String(ADMIN_TELEGRAM_ID)) {
    return send(res, 403, { error: 'Нет доступа' });
  }

  const submissionId = req.body?.submissionId;
  const questions = req.body?.questions;

  if (
    !submissionId ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(submissionId)
  ) {
    return send(res, 400, { error: 'Некорректный ID задания' });
  }

  if (typeof questions !== 'string' || !questions
