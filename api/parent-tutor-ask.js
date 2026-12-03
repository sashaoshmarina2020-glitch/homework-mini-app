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
    const { initData, question, photoBase64, photoType } = req.body || {};

    const user = verifyTelegram(initData);
    if (!user?.id) {
      return send(res, 401, { error: 'Не удалось подтвердить Telegram' });
    }

    if (typeof question !== 'string' || !question.trim()) {
      return send(res, 400, { error: 'Напишите вопрос репетитору' });
    }

    if (question.trim().length > 10000) {
      return send(res, 400, { error: 'Вопрос слишком длинный' });
    }

    const parentResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/parents?telegram_id=eq.${encodeURIComponent(user.id)}&select=id`,
      { headers: headers() }
    );

    if (!parentResponse.ok) {
      return send(res, 500, { error: 'Не удалось найти аккаунт родителя' });
    }

    const parents = await parentResponse.json();
    if (!parents.length) {
      return send(res, 404, { error: 'Сначала отправьте домашнее задание' });
    }

    const parentId = parents[0].id;
    let photoPath = null;

    if (photoBase64) {
      if (typeof photoBase64 !== 'string' || photoBase64.length > 8 * 1024 * 1024) {
        return send(res, 400, { error: 'Фотография слишком большая' });
      }

      const allowedTypes = ['image/jpeg', 'image/png', 'image/webp'];
      const type = allowedTypes.includes(photoType) ? photoType : 'image/jpeg';
      const extension = type === 'image/png' ? 'png' :
        type === 'image/webp' ? 'webp' : 'jpg';

      const cleanBase64 = photoBase64.replace(/^data:image\/\w+;base64,/, '');
      const imageBuffer = Buffer.from(cleanBase64, 'base64');

      if (!imageBuffer.length || imageBuffer.length > 5 * 1024 * 1024) {
        return send(res, 400, { error: 'Размер фотографии должен быть не больше 5 МБ' });
      }

      photoPath = `${parentId}/${Date.now()}-${crypto.randomBytes(5).toString('hex')}.${extension}`;

      const uploadResponse = await fetch(
        `${SUPABASE_URL}/storage/v1/object/tutor-photos/${photoPath}`,
        {
          method: 'POST',
          headers: {
            apikey: SUPABASE_KEY,
            Authorization: `Bearer ${SUPABASE_KEY}`,
            'Content-Type': type,
            'x-upsert': 'false'
          },
          body: imageBuffer
        }
      );

      if (!uploadResponse.ok) {
        return send(res, 500, { error: 'Не удалось загрузить фотографию' });
      }
    }

    const createResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/rpc/create_tutor_question`,
      {
        method: 'POST',
        headers: headers(),
        body: JSON.stringify({
          p_parent_id: parentId,
          p_question: question.trim(),
          p_photo_path: photoPath
        })
      }
    );

    if (!createResponse.ok) {
      if (photoPath) {
        await fetch(
          `${SUPABASE_URL}/storage/v1/object/tutor-photos/${photoPath}`,
          {
            method: 'DELETE',
            headers: headers()
          }
        ).catch(() => {});
      }

      const errorText = await createResponse.text();

      if (errorText.includes('Нет доступных вопросов')) {
        return send(res, 403, { error: 'У вас закончились вопросы. Сначала приобретите пакет.' });
      }

      return send(res, 500, { error: 'Не удалось отправить вопрос' });
    }

    const questionId = await createResponse.json();

    return send(res, 200, {
      success: true,
      questionId
    });
  } catch (error) {
    console.error('parent-tutor-ask error:', error);
    return send(res, 500, { error: 'Внутренняя ошибка сервера' });
  }
};
