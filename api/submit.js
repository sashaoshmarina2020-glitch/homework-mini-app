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
  if (!initData || !TELEGRAM_BOT_TOKEN) {
    return false;
  }

  const params = new URLSearchParams(initData);
  const receivedHash = params.get('hash');

  if (!receivedHash) return false;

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
    .update(TELEGRAM_BOT_TOKEN)
    .digest();

  const calculatedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  if (receivedHash.length !== calculatedHash.length) {
    return false;
  }

  return crypto.timingSafeEqual(
    Buffer.from(receivedHash, 'hex'),
    Buffer.from(calculatedHash, 'hex')
  );
}

function supabaseHeaders(extra = {}) {
  const headers = {
    apikey: SUPABASE_KEY,
    ...extra
  };

  // Старый JWT service_role требует Authorization.
  // Новый sb_secret_ ключ передаётся только в apikey.
  if (
    !SUPABASE_KEY.startsWith('sb_secret_') &&
    !SUPABASE_KEY.startsWith('sb_publishable_')
  ) {
    headers.Authorization = `Bearer ${SUPABASE_KEY}`;
  }

  return headers;
}

async function supabaseRequest(path, options = {}) {
  const response = await fetch(
    `${SUPABASE_URL.replace(/\/$/, '')}${path}`,
    {
      ...options,
      headers: supabaseHeaders(options.headers || {})
    }
  );

  const text = await response.text();

  let data;

  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (!response.ok) {
    console.error('Supabase error:', response.status, data);

    const details =
      typeof data === 'string'
        ? data
        : data?.message || data?.hint || data?.details || JSON.stringify(data);

    throw new Error(
      `Supabase HTTP ${response.status}: ${details}`
    );
  }

  return data;
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Метод не поддерживается' });
  }

  try {
    if (!SUPABASE_URL || !SUPABASE_KEY || !TELEGRAM_BOT_TOKEN) {
      console.error('Не заданы переменные окружения');

      return send(res, 500, {
        error: 'Не настроены переменные сервера'
      });
    }

    const {
      initData,
      nickname,
      grade,
      photo
    } = req.body || {};

    // Проверяем Telegram
    if (!verifyTelegram(initData)) {
      return send(res, 401, {
        error: 'Не удалось подтвердить Telegram. Закройте приложение и откройте его снова.'
      });
    }

    // Получаем Telegram ID родителя
    const telegramParams = new URLSearchParams(initData);
    const telegramUser = JSON.parse(
      telegramParams.get('user') || '{}'
    );

    if (!telegramUser.id) {
      return send(res, 401, {
        error: 'Не удалось определить пользователя Telegram'
      });
    }

    // Проверяем данные формы
    if (
      typeof nickname !== 'string' ||
      !nickname.trim() ||
      nickname.length > 50
    ) {
      return send(res, 400, {
        error: 'Укажите имя ребёнка'
      });
    }

    if (
      typeof grade !== 'string' ||
      !/^(?:[1-9]|10|11) класс$/.test(grade)
    ) {
      return send(res, 400, {
        error: 'Выберите класс'
      });
    }

    if (
      typeof photo !== 'string' ||
      photo.length < 100 ||
      photo.length > 2500000 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(photo)
    ) {
      return send(res, 400, {
        error: 'Фотография отсутствует или имеет неверный формат'
      });
    }

    const photoBuffer = Buffer.from(photo, 'base64');

    if (!photoBuffer.length || photoBuffer.length > 1800000) {
      return send(res, 400, {
        error: 'Фотография слишком большая'
      });
    }

    // 1. Ищем родителя
    const telegramId = String(telegramUser.id);

    const parents = await supabaseRequest(
      `/rest/v1/parents?telegram_id=eq.${encodeURIComponent(telegramId)}&select=id`
    );

    let parentId;

    if (parents && parents.length > 0) {
      parentId = parents[0].id;
    } else {
      const newParents = await supabaseRequest(
        '/rest/v1/parents',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Prefer: 'return=representation'
          },
          body: JSON.stringify({
            telegram_id: telegramId
          })
        }
      );

      parentId = newParents?.[0]?.id;
    }

    if (!parentId) {
      throw new Error('Не удалось создать запись родителя');
    }

    // 2. Ищем ребёнка
    const children = await supabaseRequest(
      `/rest/v1/children?parent_id=eq.${encodeURIComponent(parentId)}&nickname=eq.${encodeURIComponent(nickname.trim())}&grade=eq.${encodeURIComponent(grade)}&select=id`
    );

    let childId;

    if (children && children.length > 0) {
      childId = children[0].id;
    } else {
      const newChildren = await supabaseRequest(
        '/rest/v1/children',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Prefer: 'return=representation'
          },
          body: JSON.stringify({
            parent_id: parentId,
            nickname: nickname.trim(),
            grade: grade
          })
        }
      );

      childId = newChildren?.[0]?.id;
    }

    if (!childId) {
      throw new Error('Не удалось сохранить данные ребёнка');
    }

    // 3. Загружаем фотографию
    const fileName =
      `${childId}/${Date.now()}-${crypto.randomBytes(6).toString('hex')}.jpg`;

    const uploadResult = await supabaseRequest(
      `/storage/v1/object/homework-photos/${fileName
        .split('/')
        .map(encodeURIComponent)
        .join('/')}`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'image/jpeg',
          'x-upsert': 'false'
        },
        body: photoBuffer
      }
    );

    // 4. Сохраняем задание
    const submissions = await supabaseRequest(
      '/rest/v1/homework_submissions',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Prefer: 'return=representation'
        },
        body: JSON.stringify({
          child_id: childId,
          subject: 'Математика',
          photo_path: fileName,
          status: 'new'
        })
      }
    );

    return send(res, 200, {
      success: true,
      message: 'Задание успешно сохранено',
      submissionId: submissions?.[0]?.id
    });

  } catch (error) {
    console.error('Submit failed:', error.message);

    return send(res, 500, {
      error: 'Не удалось сохранить данные',
      details: error.message
    });
  }
};
