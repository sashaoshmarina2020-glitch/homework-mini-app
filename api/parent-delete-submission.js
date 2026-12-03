const crypto = require('crypto');

function verifyTelegram(initData, token) {
  if (!initData || !token) return false;

  const params = new URLSearchParams(initData);
  const hash = params.get('hash');

  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return false;

  params.delete('hash');

  const authDate = Number(params.get('auth_date'));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || authDate > now + 60 || now - authDate > 86400) {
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

  const received = Buffer.from(hash, 'hex');
  const calculated = Buffer.from(calculatedHash, 'hex');

  return received.length === calculated.length &&
    crypto.timingSafeEqual(received, calculated);
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({
      error: 'Метод не поддерживается'
    });
  }

  const url = process.env.SUPABASE_URL;
  const key =
    process.env.SUPABASE_SECRET_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY;
  const token = process.env.TELEGRAM_BOT_TOKEN;

  if (!url || !key || !token) {
    return res.status(500).json({
      error: 'Не настроены переменные сервера'
    });
  }

  const { initData, submissionId } = req.body || {};

  if (!verifyTelegram(initData, token)) {
    return res.status(401).json({
      error: 'Не удалось проверить Telegram'
    });
  }

  let user;

  try {
    const params = new URLSearchParams(initData);
    user = JSON.parse(params.get('user') || '{}');
  } catch {
    return res.status(401).json({
      error: 'Не удалось определить пользователя'
    });
  }

  if (!user.id) {
    return res.status(401).json({
      error: 'Пользователь Telegram не найден'
    });
  }

  if (
    typeof submissionId !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(submissionId)
  ) {
    return res.status(400).json({
      error: 'Неверный номер задания'
    });
  }

  const baseUrl = url.replace(/\/$/, '');

  const headers = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json'
  };

  try {
    // Находим родителя по Telegram ID
    const parentResponse = await fetch(
      `${baseUrl}/rest/v1/parents?telegram_id=eq.${encodeURIComponent(user.id)}&select=id&limit=1`,
      { headers }
    );

    const parents = await parentResponse.json();

    if (!parentResponse.ok) {
      throw new Error('Не удалось проверить родителя');
    }

    if (!parents.length) {
      return res.status(403).json({
        error: 'Родитель не найден'
      });
    }

    const parentId = parents[0].id;

    // Получаем задание и проверяем его владельца
    const recordResponse = await fetch(
      `${baseUrl}/rest/v1/homework_submissions?id=eq.${encodeURIComponent(submissionId)}&select=id,child_id,photo_path&limit=1`,
      { headers }
    );

    const records = await recordResponse.json();

    if (!recordResponse.ok) {
      throw new Error('Не удалось найти задание');
    }

    if (!records.length) {
      return res.status(404).json({
        error: 'Задание не найдено'
      });
    }

    const submission = records[0];

    // Проверяем, что ребёнок принадлежит этому родителю
    const childResponse = await fetch(
      `${baseUrl}/rest/v1/children?id=eq.${encodeURIComponent(submission.child_id)}&parent_id=eq.${encodeURIComponent(parentId)}&select=id&limit=1`,
      { headers }
    );

    const children = await childResponse.json();

    if (!childResponse.ok) {
      throw new Error('Не удалось проверить владельца задания');
    }

    if (!children.length) {
      return res.status(403).json({
        error: 'Нет доступа к этому заданию'
      });
    }

    // Удаляем запись о задании
    const deleteResponse = await fetch(
      `${baseUrl}/rest/v1/homework_submissions?id=eq.${encodeURIComponent(submissionId)}&child_id=eq.${encodeURIComponent(submission.child_id)}`,
      {
        method: 'DELETE',
        headers: {
          ...headers,
          Prefer: 'return=representation'
        }
      }
    );

    const deletedRecords = await deleteResponse.json();

    if (!deleteResponse.ok) {
      throw new Error('Не удалось удалить задание');
    }

    if (!Array.isArray(deletedRecords) || !deletedRecords.length) {
      return res.status(409).json({
        error: 'Задание не было удалено'
      });
    }

    // Удаляем фотографию из хранилища
    let photoCleanupWarning = false;

    if (submission.photo_path) {
      const photoPath = submission.photo_path
        .split('/')
        .map(encodeURIComponent)
        .join('/');

      const photoResponse = await fetch(
        `${baseUrl}/storage/v1/object/homework-photos/${photoPath}`,
        {
          method: 'DELETE',
          headers
        }
      );

      if (!photoResponse.ok) {
        photoCleanupWarning = true;
        console.error(
          'Не удалось удалить фотографию:',
          await photoResponse.text()
        );
      }
    }

    return res.status(200).json({
      success: true,
      message: 'Задание удалено',
      photoCleanupWarning
    });

  } catch (error) {
    console.error('Parent delete submission error:', error.message);

    return res.status(500).json({
      error: 'Не удалось удалить задание',
      details: error.message
    });
  }
};
