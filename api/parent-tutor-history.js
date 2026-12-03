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
    const { initData } = req.body || {};
    const user = verifyTelegram(initData);

    if (!user?.id) {
      return send(res, 401, { error: 'Не удалось подтвердить Telegram' });
    }

    const parentResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/parents?telegram_id=eq.${encodeURIComponent(user.id)}&select=id`,
      { headers: headers() }
    );

    if (!parentResponse.ok) {
      return send(res, 500, { error: 'Не удалось загрузить аккаунт' });
    }

    const parents = await parentResponse.json();

    if (!parents.length) {
      return send(res, 404, { error: 'Аккаунт родителя не найден' });
    }

    const parentId = parents[0].id;

    const [ordersResponse, questionsResponse] = await Promise.all([
      fetch(
        `${SUPABASE_URL}/rest/v1/tutor_orders?parent_id=eq.${parentId}&select=id,question_count,status,created_at,confirmed_at&order=created_at.desc`,
        { headers: headers() }
      ),
      fetch(
        `${SUPABASE_URL}/rest/v1/tutor_questions?parent_id=eq.${parentId}&select=id,question,photo_path,answer,status,created_at,answered_at&order=created_at.desc`,
        { headers: headers() }
      )
    ]);

    if (!ordersResponse.ok || !questionsResponse.ok) {
      return send(res, 500, { error: 'Не удалось загрузить историю' });
    }

    const orders = await ordersResponse.json();
    const questions = await questionsResponse.json();

    const paidQuestions = orders
      .filter(order => order.status === 'paid')
      .reduce((sum, order) => sum + Number(order.question_count || 0), 0);

    const remainingQuestions = Math.max(0, paidQuestions - questions.length);

    const questionsWithPhotos = await Promise.all(
      questions.map(async question => {
        let photoUrl = null;

        if (question.photo_path) {
          const photoResponse = await fetch(
            `${SUPABASE_URL}/storage/v1/object/sign/tutor-photos/${question.photo_path}`,
            {
              method: 'POST',
              headers: headers(),
              body: JSON.stringify({ expiresIn: 300 })
            }
          );

          if (photoResponse.ok) {
            const photoData = await photoResponse.json();
            photoUrl = photoData.signedURL
              ? `${SUPABASE_URL}/storage/v1${photoData.signedURL}`
              : null;
          }
        }

        return {
          ...question,
          photoUrl
        };
      })
    );

    return send(res, 200, {
      success: true,
      remainingQuestions,
      paidQuestions,
      usedQuestions: questions.length,
      orders,
      questions: questionsWithPhotos
    });

  } catch (error) {
    console.error('parent-tutor-history error:', error);
    return send(res, 500, { error: 'Внутренняя ошибка сервера' });
  }
};
