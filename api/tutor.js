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

function supabaseHeaders(extra = {}) {
  return {
    apikey: SUPABASE_KEY,
    Authorization: `Bearer ${SUPABASE_KEY}`,
    ...extra
  };
}

async function getParentId(telegramId) {
  const baseUrl = SUPABASE_URL.replace(/\/$/, '');
  const lookupUrl =
    `${baseUrl}/rest/v1/parents?telegram_id=eq.${encodeURIComponent(String(telegramId))}&select=id`;

  // Сначала ищем уже зарегистрированного родителя.
  const lookupResponse = await fetch(lookupUrl, {
    headers: supabaseHeaders()
  });

  if (!lookupResponse.ok) {
    throw new Error('Не удалось проверить аккаунт родителя');
  }

  const parents = await lookupResponse.json();

  if (Array.isArray(parents) && parents.length > 0) {
    return parents[0].id;
  }

  // Если родителя ещё нет, создаём запись автоматически.
  const createResponse = await fetch(
    `${baseUrl}/rest/v1/parents`,
    {
      method: 'POST',
      headers: supabaseHeaders({
        'Content-Type': 'application/json',
        Prefer: 'return=representation'
      }),
      body: JSON.stringify({
        telegram_id: String(telegramId)
      })
    }
  );

  const responseText = await createResponse.text();
  let createdParents = null;

  try {
    createdParents = responseText ? JSON.parse(responseText) : null;
  } catch {
    createdParents = null;
  }

  if (
    createResponse.ok &&
    Array.isArray(createdParents) &&
    createdParents[0]?.id
  ) {
    return createdParents[0].id;
  }

  // Если два запроса одновременно создавали одного родителя,
  // повторно ищем запись: возможно, её уже успел создать другой запрос.
  const retryResponse = await fetch(lookupUrl, {
    headers: supabaseHeaders()
  });

  if (retryResponse.ok) {
    const retryParents = await retryResponse.json();

    if (Array.isArray(retryParents) && retryParents[0]?.id) {
      return retryParents[0].id;
    }
  }

  console.error('Не удалось создать аккаунт родителя:', {
    status: createResponse.status,
    response: responseText.slice(0, 300)
  });

  throw new Error('Не удалось создать аккаунт родителя');
}

async function createSignedPhotoUrl(photoPath) {
  const response = await fetch(
    `${SUPABASE_URL}/storage/v1/object/sign/tutor-photos/${photoPath
      .split('/')
      .map(encodeURIComponent)
      .join('/')}`,
    {
      method: 'POST',
      headers: supabaseHeaders({
        'Content-Type': 'application/json'
      }),
      body: JSON.stringify({ expiresIn: 300 })
    }
  );

  if (!response.ok) return null;

  const data = await response.json();

  if (!data.signedURL) return null;

  return data.signedURL.startsWith('http')
    ? data.signedURL
    : `${SUPABASE_URL}/storage/v1${data.signedURL}`;
}

function isValidUuid(value) {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
  );
}

async function checkAdmin(user) {
  if (!ADMIN_TELEGRAM_ID) {
    return {
      ok: false,
      status: 500,
      error: 'Не настроен ADMIN_TELEGRAM_ID'
    };
  }

  if (String(user.id) !== String(ADMIN_TELEGRAM_ID)) {
    return {
      ok: false,
      status: 403,
      error: 'Доступ запрещён'
    };
  }

  return { ok: true };
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return send(res, 405, {
      error: 'Метод не поддерживается'
    });
  }

  if (!SUPABASE_URL || !SUPABASE_KEY || !TELEGRAM_BOT_TOKEN) {
    return send(res, 500, {
      error: 'Не настроены переменные окружения'
    });
  }

  try {
    const {
      action,
      initData,
      question,
      questionCount,
      photoBase64,
      photoType,
      orderId,
      questionId,
      answer
    } = req.body || {};

    const user = verifyTelegram(initData);

    if (!user?.id) {
      return send(res, 401, {
        error: 'Не удалось подтвердить Telegram'
      });
    }

    // 1. Родитель отправляет вопрос помощнику
    if (action === 'ask') {
      const text = String(question || '').trim();

      if (!text) {
        return send(res, 400, {
          error: 'Напишите вопрос'
        });
      }

      if (text.length > 5000) {
        return send(res, 400, {
          error: 'Вопрос слишком длинный'
        });
      }

      const parentId = await getParentId(user.id);
      let photoPath = null;

      if (photoBase64) {
        const allowedTypes = {
          'image/jpeg': 'jpg',
          'image/png': 'png',
          'image/webp': 'webp'
        };

        const extension = allowedTypes[photoType];

        if (!extension) {
          return send(res, 400, {
            error: 'Поддерживаются только JPEG, PNG и WebP'
          });
        }

        const cleanBase64 = String(photoBase64)
          .replace(/^data:image\/[a-zA-Z0-9.+-]+;base64,/, '');

        const imageBuffer = Buffer.from(cleanBase64, 'base64');

        if (!imageBuffer.length || imageBuffer.length > 5 * 1024 * 1024) {
          return send(res, 400, {
            error: 'Размер фотографии не должен превышать 5 МБ'
          });
        }

        photoPath =
          `${parentId}/${Date.now()}-${crypto.randomBytes(6).toString('hex')}.${extension}`;

        const uploadResponse = await fetch(
          `${SUPABASE_URL}/storage/v1/object/tutor-photos/${photoPath
            .split('/')
            .map(encodeURIComponent)
            .join('/')}`,
          {
            method: 'POST',
            headers: supabaseHeaders({
              'Content-Type': photoType,
              'x-upsert': 'false'
            }),
            body: imageBuffer
          }
        );

        if (!uploadResponse.ok) {
          return send(res, 500, {
            error: 'Не удалось загрузить фотографию'
          });
        }
      }

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/rpc/create_tutor_question`,
        {
          method: 'POST',
          headers: supabaseHeaders({
            'Content-Type': 'application/json'
          }),
          body: JSON.stringify({
            p_parent_id: parentId,
            p_question: text,
            p_photo_path: photoPath
          })
        }
      );

      const result = await response.text();

      if (!response.ok) {
        if (photoPath) {
          await fetch(
            `${SUPABASE_URL}/storage/v1/object/tutor-photos`,
            {
              method: 'DELETE',
              headers: supabaseHeaders({
                'Content-Type': 'application/json'
              }),
              body: JSON.stringify({ prefixes: [photoPath] })
            }
          ).catch(() => {});
        }

        if (result.includes('Нет доступных вопросов')) {
          return send(res, 403, {
            error: 'Нет доступных вопросов. Сначала оформите пакет.'
          });
        }

        return send(res, 500, {
          error: 'Не удалось отправить вопрос'
        });
      }

      return send(res, 200, {
        success: true,
        questionId: result.replace(/"/g, '')
      });
    }

    // 2. Родитель получает историю и остаток вопросов
    if (action === 'history') {
      const parentId = await getParentId(user.id);

      const [ordersResponse, questionsResponse] = await Promise.all([
        fetch(
          `${SUPABASE_URL}/rest/v1/tutor_orders?parent_id=eq.${parentId}&select=id,question_count,status,created_at&order=created_at.desc`,
          { headers: supabaseHeaders() }
        ),
        fetch(
          `${SUPABASE_URL}/rest/v1/tutor_questions?parent_id=eq.${parentId}&select=id,question,photo_path,answer,status,created_at&order=created_at.desc`,
          { headers: supabaseHeaders() }
        )
      ]);

      if (!ordersResponse.ok || !questionsResponse.ok) {
        return send(res, 500, {
          error: 'Не удалось загрузить историю'
        });
      }

      const orders = await ordersResponse.json();
      const questions = await questionsResponse.json();

      const paidQuestions = orders
        .filter(order => order.status === 'paid')
        .reduce(
          (sum, order) => sum + Number(order.question_count || 0),
          0
        );

      const remainingQuestions = Math.max(
        0,
        paidQuestions - questions.length
      );

      const questionsWithPhotos = await Promise.all(
        questions.map(async item => ({
          ...item,
          photoUrl: item.photo_path
            ? await createSignedPhotoUrl(item.photo_path)
            : null
        }))
      );

      return send(res, 200, {
        success: true,
        remainingQuestions,
        paidQuestions,
        usedQuestions: questions.length,
        orders,
        questions: questionsWithPhotos
      });
    }

    // 3. Родитель создаёт заявку на пакет
    if (action === 'create-order') {
      const count = Number(questionCount);

      if (![3, 5, 10].includes(count)) {
        return send(res, 400, {
          error: 'Можно выбрать пакет из 3, 5 или 10 вопросов'
        });
      }

      const parentId = await getParentId(user.id);

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/tutor_orders`,
        {
          method: 'POST',
          headers: supabaseHeaders({
            'Content-Type': 'application/json',
            Prefer: 'return=representation'
          }),
          body: JSON.stringify({
            parent_id: parentId,
            question_count: count,
            status: 'pending'
          })
        }
      );

      const responseText = await response.text();
      let data = null;

      try {
        data = responseText ? JSON.parse(responseText) : null;
      } catch {
        data = null;
      }

      if (!response.ok) {
        // Возвращаем безопасную диагностику Supabase без URL и секретных ключей.
        let details = 'Supabase не вернул подробности ошибки';

        if (data && typeof data === 'object') {
          details =
            data.message ||
            data.details ||
            data.hint ||
            data.code ||
            details;
        } else if (responseText) {
          details = responseText.slice(0, 500);
        }

        console.error('create-order Supabase error:', {
          status: response.status,
          details
        });

        return send(res, response.status >= 400 ? response.status : 500, {
          error: 'Не удалось создать заявку',
          details
        });
      }

      if (!Array.isArray(data) || !data[0]) {
        console.error('create-order returned unexpected response:', {
          status: response.status,
          responseReceived: Boolean(responseText)
        });

        return send(res, 500, {
          error: 'Заявка не создана: Supabase вернул неожиданный ответ'
        });
      }

      return send(res, 200, {
        success: true,
        order: data[0]
      });
    }

    // Административные действия
    const adminActions = [
      'admin-orders',
      'confirm-order',
      'admin-questions',
      'admin-answer'
    ];

    if (adminActions.includes(action)) {
      const adminCheck = await checkAdmin(user);

      if (!adminCheck.ok) {
        return send(res, adminCheck.status, {
          error: adminCheck.error
        });
      }
    }

    // 4. Администратор получает список заявок
    if (action === 'admin-orders') {
      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/tutor_orders?select=id,parent_id,question_count,status,created_at,parents(telegram_id)&order=created_at.desc`,
        { headers: supabaseHeaders() }
      );

      const data = await response.json();

      if (!response.ok) {
        return send(res, 500, {
          error: 'Не удалось загрузить заявки'
        });
      }

      return send(res, 200, {
        success: true,
        orders: data
      });
    }

    // 5. Администратор подтверждает оплату
    if (action === 'confirm-order') {
      if (!isValidUuid(orderId)) {
        return send(res, 400, {
          error: 'Некорректный номер заявки'
        });
      }

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/tutor_orders?id=eq.${encodeURIComponent(orderId)}&status=eq.pending`,
        {
          method: 'PATCH',
          headers: supabaseHeaders({
            'Content-Type': 'application/json',
            Prefer: 'return=representation'
          }),
          body: JSON.stringify({
            status: 'paid'
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {
        return send(res, 500, {
          error: 'Не удалось подтвердить оплату'
        });
      }

      if (!Array.isArray(data) || data.length === 0) {
        return send(res, 409, {
          error: 'Заявка не найдена или уже подтверждена'
        });
      }

      return send(res, 200, {
        success: true,
        message: 'Оплата подтверждена, вопросы начислены',
        order: data[0]
      });
    }

    // 6. Администратор получает вопросы родителей
    if (action === 'admin-questions') {
      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/tutor_questions?select=id,parent_id,question,photo_path,answer,status,created_at,parents(telegram_id)&order=created_at.desc`,
        { headers: supabaseHeaders() }
      );

      const data = await response.json();

      if (!response.ok) {
        return send(res, 500, {
          error: 'Не удалось загрузить вопросы'
        });
      }

      const questionsWithPhotos = await Promise.all(
        data.map(async item => ({
          ...item,
          photoUrl: item.photo_path
            ? await createSignedPhotoUrl(item.photo_path)
            : null
        }))
      );

      return send(res, 200, {
        success: true,
        questions: questionsWithPhotos
      });
    }

    // 7. Администратор отправляет ответ на вопрос
    if (action === 'admin-answer') {
      if (!isValidUuid(questionId)) {
        return send(res, 400, {
          error: 'Некорректный номер вопроса'
        });
      }

      const answerText = String(answer || '').trim();

      if (!answerText) {
        return send(res, 400, {
          error: 'Введите ответ'
        });
      }

      if (answerText.length > 10000) {
        return send(res, 400, {
          error: 'Ответ слишком длинный'
        });
      }

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/tutor_questions?id=eq.${encodeURIComponent(questionId)}`,
        {
          method: 'PATCH',
          headers: supabaseHeaders({
            'Content-Type': 'application/json',
            Prefer: 'return=representation'
          }),
          body: JSON.stringify({
            answer: answerText,
            status: 'answered'
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {
        return send(res, 500, {
          error: 'Не удалось сохранить ответ'
        });
      }

      if (!Array.isArray(data) || data.length === 0) {
        return send(res, 404, {
          error: 'Вопрос не найден'
        });
      }

      return send(res, 200, {
        success: true,
        message: 'Ответ сохранён',
        question: data[0]
      });
    }

    return send(res, 400, {
      error: 'Неизвестное действие'
    });

  } catch (error) {
    console.error('tutor API error:', error);

    return send(res, 500, {
      error: error.message || 'Внутренняя ошибка сервера'
    });
  }
};
