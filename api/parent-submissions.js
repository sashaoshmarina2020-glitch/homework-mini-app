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

async function supabaseGet(path, filters) {
  const baseUrl = SUPABASE_URL.replace(/\/+$/, '');
  const url = new URL(`${baseUrl}/rest/v1/${path}`);

  Object.entries(filters).forEach(([key, value]) => {
    url.searchParams.set(key, value);
  });

  return fetch(url.toString(), {
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json'
    }
  });
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Method not allowed' });
  }

  if (!SUPABASE_URL || !SUPABASE_KEY || !TELEGRAM_BOT_TOKEN) {
    return send(res, 500, {
      error: 'Server configuration error'
    });
  }

  const user = verifyTelegram(req.body?.initData);

  if (!user || !user.id) {
    return send(res, 401, {
      error: 'Invalid Telegram authorization'
    });
  }

  try {
    const parentResponse = await supabaseGet('parents', {
      telegram_id: `eq.${user.id}`,
      select: 'id'
    });

    if (!parentResponse.ok) {
      return send(res, 500, {
        error: 'Could not find parent',
        details: await parentResponse.text()
      });
    }

    const parents = await parentResponse.json();

    if (!parents.length) {
      return send(res, 200, { submissions: [] });
    }

    const parentId = parents[0].id;

    const childrenResponse = await supabaseGet('children', {
      parent_id: `eq.${parentId}`,
      select: 'id,nickname,grade'
    });

    if (!childrenResponse.ok) {
      return send(res, 500, {
        error: 'Could not load children',
        details: await childrenResponse.text()
      });
    }

    const children = await childrenResponse.json();

    if (!children.length) {
      return send(res, 200, { submissions: [] });
    }

    const childIds = children.map(child => child.id);

    const submissionsResponse = await supabaseGet(
      'homework_submissions',
      {
        child_id: `in.(${childIds.join(',')})`,
        select: 'id,child_id,subject,status,guiding_questions,parent_answers,understanding_result,created_at',
        order: 'created_at.desc'
      }
    );

    if (!submissionsResponse.ok) {
      return send(res, 500, {
        error: 'Could not load submissions',
        details: await submissionsResponse.text()
      });
    }

    const submissions = await submissionsResponse.json();

    const result = submissions.map(submission => ({
      ...submission,
      child: children.find(
        child => child.id === submission.child_id
      )
    }));

    return send(res, 200, {
      submissions: result
    });

  } catch (error) {
    return send(res, 500, {
      error: 'Server error',
      details: error.message
    });
  }
};
