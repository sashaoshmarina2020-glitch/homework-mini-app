```javascript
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

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return send(res, 405, { error: 'Method not allowed' });
  }

  if (!SUPABASE_URL || !SUPABASE_KEY || !TELEGRAM_BOT_TOKEN) {
    return send(res, 500, { error: 'Server configuration error' });
  }

  const user = verifyTelegram(req.body?.initData);

  if (!user || !user.id) {
    return send(res, 401, { error: 'Invalid Telegram authorization' });
  }

  const submissionId = req.body?.submissionId;
  const answers = req.body?.answers;

  if (
    typeof submissionId !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(submissionId)
  ) {
    return send(res, 400, { error: 'Invalid submission ID' });
  }

  if (typeof answers !== 'string' || !answers.trim()) {
    return send(res, 400, { error: 'Please enter the answers' });
  }

  if (answers.length > 20000) {
    return send(res, 400, { error: 'Answers are too long' });
  }

  try {
    const headers = {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json'
    };

    const parentResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/parents?telegram_id=eq.${user.id}&select=id`,
      { headers }
    );

    if (!parentResponse.ok) {
      return send(res, 500, { error: 'Could not find parent' });
    }

    const parents = await parentResponse.json();

    if (!parents.length) {
      return send(res, 403, { error: 'Parent not found' });
    }

    const parentId = parents[0].id;

    const childrenResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/children?parent_id=eq.${parentId}&select=id`,
      { headers }
    );

    if (!childrenResponse.ok) {
      return send(res, 500, { error: 'Could not load children' });
    }

    const children = await childrenResponse.json();
    const childIds = children.map(child => child.id);

    if (!childIds.length) {
      return send(res, 403, { error: 'No children found' });
    }

    const submissionResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/homework_submissions?id=eq.${submissionId}&select=id,child_id`,
      { headers }
    );

    if (!submissionResponse.ok) {
      return send(res, 500, { error: 'Could not check submission' });
    }

    const submissions = await submissionResponse.json();
    const submission = submissions[0];

    if (!submission || !childIds.includes(submission.child_id)) {
      return send(res, 403, { error: 'Access denied' });
    }

    const updateResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/homework_submissions?id=eq.${submissionId}&child_id=eq.${submission.child_id}`,
      {
        method: 'PATCH',
        headers: {
          ...headers,
          Prefer: 'return=representation'
        },
        body: JSON.stringify({
          parent_answers: answers.trim(),
          status: 'answered'
        })
      }
    );

    if (!updateResponse.ok) {
      return send(res, 500, {
        error: 'Could not save answers',
        details: await updateResponse.text()
      });
    }

    return send(res, 200, {
      success: true,
      message: 'Answers saved'
    });

  } catch (error) {
    return send(res, 500, {
      error: 'Server error',
      details: error.message
    });
  }
};
```
