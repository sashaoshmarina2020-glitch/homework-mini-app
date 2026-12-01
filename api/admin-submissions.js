const crypto = require("crypto");

function verifyTelegramData(initData, botToken) {
  const params = new URLSearchParams(initData || "");
  const hash = params.get("hash");

  if (!hash) return null;

  params.delete("hash");

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secretKey = crypto
    .createHmac("sha256", "WebAppData")
    .update(botToken)
    .digest();

  const calculatedHash = crypto
    .createHmac("sha256", secretKey)
    .update(dataCheckString)
    .digest("hex");

  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(calculatedHash, "hex");

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  const authDate = Number(params.get("auth_date"));

  if (!authDate || Date.now() / 1000 - authDate > 86400) {
    return null;
  }

  try {
    return JSON.parse(params.get("user"));
  } catch {
    return null;
  }
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const botToken = process.env.TELEGRAM_BOT_TOKEN;
  const adminId = process.env.ADMIN_TELEGRAM_ID;
  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!botToken || !adminId || !supabaseUrl || !serviceKey) {
    return res.status(500).json({ error: "Server settings missing" });
  }

  const user = verifyTelegramData(req.body?.initData, botToken);

  if (!user || String(user.id) !== String(adminId)) {
    return res.status(403).json({ error: "Access denied" });
  }

  try {
    const response = await fetch(
      `${supabaseUrl}/rest/v1/homework_submissions?select=*,children(nickname,grade)&order=created_at.desc`,
      {
        headers: {
          apikey: serviceKey,
          Authorization: `Bearer ${serviceKey}`
        }
      }
    );

    const data = await response.json();

    if (!response.ok) {
      return res.status(response.status).json({
        error: "Не удалось получить задания",
        details: data.message || data.details || data.hint
      });
    }

    return res.status(200).json({ submissions: data });

  } catch (error) {
    return res.status(500).json({
      error: "Ошибка сервера",
      details: error.message
    });
  }
};
