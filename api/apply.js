/**
 * POST /api/apply
 * 상담 신청서를 구글 시트에 한 줄 추가합니다.
 *
 * 필요한 환경변수 (Vercel → Settings → Environment Variables):
 *   GOOGLE_SERVICE_ACCOUNT_JSON  서비스 계정 JSON 파일의 전체 내용
 *   GOOGLE_SHEET_ID              시트 URL의 /d/ 와 /edit 사이 문자열
 *   GOOGLE_SHEET_RANGE           (선택) 기본값 "A:E" (첫 번째 탭)
 *
 * 문자 알림 (선택 — 넷 다 없으면 문자 단계를 건너뜁니다):
 *   SOLAPI_API_KEY               Solapi API Key
 *   SOLAPI_API_SECRET            Solapi API Secret
 *   SOLAPI_SENDER                Solapi 에 사전 등록한 발신번호
 *   SOLAPI_ADMIN_TO              알림을 받을 번호 (쉼표로 여러 개 가능)
 *
 * 외부 의존성 없음 — Node 내장 crypto 로 JWT 를 직접 서명합니다.
 */

const crypto = require('crypto');

const SCOPE = 'https://www.googleapis.com/auth/spreadsheets';
const MAX_LEN = 100;

function b64url(input) {
  return Buffer.from(input).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** 서비스 계정으로 access token 을 발급받습니다. */
async function getAccessToken(creds) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: creds.client_email,
    scope: SCOPE,
    aud: creds.token_uri || 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  }));

  const signature = crypto
    .createSign('RSA-SHA256')
    .update(`${header}.${claims}`)
    .sign(creds.private_key);

  const assertion = `${header}.${claims}.${
    signature.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }`;

  const res = await fetch(creds.token_uri || 'https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }),
  });

  if (!res.ok) {
    throw new Error(`token request failed: ${res.status} ${await res.text()}`);
  }
  return (await res.json()).access_token;
}

/** 시트 맨 아래에 한 행을 덧붙입니다. */
async function appendRow(token, sheetId, range, row) {
  const url = `https://sheets.googleapis.com/v4/spreadsheets/${
    encodeURIComponent(sheetId)
  }/values/${encodeURIComponent(range)}:append`
    + '?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS';

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ values: [row] }),
  });

  if (!res.ok) {
    throw new Error(`sheets append failed: ${res.status} ${await res.text()}`);
  }
}

/**
 * 자격증명을 두 가지 방식 중 아무거나로 받습니다.
 *   (A) GOOGLE_SERVICE_ACCOUNT_JSON  — JSON 파일 전체를 그대로 붙여넣기
 *   (B) GOOGLE_SERVICE_ACCOUNT_EMAIL + GOOGLE_PRIVATE_KEY — 두 값만 따로
 * (B) 의 경우 붙여넣기 과정에서 줄바꿈이 리터럴 "\n" 으로 들어와도 복원합니다.
 */
function loadCredentials() {
  const raw = process.env.GOOGLE_SERVICE_ACCOUNT_JSON;
  if (raw) {
    const parsed = JSON.parse(raw);
    if (!parsed.client_email || !parsed.private_key) {
      throw new Error('JSON is missing client_email or private_key');
    }
    return parsed;
  }

  const client_email = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL;
  let private_key = process.env.GOOGLE_PRIVATE_KEY;
  if (!client_email || !private_key) {
    throw new Error(
      'set GOOGLE_SERVICE_ACCOUNT_JSON, or both GOOGLE_SERVICE_ACCOUNT_EMAIL and GOOGLE_PRIVATE_KEY'
    );
  }

  private_key = private_key.trim();
  // 따옴표로 감싸 붙여넣은 경우 제거
  if (
    (private_key.startsWith('"') && private_key.endsWith('"')) ||
    (private_key.startsWith("'") && private_key.endsWith("'"))
  ) {
    private_key = private_key.slice(1, -1);
  }
  // 리터럴 \n 을 실제 줄바꿈으로
  private_key = private_key.replace(/\\n/g, '\n');

  if (!private_key.includes('BEGIN PRIVATE KEY')) {
    throw new Error('GOOGLE_PRIVATE_KEY does not look like a PEM private key');
  }
  return { client_email, private_key };
}

/* ---------------------------------------------------------------------------
 * Solapi 문자 발송
 * ------------------------------------------------------------------------- */

const SOLAPI_ENDPOINT = 'https://api.solapi.com/messages/v4/send-many/detail';

/** EUC-KR 기준 바이트 수. 90 바이트를 넘으면 SMS 가 아니라 LMS 로 보내야 합니다. */
function smsByteLength(text) {
  let n = 0;
  for (const ch of text) n += ch.charCodeAt(0) > 0x7f ? 2 : 1;
  return n;
}

function digitsOnly(value) {
  return String(value || '').replace(/\D/g, '');
}

/**
 * 대표에게 신청 알림 문자를 보냅니다.
 * 환경변수가 하나라도 없으면 조용히 건너뜁니다(문자는 부가 기능).
 * 반환값: 'sent' | 'skipped' | 'failed'
 */
async function notifyBySms({ name, phone, insta, submittedAt }) {
  const apiKey = process.env.SOLAPI_API_KEY;
  const apiSecret = process.env.SOLAPI_API_SECRET;
  const from = digitsOnly(process.env.SOLAPI_SENDER);
  const recipients = (process.env.SOLAPI_ADMIN_TO || '')
    .split(',')
    .map(digitsOnly)
    .filter(Boolean);

  if (!apiKey || !apiSecret || !from || recipients.length === 0) {
    return 'skipped';
  }

  const text =
    `[스튜디오도윤] 새 상담 신청\n\n` +
    `이름: ${name}\n` +
    `연락처: ${phone}\n` +
    `인스타: @${insta}\n` +
    `접수: ${submittedAt.slice(5, 16)}`;

  const type = smsByteLength(text) <= 90 ? 'SMS' : 'LMS';

  // Solapi 인증: HMAC-SHA256(date + salt, apiSecret)
  const date = new Date().toISOString();
  const salt = crypto.randomBytes(32).toString('hex');
  const signature = crypto
    .createHmac('sha256', apiSecret)
    .update(date + salt)
    .digest('hex');

  const res = await fetch(SOLAPI_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization:
        `HMAC-SHA256 apiKey=${apiKey}, date=${date}, salt=${salt}, signature=${signature}`,
    },
    body: JSON.stringify({
      messages: recipients.map((to) => ({
        to,
        from,
        text,
        type,
        ...(type === 'LMS' ? { subject: '새 상담 신청' } : {}),
      })),
    }),
  });

  const bodyText = await res.text();
  if (!res.ok) {
    throw new Error(`solapi ${res.status}: ${bodyText}`);
  }

  // 요청 자체는 200 이어도 개별 건이 실패할 수 있습니다.
  let parsed = null;
  try { parsed = JSON.parse(bodyText); } catch { /* 형식이 바뀌었어도 무시 */ }
  const failed = parsed && Number(parsed.failedMessageList?.length || 0) > 0;
  if (failed) {
    throw new Error(`solapi partial failure: ${JSON.stringify(parsed.failedMessageList)}`);
  }

  return 'sent';
}

/** 한국 시간 기준 "2026-08-23 18:06:12". 시트에서 정렬이 되도록 이 형식을 씁니다. */
function kstTimestamp() {
  const parts = new Intl.DateTimeFormat('sv-SE', {
    timeZone: 'Asia/Seoul',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    hour12: false,
  }).format(new Date());
  return parts.replace(',', '');
}

function clean(value) {
  return typeof value === 'string' ? value.trim().slice(0, MAX_LEN) : '';
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ ok: false, error: 'method_not_allowed' });
  }

  // --- 입력 파싱 -----------------------------------------------------------
  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { body = null; }
  }
  if (!body || typeof body !== 'object') {
    return res.status(400).json({ ok: false, error: 'invalid_body' });
  }

  // 봇 차단용 허니팟 — 사람에게는 보이지 않는 필드가 채워져 있으면 조용히 버립니다.
  if (clean(body.company)) {
    return res.status(200).json({ ok: true });
  }

  const name = clean(body.name);
  const phone = clean(body.phone);
  const insta = clean(body.insta).replace(/^@/, '');

  const valid =
    name.length >= 2 &&
    /^01[016789]-?\d{3,4}-?\d{4}$/.test(phone.replace(/\s/g, '')) &&
    insta.length >= 2;

  if (!valid) {
    return res.status(400).json({ ok: false, error: 'validation_failed' });
  }

  // --- 시트에 기록 ---------------------------------------------------------
  const sheetId = process.env.GOOGLE_SHEET_ID;
  const range = process.env.GOOGLE_SHEET_RANGE || 'A:E';

  let creds;
  try {
    creds = loadCredentials();
  } catch (err) {
    console.error('credential config error:', err.message);
    return res.status(500).json({ ok: false, error: 'server_not_configured' });
  }
  if (!sheetId) {
    console.error('missing env: GOOGLE_SHEET_ID');
    return res.status(500).json({ ok: false, error: 'server_not_configured' });
  }

  const submittedAt = kstTimestamp();
  const source = clean(req.headers['referer'] || '') || '-';

  try {
    const token = await getAccessToken(creds);
    await appendRow(token, sheetId, range, [submittedAt, name, phone, insta, source]);
  } catch (err) {
    console.error('apply failed:', err.message);
    return res.status(502).json({ ok: false, error: 'sheet_write_failed' });
  }

  // 시트 기록이 곧 접수 완료다. 문자는 알림일 뿐이므로, 실패해도 신청자에게는
  // 성공으로 응답한다 — 문자 한도 초과 때문에 신청을 놓치는 게 더 큰 손실이다.
  let notified = 'skipped';
  try {
    notified = await notifyBySms({ name, phone, insta, submittedAt });
  } catch (err) {
    notified = 'failed';
    console.error('sms notify failed:', err.message);
  }

  return res.status(200).json({ ok: true, notified });
};
