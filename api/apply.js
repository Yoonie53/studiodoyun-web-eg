/**
 * POST /api/apply
 * 상담 신청서를 구글 시트에 한 줄 추가합니다.
 *
 * 필요한 환경변수 (Vercel → Settings → Environment Variables):
 *   GOOGLE_SERVICE_ACCOUNT_JSON  서비스 계정 JSON 파일의 전체 내용
 *   GOOGLE_SHEET_ID              시트 URL의 /d/ 와 /edit 사이 문자열
 *   GOOGLE_SHEET_RANGE           (선택) 기본값 "A:E" (첫 번째 탭)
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

  const submittedAt = new Date().toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' });
  const source = clean(req.headers['referer'] || '') || '-';

  try {
    const token = await getAccessToken(creds);
    await appendRow(token, sheetId, range, [submittedAt, name, phone, insta, source]);
  } catch (err) {
    console.error('apply failed:', err.message);
    return res.status(502).json({ ok: false, error: 'sheet_write_failed' });
  }

  return res.status(200).json({ ok: true });
};
