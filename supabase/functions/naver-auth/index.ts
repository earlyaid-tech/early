// naver-auth — 네이버 로그인 code 를 확인해 프로필로 바꾸고, DB 가 믿을 수 있는 서명을 붙여 돌려준다.
//
//   브라우저 → (code, state) → 이 함수 → 네이버 토큰 교환 → 프로필 확인
//            → service_role 로 ecl_naver_sign(payload) 호출 → {ok, payload, sig, prefill}
//   브라우저는 payload + sig 를 rpc_naver_login / rpc_naver_complete 로 보내고,
//   서명 검증은 DB(ecl_settings.naver_bridge_secret)가 한다.
// CLIENT SECRET 은 Edge Function Secret(NAVER_CLIENT_SECRET) 또는 ecl_settings(naver_client_secret)에만
// 있고, 응답·로그에 남기지 않는다.

const ALLOWED = [
  'https://early-inc.com',
  'https://www.early-inc.com',
  'http://localhost:8080',
];

function originOf(req: Request): string {
  const o = (req.headers.get('origin') || '').trim();
  if (ALLOWED.indexOf(o) >= 0) return o;
  if (/^http:\/\/127\.0\.0\.1(:\d+)?$/.test(o)) return o;
  if (/^http:\/\/localhost(:\d+)?$/.test(o)) return o;
  return '';
}

function headers(req: Request): Record<string, string> {
  const o = originOf(req);
  return {
    'Access-Control-Allow-Origin': o || 'https://early-inc.com',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  };
}

function reply(req: Request, body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: headers(req) });
}

function digits(v: unknown): string {
  return String(v == null ? '' : v).replace(/\D/g, '');
}

function text(v: unknown, max = 120): string {
  return String(v == null ? '' : v).trim().slice(0, max);
}

const SUPA = (Deno.env.get('SUPABASE_URL') || '').replace(/\/+$/, '');

/* 서버 권한 키 — 새 프로젝트는 SUPABASE_SECRET_KEYS(JSON 사전)로 준다. */
function serverKey(): string {
  const direct = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') || '';
  if (direct) return direct;
  const raw = Deno.env.get('SUPABASE_SECRET_KEYS') || '';
  if (!raw) return '';
  try {
    const j = JSON.parse(raw) as Record<string, unknown>;
    for (const k of Object.keys(j)) {
      const v = j[k];
      if (typeof v === 'string' && v) return v;
    }
  } catch (_) { /* 아래에서 빈 값으로 처리 */ }
  return '';
}

/* 네이버 앱 키 — Edge Secret 이 있으면 그것을, 없으면 DB(ecl_settings)에서 service_role 로 읽는다. */
let oauthMemo: Promise<{ id: string; secret: string }> | null = null;
function oauthKeys(): Promise<{ id: string; secret: string }> {
  const envId = Deno.env.get('NAVER_CLIENT_ID') || '';
  const envSecret = Deno.env.get('NAVER_CLIENT_SECRET') || '';
  if (envId && envSecret) return Promise.resolve({ id: envId, secret: envSecret });
  if (oauthMemo) return oauthMemo;
  oauthMemo = (async () => {
    let id = envId;
    let secret = envSecret;
    const key = serverKey();
    if (SUPA && key) {
      try {
        const r = await fetch(SUPA + '/rest/v1/rpc/ecl_naver_oauth', {
          method: 'POST',
          headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
          body: '{}',
        });
        const j = await r.json();
        if (j && typeof j === 'object') {
          if (!id && typeof j.client_id === 'string') id = j.client_id;
          if (!secret && typeof j.client_secret === 'string') secret = j.client_secret;
        }
      } catch (_) { /* 아래에서 준비 안 됨으로 답한다 */ }
    }
    return { id, secret };
  })();
  return oauthMemo;
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: headers(req) });
  if (req.method !== 'POST') return reply(req, { ok: false, error: 'POST 로 호출해 주세요.' }, 405);

  const key = serverKey();
  if (!SUPA || !key) {
    return reply(req, { ok: false, error: '네이버 로그인이 아직 준비되지 않았습니다.' }, 503);
  }
  const keys = await oauthKeys();
  if (!keys.id || !keys.secret) {
    return reply(req, { ok: false, error: '네이버 로그인이 아직 준비되지 않았습니다.' }, 503);
  }

  let body: Record<string, unknown> = {};
  try {
    body = await req.json();
  } catch (_) {
    return reply(req, { ok: false, error: '요청을 읽지 못했습니다.' }, 400);
  }
  const code = text(body.code, 400);
  const state = text(body.state, 200);
  if (!code) return reply(req, { ok: false, error: '네이버 로그인 코드가 없습니다.' }, 400);
  if (/\s/.test(code)) return reply(req, { ok: false, error: '네이버 로그인 코드가 올바르지 않습니다.' }, 400);

  // 1) code → access_token
  const tokenUrl = 'https://nid.naver.com/oauth2.0/token'
    + '?grant_type=authorization_code'
    + '&client_id=' + encodeURIComponent(keys.id)
    + '&client_secret=' + encodeURIComponent(keys.secret)
    + '&code=' + encodeURIComponent(code)
    + '&state=' + encodeURIComponent(state);
  let token: Record<string, unknown> = {};
  try {
    const r = await fetch(tokenUrl, { headers: { Accept: 'application/json' } });
    token = await r.json();
  } catch (_) {
    return reply(req, { ok: false, error: '네이버 로그인 서버에 연결하지 못했습니다.' }, 502);
  }
  const accessToken = text(token.access_token, 1000);
  if (!accessToken) {
    return reply(req, { ok: false, error: '네이버 로그인 확인에 실패했습니다. 다시 시도해 주세요.' }, 401);
  }

  // 2) access_token → 프로필
  let prof: Record<string, unknown> = {};
  try {
    const r = await fetch('https://openapi.naver.com/v1/nid/me', {
      headers: { Authorization: 'Bearer ' + accessToken, Accept: 'application/json' },
    });
    prof = await r.json();
  } catch (_) {
    return reply(req, { ok: false, error: '네이버 계정 정보를 가져오지 못했습니다.' }, 502);
  }
  const res = (prof && typeof prof === 'object' ? (prof as Record<string, unknown>).response : null) as
    Record<string, unknown> | null;
  if (!res || text(res.id, 60) === '') {
    return reply(req, { ok: false, error: '네이버 계정 정보를 확인하지 못했습니다.' }, 401);
  }

  // 3) payload — 네이버가 확인해 준 값만 담는다(10분 유효)
  const birthYear = digits(res.birthyear);
  const birthday = text(res.birthday, 5);
  const birth = /^\d{4}$/.test(birthYear) && /^\d{2}-\d{2}$/.test(birthday)
    ? birthYear + '-' + birthday
    : '';
  const avatar = /^https?:\/\//.test(text(res.profile_image, 2000)) ? text(res.profile_image, 2000) : '';
  const payload = JSON.stringify({
    provider: 'naver',
    uid: text(res.id, 60),
    email: text(res.email, 120).toLowerCase(),
    name: text(res.name, 40),
    nickname: text(res.nickname, 40),
    avatar: avatar,
    mobile: digits(res.mobile).slice(0, 20),
    birth: birth,
    exp: Math.floor(Date.now() / 1000) + 600,
  });

  // 4) DB 에 서명을 받는다 — 브리지 키는 DB 에만 있고 여기로 나오지 않는다.
  let sig = '';
  try {
    const r = await fetch(SUPA + '/rest/v1/rpc/ecl_naver_sign', {
      method: 'POST',
      headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ p_payload: payload }),
    });
    const j = await r.json();
    sig = typeof j === 'string' ? j : '';
  } catch (_) {
    sig = '';
  }
  if (!/^[0-9a-f]{64}$/.test(sig)) {
    return reply(req, { ok: false, error: '네이버 로그인 서명을 만들지 못했습니다.' }, 500);
  }

  const prefill = {
    provider: 'naver',
    email: text(res.email, 120).toLowerCase(),
    name: text(res.name, 40) || text(res.nickname, 40),
    nickname: text(res.nickname, 40),
    avatarUrl: avatar,
    phone: digits(res.mobile).slice(0, 20),
    birthDate: birth,
  };

  return reply(req, { ok: true, payload, sig, prefill });
});
