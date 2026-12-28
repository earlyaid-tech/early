// verify-payment — 포트원 V2 결제를 서버에서 확인하고 DB 주문을 paid 로 바꾼다.
//
//   브라우저 → { paymentId, orderId } → 이 함수
//            → GET https://api.portone.io/payments/{paymentId}  (Authorization: Bearer PORTONE_API_SECRET)
//            → ecl_orders 의 total_amount 와 실제 결제 amount.total 대조
//            → 일치하고 status=PAID 이면 ecl_orders.status='paid', payment_id·paid_at 기록
//
// 필요한 Edge Function Secret
//   - PORTONE_API_SECRET : 포트원 V2 API Secret (프런트엔드에 절대 넣지 않는다)
//   - SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY(또는 SUPABASE_SECRET_KEYS)는 Supabase가 자동 제공
// 배포 예: supabase functions deploy verify-payment --no-verify-jwt
// (프런트가 anon/publishable 키의 apikey 헤더로 부르므로 naver-auth 와 같은 방식)
//
// 주의: 실제 DB 적용 전 초안이다. ecl_orders 테이블(13_shop_orders.sql)이 먼저 있어야 한다.

const ALLOWED = [
  'https://early-inc.com',
  'https://www.early-inc.com',
  'https://earlyaid-tech.github.io',
  'http://localhost:8080',
];

const PORTONE_API = 'https://api.portone.io';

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

function text(v: unknown, max = 120): string {
  return String(v == null ? '' : v).trim().slice(0, max);
}

function tokenOk(v: string): boolean {
  return v.length > 0 && v.length <= 100 && !/\s/.test(v);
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

function supaHeaders(key: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    apikey: key,
    Authorization: 'Bearer ' + key,
    Accept: 'application/json',
    ...extra,
  };
}

type OrderRow = {
  id: string;
  status: string;
  total_amount: number | string;
  payment_id?: string;
  payment_method?: string;
};

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: headers(req) });
  if (req.method !== 'POST') return reply(req, { ok: false, error: 'POST 로 호출해 주세요.' }, 405);

  const serviceKey = serverKey();
  if (!SUPA || !serviceKey) {
    return reply(req, { ok: false, error: '결제 검증 서버가 준비되지 않았습니다. (SUPABASE 키)' }, 503);
  }
  const secret = (Deno.env.get('PORTONE_API_SECRET') || '').trim();
  if (!secret) {
    return reply(req, { ok: false, error: '결제 검증이 아직 준비되지 않았습니다. (PORTONE_API_SECRET)' }, 503);
  }

  let body: Record<string, unknown> = {};
  try {
    body = await req.json();
  } catch (_) {
    return reply(req, { ok: false, error: '요청을 읽지 못했습니다.' }, 400);
  }
  const paymentId = text(body.paymentId, 100);
  const orderId = text(body.orderId, 100) || paymentId;
  if (!tokenOk(paymentId) || !tokenOk(orderId)) {
    return reply(req, { ok: false, error: '결제번호(paymentId)와 주문번호(orderId)가 필요합니다.' }, 400);
  }

  // 1) 포트원 V2 결제 조회 — 시크릿은 서버에만 둔다.
  let pRes: Response;
  try {
    pRes = await fetch(PORTONE_API + '/payments/' + encodeURIComponent(paymentId), {
      headers: { Authorization: 'Bearer ' + secret, Accept: 'application/json' },
    });
  } catch (_) {
    return reply(req, { ok: false, error: '포트원 결제 서버에 연결하지 못했습니다.' }, 502);
  }
  if (pRes.status === 404) {
    return reply(req, { ok: false, error: '포트원에서 결제 정보를 찾을 수 없습니다.' }, 404);
  }
  if (!pRes.ok) {
    let detail = '';
    try {
      const j = await pRes.json();
      detail = text((j as Record<string, unknown>)?.message, 200);
    } catch (_) { /* 응답 본문을 읽지 못해도 상태코드로 답한다 */ }
    return reply(req, { ok: false, error: detail || ('포트원 결제 조회에 실패했습니다 (' + pRes.status + ')') }, 502);
  }
  let payment: Record<string, unknown> = {};
  try {
    payment = await pRes.json();
  } catch (_) {
    return reply(req, { ok: false, error: '포트원 결제 응답을 읽지 못했습니다.' }, 502);
  }

  const pId = text(payment.id, 100) || text(payment.paymentId, 100);
  if (pId !== paymentId) {
    return reply(req, { ok: false, error: '포트원 결제번호가 요청과 일치하지 않습니다.' }, 409);
  }
  const pStatus = text(payment.status, 60).toUpperCase();
  const amountObj = (payment.amount && typeof payment.amount === 'object') ? payment.amount as Record<string, unknown> : {};
  const pAmount = Number(amountObj.total);
  const pCurrency = text(payment.currency, 10).toUpperCase() || 'KRW';

  // 2) DB 주문 조회 (service_role)
  let orderRows: OrderRow[] = [];
  try {
    const oRes = await fetch(
      SUPA + '/rest/v1/ecl_orders?id=eq.' + encodeURIComponent(orderId) + '&select=*',
      { headers: supaHeaders(serviceKey) },
    );
    if (!oRes.ok) {
      return reply(req, { ok: false, error: '주문 정보를 읽지 못했습니다.' }, 502);
    }
    const j = await oRes.json();
    orderRows = Array.isArray(j) ? j as OrderRow[] : [];
  } catch (_) {
    return reply(req, { ok: false, error: '주문 서버에 연결하지 못했습니다.' }, 502);
  }
  const order = orderRows[0];
  if (!order) {
    return reply(req, { ok: false, error: '주문을 찾을 수 없습니다.' }, 404);
  }

  // 3) 서버 금액 대조 — 클라이언트가 보낸 금액은 쓰지 않는다.
  const expected = Number(order.total_amount);
  if (!Number.isFinite(pAmount) || pAmount !== expected) {
    return reply(req, {
      ok: false,
      error: '결제 금액이 주문 금액과 일치하지 않습니다.',
      expectedAmount: expected,
      paidAmount: Number.isFinite(pAmount) ? pAmount : null,
    }, 409);
  }
  if (pCurrency !== 'KRW') {
    return reply(req, { ok: false, error: '결제 통화가 주문과 일치하지 않습니다.' }, 409);
  }
  if (order.payment_id && order.payment_id !== paymentId) {
    return reply(req, { ok: false, error: '이미 다른 결제번호가 연결된 주문입니다.' }, 409);
  }
  if (order.status === 'paid') {
    if (order.payment_id === paymentId) {
      return reply(req, { ok: true, status: 'paid', orderId, paymentId, amount: pAmount, alreadyPaid: true });
    }
    return reply(req, { ok: false, error: '이미 결제 완료된 주문입니다.' }, 409);
  }
  if (order.status === 'cancelled') {
    return reply(req, { ok: false, error: '취소된 주문은 결제 완료로 바꿀 수 없습니다.' }, 409);
  }

  // 4) 상태 반영
  if (pStatus === 'PAID') {
    const nowIso = new Date().toISOString();
    try {
      const uRes = await fetch(
        SUPA + '/rest/v1/ecl_orders?id=eq.' + encodeURIComponent(orderId) + '&status=eq.' + encodeURIComponent(order.status),
        {
          method: 'PATCH',
          headers: supaHeaders(serviceKey, { 'Content-Type': 'application/json', Prefer: 'return=representation' }),
          body: JSON.stringify({ status: 'paid', payment_id: paymentId, paid_at: nowIso, updated_at: nowIso }),
        },
      );
      if (!uRes.ok) {
        return reply(req, { ok: false, error: '주문 상태를 저장하지 못했습니다.' }, 502);
      }
      const updated = await uRes.json();
      if (!Array.isArray(updated) || !updated.length) {
        // 동시에 다른 요청이 먼저 처리했을 수 있다 — 다시 읽어 확인한다.
        const again = await fetch(
          SUPA + '/rest/v1/ecl_orders?id=eq.' + encodeURIComponent(orderId) + '&select=id,status,payment_id',
          { headers: supaHeaders(serviceKey) },
        ).then((r) => r.json()).catch(() => []);
        const row = Array.isArray(again) ? again[0] : null;
        if (row && row.status === 'paid' && row.payment_id === paymentId) {
          return reply(req, { ok: true, status: 'paid', orderId, paymentId, amount: pAmount, alreadyPaid: true });
        }
        return reply(req, { ok: false, error: '주문 상태를 확인하지 못했습니다. 잠시 뒤 다시 조회해 주세요.' }, 409);
      }
    } catch (_) {
      return reply(req, { ok: false, error: '주문 상태를 저장하지 못했습니다.' }, 502);
    }
    return reply(req, { ok: true, status: 'paid', orderId, paymentId, amount: pAmount });
  }

  if (pStatus === 'VIRTUAL_ACCOUNT_ISSUED') {
    if (!order.payment_id) {
      try {
        await fetch(
          SUPA + '/rest/v1/ecl_orders?id=eq.' + encodeURIComponent(orderId),
          {
            method: 'PATCH',
            headers: supaHeaders(serviceKey, { 'Content-Type': 'application/json' }),
            body: JSON.stringify({ payment_id: paymentId, updated_at: new Date().toISOString() }),
          },
        );
      } catch (_) { /* 가상계좌 발급 사실은 응답에 그대로 담아 보낸다 */ }
    }
    return reply(req, {
      ok: true,
      status: 'pending',
      orderId,
      paymentId,
      amount: pAmount,
      portoneStatus: pStatus,
      message: '가상계좌가 발급되었습니다. 입금이 확인되면 paid 로 바뀝니다.',
    });
  }

  return reply(req, {
    ok: false,
    error: '결제가 아직 승인되지 않았습니다.',
    portoneStatus: pStatus,
  }, 409);
});
