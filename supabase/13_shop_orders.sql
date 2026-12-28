-- EARLY COFFEE LAB — Supabase 추가분 : 자사몰 주문(장바구니 · 포트원 V2 결제) 초안
-- -----------------------------------------------------------------------------
-- 배포 전 설계 파일입니다. 라이브 DB에는 아직 적용하지 않았습니다.
-- 적용 순서(권장): 01~14 적용 후 이 파일 실행 → 마지막에 08_grants.sql 재실행
--                   → Edge Function verify-payment 배포 + PORTONE_API_SECRET 설정
--
-- 흐름
--   1) 브라우저가 장바구니/주문서를 검증해 rpc_shop_order_create 로 pending 주문을 만든다.
--      (상품명·단가·배송비·총액은 서버가 ecl_products / ecl_settings 기준으로 다시 계산한다.)
--   2) 브라우저가 포트원 V2 SDK(PortOne.requestPayment)로 결제를 진행한다.
--      paymentId 는 주문번호(id)와 같은 값을 쓴다.
--   3) Edge Function verify-payment 가 포트원 API 로 실제 결제금액을 확인해
--      DB 주문 총액과 대조한 뒤 status='paid' 로 바꾼다.
--   4) 관리자는 rpc_admin_orders / rpc_admin_order_status 로 주문을 조회·변경한다.
--
-- 기존 ecl_products · ecl_posts · ecl_partners · ecl_members 는 변경하지 않는다.
-- -----------------------------------------------------------------------------

-- 배송비 설정(프런트 SHOP_PAY_CONFIG.shippingFee / freeShippingThreshold 와 같은 기본값)
insert into ecl_settings (key, val) values
  ('shop_shipping_fee', '3000'),
  ('shop_free_shipping', '28000')
on conflict (key) do nothing;

-- ---------------------------------------------------------------- 1. 주문 테이블
create table if not exists ecl_orders (
  id                      text primary key,                 -- 주문번호 = 포트원 paymentId (ECL-YYYYMMDD-XXXXXX)
  member_id               text not null default '',         -- 로그인 회원이면 ecl_members.id, 비회원이면 ''
  orderer_name            text not null default '',
  orderer_phone           text not null default '',
  orderer_email           text not null default '',
  receiver_name           text not null default '',
  receiver_phone          text not null default '',
  receiver_address        text not null default '',
  receiver_address_detail text not null default '',
  delivery_memo           text not null default '',
  items                   jsonb not null default '[]'::jsonb,-- [{productId,name,size,unitPrice,qty,grind,lineTotal}]
  subtotal                integer not null default 0,       -- 상품 합계
  shipping_fee            integer not null default 0,       -- 배송비
  total_amount            integer not null default 0,       -- 결제 총액
  status                  text not null default 'pending'
                          check (status in ('pending','paid','cancelled','test_paid')),
  payment_method          text not null default 'card'
                          check (payment_method in ('card','trans','vbank')),
  payment_id              text not null default '',         -- 포트원 V2 paymentId
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now(),
  paid_at                 timestamptz
);

create index if not exists ecl_orders_created_idx on ecl_orders (created_at desc);
create index if not exists ecl_orders_member_idx  on ecl_orders (member_id) where member_id <> '';
create index if not exists ecl_orders_status_idx  on ecl_orders (status, created_at desc);
create unique index if not exists ecl_orders_payment_id_uidx
  on ecl_orders (payment_id) where payment_id <> '';

-- anon / authenticated 는 테이블 직접 접근 불가. 모든 접근은 SECURITY DEFINER RPC 로만.
alter table ecl_orders enable row level security;
revoke all on table ecl_orders from anon, authenticated;
grant all on table ecl_orders to service_role;
drop policy if exists ecl_orders_service_all on ecl_orders;
create policy ecl_orders_service_all on ecl_orders
  for all to service_role using (true) with check (true);

-- ---------------------------------------------------------------- 2. 주문 생성 (공개)
-- 클라이언트가 보낸 금액은 믿지 않고, 상품(jsonb sizes)과 배송비 설정으로 서버가 다시 계산한다.
create or replace function rpc_shop_order_create(p_token text, p_order jsonb)
returns jsonb
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare
  v_order jsonb := coalesce(p_order, '{}'::jsonb);
  m       ecl_members;
  v_member_id text := '';
  v_orderer_name text;
  v_orderer_phone text;
  v_orderer_email text;
  v_receiver_name text;
  v_receiver_phone text;
  v_receiver_addr text;
  v_receiver_detail text;
  v_memo text;
  v_pay text;
  v_items jsonb := '[]'::jsonb;
  el jsonb;
  v_pid text;
  v_size text;
  v_grind text;
  v_qty text;
  v_q int;
  v_data jsonb;
  v_sizes jsonb;
  sz jsonb;
  v_price int;
  v_found boolean;
  v_pname text;
  v_subtotal int := 0;
  v_fee int := 3000;
  v_free int := 28000;
  v_ship int;
  v_total int;
  v_id text;
  i int;
begin
  if jsonb_typeof(v_order) <> 'object' then
    raise exception '주문 정보를 읽지 못했습니다.' using errcode = 'PT400';
  end if;

  -- 로그인 회원 토큰이 유효하면 회원 id 를 붙인다(클라이언트가 보낸 memberId 는 쓰지 않는다).
  if trim(coalesce(p_token, '')) <> '' then
    m := ecl_member_by_token(p_token);
    if m.id is not null then v_member_id := m.id; end if;
  end if;

  v_orderer_name  := left(trim(coalesce(v_order->>'ordererName', '')), 40);
  v_orderer_phone := left(trim(coalesce(v_order->>'ordererPhone', '')), 30);
  v_orderer_email := left(trim(coalesce(v_order->>'ordererEmail', '')), 120);
  v_receiver_name := left(trim(coalesce(v_order->>'receiverName', '')), 40);
  v_receiver_phone := left(trim(coalesce(v_order->>'receiverPhone', '')), 30);
  v_receiver_addr := left(trim(coalesce(v_order->>'receiverAddress', '')), 200);
  v_receiver_detail := left(trim(coalesce(v_order->>'receiverAddressDetail', '')), 120);
  v_memo := left(trim(coalesce(v_order->>'deliveryMemo', '')), 300);
  v_pay := lower(trim(coalesce(v_order->>'paymentMethod', 'card')));

  if v_orderer_name = '' then raise exception '주문자 이름을 입력해 주세요.' using errcode = 'PT400'; end if;
  if length(regexp_replace(v_orderer_phone, '\D', '', 'g')) < 9 then
    raise exception '주문자 연락처를 정확히 입력해 주세요.' using errcode = 'PT400';
  end if;
  if v_orderer_email !~ '^[^@[:space:]]+@[^@[:space:]]+\.[A-Za-z]{2,}$' then
    raise exception '주문자 이메일 주소를 확인해 주세요.' using errcode = 'PT400';
  end if;
  if v_receiver_name = '' then raise exception '받는 사람 이름을 입력해 주세요.' using errcode = 'PT400'; end if;
  if length(regexp_replace(v_receiver_phone, '\D', '', 'g')) < 9 then
    raise exception '받는 사람 연락처를 정확히 입력해 주세요.' using errcode = 'PT400';
  end if;
  if length(v_receiver_addr) < 5 then raise exception '받는 주소를 입력해 주세요.' using errcode = 'PT400'; end if;
  if v_pay not in ('card', 'trans', 'vbank') then raise exception '결제 수단을 확인해 주세요.' using errcode = 'PT400'; end if;

  if jsonb_typeof(v_order->'items') <> 'array' or jsonb_array_length(v_order->'items') = 0 then
    raise exception '장바구니가 비어 있습니다.' using errcode = 'PT400';
  end if;
  if jsonb_array_length(v_order->'items') > 30 then
    raise exception '한 번에 주문할 수 있는 품목이 너무 많습니다.' using errcode = 'PT400';
  end if;

  for el in select * from jsonb_array_elements(v_order->'items') loop
    if jsonb_typeof(el) <> 'object' then continue; end if;
    v_pid := left(trim(coalesce(el->>'productId', '')), 60);
    v_size := left(trim(coalesce(el->>'size', '')), 30);
    v_grind := left(trim(coalesce(el->>'grind', '')), 30);
    if v_grind = '' then v_grind := '홀빈'; end if;
    v_qty := trim(coalesce(el->>'qty', ''));

    if v_pid = '' or v_size = '' then
      raise exception '주문 상품 정보가 올바르지 않습니다.' using errcode = 'PT400';
    end if;
    if v_qty !~ '^[0-9]{1,2}$' then
      raise exception '주문 수량을 확인해 주세요.' using errcode = 'PT400';
    end if;
    v_q := v_qty::int;
    if v_q < 1 or v_q > 99 then
      raise exception '주문 수량은 1개부터 99개까지 가능합니다.' using errcode = 'PT400';
    end if;
    if v_grind not in ('홀빈', '에스프레소', '핸드드립', '콜드브루', '프렌치프레스', '분쇄 없음') then
      raise exception '분쇄도 옵션을 확인해 주세요.' using errcode = 'PT400';
    end if;

    -- ecl_products.data 안의 sizes: [[label, price, smartstoreNo], ...]
    v_data := null;
    select p.data into v_data from ecl_products p where p.id = v_pid;
    if v_data is null then
      select p.data into v_data from ecl_products p where p.data->>'id' = v_pid limit 1;
    end if;
    if v_data is null then
      raise exception '주문 상품을 찾을 수 없습니다: %', v_pid using errcode = 'PT400';
    end if;

    v_sizes := coalesce(v_data->'sizes', '[]'::jsonb);
    v_found := false;
    v_price := null;
    if jsonb_typeof(v_sizes) = 'array' then
      for sz in select * from jsonb_array_elements(v_sizes) loop
        if jsonb_typeof(sz) = 'array'
           and coalesce(sz->>0, '') = v_size
           and coalesce(sz->>1, '') ~ '^[0-9]{1,9}$' then
          v_price := (sz->>1)::int;
          v_found := true;
          exit;
        end if;
      end loop;
    end if;
    if not v_found or v_price is null then
      raise exception '선택한 상품 용량을 찾을 수 없습니다: % / %', v_pid, v_size using errcode = 'PT400';
    end if;

    v_pname := coalesce(nullif(trim(coalesce(v_data->>'name', '')), ''),
                        nullif(trim(coalesce(el->>'name', '')), ''),
                        v_pid);
    v_items := v_items || jsonb_build_array(jsonb_build_object(
      'productId', coalesce(nullif(trim(coalesce(v_data->>'id', '')), ''), v_pid),
      'name', left(v_pname, 80),
      'size', v_size,
      'unitPrice', v_price,
      'qty', v_q,
      'grind', v_grind,
      'lineTotal', v_price * v_q
    ));
    v_subtotal := v_subtotal + v_price * v_q;
  end loop;

  if jsonb_array_length(v_items) = 0 then
    raise exception '주문 상품 정보가 올바르지 않습니다.' using errcode = 'PT400';
  end if;

  -- 배송비 설정(값이 없거나 이상하면 기본값 3,000원 / 28,000원 이상 무료)
  begin
    select nullif(trim(val), '')::int into v_fee from ecl_settings where key = 'shop_shipping_fee';
  exception when others then v_fee := null; end;
  begin
    select nullif(trim(val), '')::int into v_free from ecl_settings where key = 'shop_free_shipping';
  exception when others then v_free := null; end;
  v_fee := coalesce(v_fee, 3000);
  v_free := coalesce(v_free, 28000);
  v_ship := case when v_subtotal >= v_free then 0 else v_fee end;
  v_total := v_subtotal + v_ship;

  -- 주문번호( = paymentId ) 생성 — 충돌하면 다시 뽑는다.
  v_id := null;
  for i in 1..12 loop
    v_id := 'ECL-' || to_char(now() at time zone 'Asia/Seoul', 'YYYYMMDD') || '-'
            || upper(substr(md5(random()::text || clock_timestamp()::text || i::text), 1, 6));
    exit when not exists (select 1 from ecl_orders where id = v_id);
  end loop;
  if v_id is null then raise exception '주문번호를 만들지 못했습니다. 잠시 뒤 다시 시도해 주세요.' using errcode = 'PT500'; end if;

  insert into ecl_orders (
    id, member_id, orderer_name, orderer_phone, orderer_email,
    receiver_name, receiver_phone, receiver_address, receiver_address_detail,
    delivery_memo, items, subtotal, shipping_fee, total_amount,
    status, payment_method
  ) values (
    v_id, v_member_id, v_orderer_name, v_orderer_phone, v_orderer_email,
    v_receiver_name, v_receiver_phone, v_receiver_addr, v_receiver_detail,
    v_memo, v_items, v_subtotal, v_ship, v_total,
    'pending', v_pay
  );

  return jsonb_build_object('ok', true, 'order', jsonb_build_object(
    'id', v_id,
    'memberId', v_member_id,
    'ordererName', v_orderer_name, 'ordererPhone', v_orderer_phone, 'ordererEmail', v_orderer_email,
    'receiverName', v_receiver_name, 'receiverPhone', v_receiver_phone,
    'receiverAddress', v_receiver_addr, 'receiverAddressDetail', v_receiver_detail,
    'deliveryMemo', v_memo,
    'items', v_items,
    'subtotal', v_subtotal, 'shippingFee', v_ship, 'totalAmount', v_total,
    'status', 'pending', 'paymentMethod', v_pay
  ));
end $$;

-- ---------------------------------------------------------------- 3. 관리자 주문 조회 · 상태 변경 (초안)
create or replace function ecl_admin_order_json(o ecl_orders) returns jsonb
language sql stable security definer set search_path = public, extensions, pg_temp as $$
  select jsonb_build_object(
    'id', o.id,
    'memberId', o.member_id,
    'ordererName', o.orderer_name, 'ordererPhone', o.orderer_phone, 'ordererEmail', o.orderer_email,
    'receiverName', o.receiver_name, 'receiverPhone', o.receiver_phone,
    'receiverAddress', o.receiver_address, 'receiverAddressDetail', o.receiver_address_detail,
    'deliveryMemo', o.delivery_memo,
    'items', coalesce(o.items, '[]'::jsonb),
    'subtotal', o.subtotal, 'shippingFee', o.shipping_fee, 'totalAmount', o.total_amount,
    'status', o.status, 'paymentMethod', o.payment_method, 'paymentId', o.payment_id,
    'createdAt', o.created_at, 'updatedAt', o.updated_at, 'paidAt', o.paid_at
  )
$$;

create or replace function rpc_admin_orders(
  p_token text,
  p_status text default '',
  p_limit integer default 100
) returns jsonb
language plpgsql stable security definer set search_path = public, extensions, pg_temp as $$
declare
  v_status text := lower(trim(coalesce(p_status, '')));
  v_limit int := greatest(1, least(coalesce(p_limit, 100), 300));
  v_orders jsonb;
begin
  perform ecl_admin_gate(p_token);
  if v_status <> '' and v_status not in ('pending','paid','cancelled','test_paid') then
    raise exception '주문 상태 값을 확인해 주세요.' using errcode = 'PT400';
  end if;

  select coalesce(jsonb_agg(ecl_admin_order_json(o) order by o.created_at desc), '[]'::jsonb)
    into v_orders
  from (
    select * from ecl_orders
    where (v_status = '' or status = v_status)
    order by created_at desc
    limit v_limit
  ) o;

  return jsonb_build_object('ok', true, 'orders', v_orders);
end $$;

create or replace function rpc_admin_order_status(
  p_token text,
  p_id text,
  p_status text
) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare
  v_id text := left(trim(coalesce(p_id, '')), 60);
  v_status text := lower(trim(coalesce(p_status, '')));
  o ecl_orders;
begin
  perform ecl_admin_gate(p_token);
  if v_id = '' then raise exception '주문번호를 확인해 주세요.' using errcode = 'PT400'; end if;
  if v_status not in ('pending','paid','cancelled','test_paid') then
    raise exception '주문 상태 값을 확인해 주세요.' using errcode = 'PT400';
  end if;

  update ecl_orders
     set status = v_status,
         updated_at = now(),
         paid_at = case when v_status = 'paid' and paid_at is null then now() else paid_at end
   where id = v_id
   returning * into o;
  if o.id is null then raise exception '주문을 찾을 수 없습니다.' using errcode = 'PT404'; end if;

  return jsonb_build_object('ok', true, 'order', ecl_admin_order_json(o));
end $$;

-- ---------------------------------------------------------------- 4. 권한
revoke all on function ecl_admin_order_json(ecl_orders) from public;
revoke all on function rpc_shop_order_create(text, jsonb) from public;
grant execute on function rpc_shop_order_create(text, jsonb) to anon, authenticated;
revoke all on function rpc_admin_orders(text, text, integer) from public;
grant execute on function rpc_admin_orders(text, text, integer) to anon, authenticated;
revoke all on function rpc_admin_order_status(text, text, text) from public;
grant execute on function rpc_admin_order_status(text, text, text) to anon, authenticated;
