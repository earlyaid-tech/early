-- EARLY COFFEE LAB — Supabase 추가분 : 네이버 로그인 (Edge Function naver-auth ↔ DB 브리지)
-- 01~14 를 먼저 적용한 뒤 이 파일을 실행하고, 마지막에 08_grants.sql 을 다시 실행한다.
-- (08 은 public 의 rpc_* 함수에 anon 실행 권한을, ecl_* 내부 함수는 회수한다.)
--
-- 흐름
--   1) 브라우저가 네이버에서 code 를 받아 Edge Function naver-auth 로 보낸다.
--   2) naver-auth 가 code → 토큰 → 프로필(id·email·이름·별명·사진·연락처·생년월일)을 확인하고
--      payload(JSON 문자열)를 만든 뒤, service_role 권한으로 ecl_naver_sign() 을 불러 서명을 받는다.
--   3) 브라우저는 {payload, sig} 를 rpc_naver_login / rpc_naver_complete 로 보낸다.
--   4) DB 는 저장된 브리지 키로 서명·만료를 확인한 뒤에만 회원을 찾거나 새로 만든다.
-- 브리지 키는 ecl_settings 에만 있고, anon 은 ecl_naver_sign 을 부를 수 없으므로
-- 브라우저가 payload 를 지어내도 서명을 만들 수 없다.

-- ---------------------------------------------------------------- 1. 브리지 키 · 서명
insert into ecl_settings (key, val)
values ('naver_bridge_secret', encode(gen_random_bytes(32), 'hex'))
on conflict (key) do nothing;

create or replace function ecl_naver_secret() returns text
language sql stable security definer set search_path = public, extensions, pg_temp as $$
  select nullif(trim(coalesce((select val from ecl_settings where key = 'naver_bridge_secret'), '')), '')
$$;

create or replace function ecl_naver_sig(p_payload text) returns text
language plpgsql stable security definer set search_path = public, extensions, pg_temp as $$
declare
  v_secret text := ecl_naver_secret();
begin
  if v_secret is null or length(v_secret) < 32 then
    raise exception '네이버 로그인이 아직 준비되지 않았습니다. 얼리 커피랩으로 문의해 주세요.' using errcode = 'PT503';
  end if;
  return encode(hmac(convert_to(coalesce(p_payload, ''), 'utf8'),
                     convert_to(v_secret, 'utf8'), 'sha256'), 'hex');
end $$;

-- 서명 → 만료 → 모양 순서로 확인하고 payload(회원 id·이메일·이름·연락처·생년월일·exp)를 돌려준다.
create or replace function ecl_naver_verify(p_payload text, p_sig text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions, pg_temp as $$
declare
  v_payload text := coalesce(p_payload, '');
  v_sig text := lower(trim(coalesce(p_sig, '')));
  v jsonb;
  v_exp bigint;
begin
  if length(v_payload) > 4000 then
    raise exception '네이버 로그인 확인 값이 너무 큽니다.' using errcode = 'PT400';
  end if;
  if v_sig = '' then
    raise exception '네이버 로그인 확인이 필요합니다. 다시 시도해 주세요.' using errcode = 'PT401';
  end if;
  if ecl_naver_sig(v_payload) is distinct from v_sig then
    raise exception '네이버 로그인 확인 값이 맞지 않습니다. 다시 시도해 주세요.' using errcode = 'PT403';
  end if;

  begin
    v := v_payload::jsonb;
  exception when others then
    raise exception '네이버 로그인 확인 값을 읽지 못했습니다. 다시 시도해 주세요.' using errcode = 'PT400';
  end;
  if v is null or jsonb_typeof(v) <> 'object' then
    raise exception '네이버 로그인 확인 값을 읽지 못했습니다. 다시 시도해 주세요.' using errcode = 'PT400';
  end if;
  if lower(trim(coalesce(v->>'provider', ''))) <> 'naver' then
    raise exception '네이버 로그인 확인 값이 맞지 않습니다. 다시 시도해 주세요.' using errcode = 'PT403';
  end if;
  if trim(coalesce(v->>'uid', '')) = '' then
    raise exception '네이버 계정 정보를 확인하지 못했습니다. 다시 로그인해 주세요.' using errcode = 'PT400';
  end if;
  if coalesce(v->>'exp', '') !~ '^[0-9]{1,12}$' then
    raise exception '네이버 로그인 확인 값을 읽지 못했습니다. 다시 시도해 주세요.' using errcode = 'PT400';
  end if;
  v_exp := (v->>'exp')::bigint;
  if v_exp < extract(epoch from now())::bigint then
    raise exception '네이버 로그인 확인 시간이 지났습니다. 다시 로그인해 주세요.' using errcode = 'PT410';
  end if;

  return v;
end $$;

-- 신규 가입 화면이 미리 채울 값 — 네이버가 확인해 준 값만 쓴다.
create or replace function ecl_naver_prefill(v jsonb) returns jsonb
language sql immutable security definer set search_path = public, extensions, pg_temp as $$
  select jsonb_build_object(
    'provider', 'naver',
    'uid', trim(coalesce(v->>'uid', '')),
    'email', lower(trim(coalesce(v->>'email', ''))),
    'name', left(trim(coalesce(nullif(v->>'name', ''), v->>'nickname', '')), 40),
    'nickname', left(trim(coalesce(v->>'nickname', '')), 40),
    'avatarUrl', case when coalesce(v->>'avatar', '') ~* '^https?://' then v->>'avatar' else '' end,
    'phone', regexp_replace(coalesce(v->>'mobile', ''), '\D', '', 'g'),
    'birthDate', case when coalesce(v->>'birth', '') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' then v->>'birth' else '' end)
$$;

-- ---------------------------------------------------------------- 2. 기존 회원 로그인 / 신규 여부 확인
create or replace function rpc_naver_login(p_payload text, p_sig text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare
  v jsonb := ecl_naver_verify(p_payload, p_sig);
  v_uid text := trim(coalesce(v->>'uid', ''));
  v_email text := lower(trim(coalesce(v->>'email', '')));
  m ecl_members;
begin
  -- 1) 네이버 계정(uid)으로 찾는다 — 이메일을 주지 않는 설정이어도 찾을 수 있다.
  select * into m from ecl_members where auth_provider = 'naver' and auth_uid = v_uid;
  -- 2) 없을 때만, 네이버가 확인해 준 이메일과 같은 회원을 잇는다(이미 다른 소셜에 묶인 계정은 건드리지 않는다).
  if m.id is null and v_email <> '' then
    select * into m from ecl_members where lower(email) = v_email;
    if m.id is not null and coalesce(m.auth_uid, '') = '' then
      update ecl_members set auth_provider = 'naver', auth_uid = v_uid
       where id = m.id returning * into m;
    end if;
  end if;

  if m.id is null then
    return jsonb_build_object('ok', true, 'exists', false, 'provider', 'naver',
                              'email', v_email, 'profile', ecl_naver_prefill(v));
  end if;
  if m.status = 'blocked' then
    raise exception '이용이 정지된 계정입니다. 얼리 커피랩으로 문의해 주세요.' using errcode = 'PT403';
  end if;
  return jsonb_build_object('ok', true, 'exists', true, 'token', ecl_member_token(m.id),
                            'member', ecl_public_member(m), 'profile', ecl_member_profile(m));
end $$;

-- ---------------------------------------------------------------- 3. 신규 가입 마무리
drop function if exists rpc_naver_complete(text, text, text, text, text, text, text, text, text, text, text, text, text, text, text);
create or replace function rpc_naver_complete(
  p_payload text, p_sig text,
  p_type text, p_name text, p_phone text,
  p_biz_name text, p_biz_no text, p_manager text,
  p_email text default '', p_avatar text default '', p_birth_date text default '',
  p_gender text default '', p_address text default '', p_address_detail text default '',
  p_referrer text default ''
) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare
  v jsonb := ecl_naver_verify(p_payload, p_sig);
  v_uid text := trim(coalesce(v->>'uid', ''));
  v_nv_email text := lower(trim(coalesce(v->>'email', '')));
  v_input_email text := lower(left(trim(coalesce(p_email, '')), 120));
  v_nv_phone text := regexp_replace(coalesce(v->>'mobile', ''), '\D', '', 'g');
  v_nv_birth text := case when coalesce(v->>'birth', '') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
                          then v->>'birth' else '' end;
  v_nv_avatar text := case when coalesce(v->>'avatar', '') ~* '^https?://'
                           then left(v->>'avatar', 2000) else '' end;
  v_email text;
  v_type text := coalesce(nullif(trim(coalesce(p_type, '')), ''), 'general');
  v_name text := left(trim(coalesce(p_name, '')), 40);
  v_phone text := left(trim(coalesce(nullif(p_phone, ''), v_nv_phone)), 30);
  v_biz_name text := left(trim(coalesce(p_biz_name, '')), 40);
  v_biz_no text := regexp_replace(coalesce(p_biz_no, ''), '\D', '', 'g');
  v_manager text := left(trim(coalesce(p_manager, '')), 40);
  v_gender text := ecl_gender(p_gender);
  v_address text := left(trim(coalesce(p_address, '')), 200);
  v_address_detail text := left(trim(coalesce(p_address_detail, '')), 200);
  v_birth date := ecl_birth(coalesce(nullif(trim(coalesce(p_birth_date, '')), ''), v_nv_birth));
  v_referrer text := left(trim(coalesce(p_referrer, '')), 40);
  v_avatar text := nullif(ecl_avatar_url(coalesce(nullif(trim(coalesce(p_avatar, '')), ''), v_nv_avatar, '')), '');
  v_display text;
  m ecl_members;
begin
  -- 네이버가 확인해 준 이메일이 있으면 그것을 쓰고, 없을 때만 사용자가 적은 이메일을 쓴다.
  if v_nv_email <> '' then
    v_email := v_nv_email;
  else
    v_email := v_input_email;
  end if;
  if v_email = '' then
    raise exception '가입에 쓸 이메일을 적어 주세요.' using errcode = 'PT400';
  end if;
  if position('@' in v_email) = 0 then
    raise exception '이메일 주소를 확인해 주세요.' using errcode = 'PT400';
  end if;

  -- 같은 네이버 계정으로 이미 가입했으면 새로 만들지 않고 그대로 로그인시킨다.
  select * into m from ecl_members where auth_provider = 'naver' and auth_uid = v_uid;
  if m.id is not null then
    return jsonb_build_object('ok', true, 'exists', true, 'token', ecl_member_token(m.id),
                              'member', ecl_public_member(m), 'profile', ecl_member_profile(m));
  end if;

  if v_nv_email <> '' then
    -- 네이버가 확인해 준 이메일과 같은 기존 계정이면 그 계정으로 로그인시킨다.
    select * into m from ecl_members where lower(email) = v_email;
    if m.id is not null then
      return jsonb_build_object('ok', true, 'exists', true, 'token', ecl_member_token(m.id),
                                'member', ecl_public_member(m), 'profile', ecl_member_profile(m));
    end if;
  elsif exists (select 1 from ecl_members where lower(email) = v_email) then
    -- 확인되지 않은 이메일(사용자가 직접 적은 값)이 이미 있는 계정을 가리키면 붙이지 않는다.
    raise exception '이미 가입된 이메일입니다. 기존 계정으로 로그인해 주세요.' using errcode = 'PT409';
  end if;

  if v_type not in ('general', 'business') then
    raise exception '회원 유형을 선택해 주세요.' using errcode = 'PT400';
  end if;
  if length(regexp_replace(v_phone, '\D', '', 'g')) < 8 then
    raise exception '연락처를 확인해 주세요.' using errcode = 'PT400';
  end if;

  if v_type = 'business' then
    if length(v_biz_name) < 2 then
      raise exception '상호명을 적어주세요.' using errcode = 'PT400';
    end if;
    if length(v_biz_no) <> 10 then
      raise exception '사업자등록번호 10자리를 확인해 주세요.' using errcode = 'PT400';
    end if;
    if v_manager = '' then
      raise exception '담당자 성함을 적어주세요.' using errcode = 'PT400';
    end if;
    v_display := v_biz_name;
  else
    if v_name = '' then
      v_name := left(trim(coalesce(v->>'name', v->>'nickname', '')), 40);
    end if;
    if v_name = '' then
      raise exception '이름 또는 닉네임을 적어주세요.' using errcode = 'PT400';
    end if;
    v_display := v_name;
  end if;

  insert into ecl_members (
    id, type, display, name, biz_name, biz_no, manager, phone, email,
    status, pw_hash, auth_provider, auth_uid,
    gender, address, address_detail, birth_date, referrer, avatar_url, created_at)
  values (
    encode(gen_random_bytes(8), 'hex'), v_type, v_display,
    case when v_type = 'general' then v_display else '' end,
    case when v_type = 'business' then v_biz_name else '' end,
    case when v_type = 'business' then v_biz_no else '' end,
    case when v_type = 'business' then v_manager else '' end,
    v_phone, v_email, 'active', '', 'naver', v_uid,
    v_gender, v_address, v_address_detail, v_birth, v_referrer, coalesce(v_avatar, ''), now())
  returning * into m;

  return jsonb_build_object('ok', true, 'exists', true, 'token', ecl_member_token(m.id),
                            'member', ecl_public_member(m), 'profile', ecl_member_profile(m));
end $$;

-- ---------------------------------------------------------------- 4. 비밀번호가 없는 소셜 회원 안내 문구
create or replace function rpc_login(p_email text, p_password text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions, pg_temp as $$
declare
  v_email text := lower(trim(coalesce(p_email, '')));
  m ecl_members;
begin
  if v_email = '' or coalesce(p_password, '') = '' then
    raise exception '이메일과 비밀번호를 입력해 주세요.' using errcode = 'PT400';
  end if;
  select * into m from ecl_members where lower(email) = v_email;
  if m.id is null then
    raise exception '이메일 또는 비밀번호가 맞지 않습니다.' using errcode = 'PT401';
  end if;
  if coalesce(m.pw_hash, '') = '' then
    raise exception '카카오·구글·네이버로 가입한 계정입니다. 소셜 로그인으로 들어와 주세요.' using errcode = 'PT400';
  end if;
  if crypt(p_password, m.pw_hash) is distinct from m.pw_hash then
    raise exception '이메일 또는 비밀번호가 맞지 않습니다.' using errcode = 'PT401';
  end if;
  if m.status = 'blocked' then
    raise exception '이용이 정지된 계정입니다. 얼리 커피랩으로 문의해 주세요.' using errcode = 'PT403';
  end if;
  return jsonb_build_object('ok', true, 'token', ecl_member_token(m.id),
                            'member', ecl_public_member(m), 'profile', ecl_member_profile(m));
end $$;

-- ---------------------------------------------------------------- 5. 권한
-- 서명은 Edge Function(service_role)만 만든다. anon·authenticated 는 부를 수 없다.
-- (아래 08_grants.sql 을 다시 돌려도 service_role 권한은 그대로 남는다.)
revoke all on function ecl_naver_secret() from public, anon, authenticated;
revoke all on function ecl_naver_sig(text) from public, anon, authenticated;
revoke all on function ecl_naver_verify(text, text) from public, anon, authenticated;
revoke all on function ecl_naver_prefill(jsonb) from public, anon, authenticated;
grant execute on function ecl_naver_sig(text) to service_role;
grant execute on function ecl_naver_verify(text, text) to service_role;
grant execute on function ecl_naver_prefill(jsonb) to service_role;
grant execute on function ecl_naver_secret() to service_role;

revoke all on function rpc_naver_login(text, text) from public;
grant execute on function rpc_naver_login(text, text) to anon, authenticated;
revoke all on function rpc_naver_complete(text, text, text, text, text, text, text, text, text, text, text, text, text, text, text) from public;
grant execute on function rpc_naver_complete(text, text, text, text, text, text, text, text, text, text, text, text, text, text, text) to anon, authenticated;

notify pgrst, 'reload schema';
