-- EARLY COFFEE LAB — Supabase 추가분 : 네이버 로그인 OAuth 키 보관
-- 네이버 앱의 Client ID·Secret 은 Edge Function 이 service_role 권한으로만 읽는다.
-- (대시보드에서 Edge Function Secret 으로 넣어도 되고, 없으면 이 표에서 읽는다.)
-- 값은 대시보드/마이그레이션에서 채운다. 아래 client_id 는 공개 값이고, secret 은 따로 넣는다.

insert into ecl_settings (key, val)
values ('naver_client_id', 'r3kvl4jXYwyzRiCE2D1p')
on conflict (key) do nothing;

create or replace function ecl_naver_oauth() returns jsonb
language sql stable security definer set search_path = public, extensions, pg_temp as $$
  select jsonb_build_object(
    'client_id', coalesce((select val from ecl_settings where key = 'naver_client_id'), ''),
    'client_secret', coalesce((select val from ecl_settings where key = 'naver_client_secret'), ''))
$$;

revoke all on function ecl_naver_oauth() from public, anon, authenticated;
grant execute on function ecl_naver_oauth() to service_role;

notify pgrst, 'reload schema';
