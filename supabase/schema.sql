-- Canonical Supabase / Arianet Auth & Logbook Schema
-- Matches the Logbook (AALMS) auth contract:
--   - Email Signup + 6-digit OTP verification
--   - Forgot Password (6-digit OTP reset)
--   - Google Sign-In (has_password = false with random 32-byte BCrypt hash)
--   - Account Settings (Change Username / Set Password / Change Password)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Core tables
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.users (
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  username text NOT NULL UNIQUE,
  email text UNIQUE,
  password_hash text NOT NULL,
  has_password boolean NOT NULL DEFAULT true,
  email_verified boolean NOT NULL DEFAULT true,
  must_change_password boolean NOT NULL DEFAULT false,
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT users_pkey PRIMARY KEY (id)
);

ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS email text;
ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS has_password boolean NOT NULL DEFAULT true;
ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS email_verified boolean NOT NULL DEFAULT true;
ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON public.users (lower(username));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON public.users (lower(email)) WHERE email IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.lb_sessions (
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  expires_at timestamp with time zone NOT NULL,
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT lb_sessions_pkey PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS public.lb_email_otps (
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  email text NOT NULL,
  code_hash text NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 5,
  expires_at timestamp with time zone NOT NULL,
  last_sent_at timestamp with time zone NOT NULL DEFAULT now(),
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT lb_email_otps_pkey PRIMARY KEY (user_id)
);

-- Separate table for password reset OTPs (RLS enabled, zero direct privileges).
CREATE TABLE IF NOT EXISTS public.lb_password_resets (
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  email text NOT NULL,
  code_hash text NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 5,
  expires_at timestamp with time zone NOT NULL,
  last_sent_at timestamp with time zone NOT NULL DEFAULT now(),
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT lb_password_resets_pkey PRIMARY KEY (user_id)
);

-- Upgrade legacy lb_rate_limits (scope, key_hash, window_start, attempts) if present.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'lb_rate_limits'
      AND column_name = 'scope'
  ) THEN
    DROP TABLE public.lb_rate_limits;
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.lb_rate_limits (
  bucket_key text NOT NULL,
  attempt_count integer NOT NULL DEFAULT 1,
  window_started_at timestamp with time zone NOT NULL DEFAULT now(),
  blocked_until timestamp with time zone,
  CONSTRAINT lb_rate_limits_pkey PRIMARY KEY (bucket_key)
);

-- Lock down direct table access via RLS and revoked privileges.
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.lb_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.lb_email_otps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.lb_password_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.lb_rate_limits ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.users FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.lb_sessions FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.lb_email_otps FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.lb_password_resets FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.lb_rate_limits FROM PUBLIC, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Internal helpers
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public._lb_sha256_hex(p_input text)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT encode(extensions.digest(convert_to(COALESCE(p_input, ''), 'UTF8'), 'sha256'), 'hex');
$$;

CREATE OR REPLACE FUNCTION public._lb_constant_time_eq(p_a text, p_b text)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_a bytea := convert_to(COALESCE(p_a, ''), 'UTF8');
  v_b bytea := convert_to(COALESCE(p_b, ''), 'UTF8');
  v_len integer;
  v_diff integer := 0;
  v_i integer;
BEGIN
  IF octet_length(v_a) <> octet_length(v_b) THEN
    RETURN false;
  END IF;
  v_len := octet_length(v_a);
  FOR v_i IN 0 .. v_len - 1 LOOP
    v_diff := v_diff | (get_byte(v_a, v_i) # get_byte(v_b, v_i));
  END LOOP;
  RETURN v_diff = 0;
END;
$$;

CREATE OR REPLACE FUNCTION public._lb_hash_password(p_plain text)
RETURNS text
LANGUAGE sql
VOLATILE
AS $$
  SELECT extensions.crypt(p_plain, extensions.gen_salt('bf', 10));
$$;

-- Strictly verify password by prefix:
--   1. Legacy v2:$2[aby]$... -> strip v2:, normalize $2b$/$2y$ to $2a$, crypt(sha256_hex(p_plain), v_norm)
--   2. Standard $2[aby]$...  -> normalize $2b$/$2y$ to $2a$, crypt(p_plain, v_norm)
CREATE OR REPLACE FUNCTION public._lb_verify_password(p_plain text, p_hash text)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_hash text;
  v_norm text;
BEGIN
  IF p_plain IS NULL OR p_hash IS NULL OR length(p_hash) = 0 THEN
    RETURN false;
  END IF;

  IF p_hash ~ '^v2:\$2[aby]\$' THEN
    v_hash := substring(p_hash FROM 4);
    v_norm := regexp_replace(v_hash, '^\$2[by]\$', '$2a$');
    RETURN extensions.crypt(public._lb_sha256_hex(p_plain), v_norm) = v_norm;
  ELSIF p_hash ~ '^\$2[aby]\$' THEN
    v_norm := regexp_replace(p_hash, '^\$2[by]\$', '$2a$');
    RETURN extensions.crypt(p_plain, v_norm) = v_norm;
  END IF;

  RETURN false;
END;
$$;

CREATE OR REPLACE FUNCTION public._lb_check_rate_limit(
  p_bucket_key text,
  p_max_attempts integer,
  p_window_seconds integer,
  p_block_seconds integer DEFAULT 900
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_row public.lb_rate_limits%ROWTYPE;
  v_now timestamp with time zone := now();
BEGIN
  SELECT * INTO v_row
  FROM public.lb_rate_limits
  WHERE bucket_key = p_bucket_key
  FOR UPDATE;

  IF NOT FOUND THEN
    INSERT INTO public.lb_rate_limits (bucket_key, attempt_count, window_started_at, blocked_until)
    VALUES (p_bucket_key, 1, v_now, NULL);
    RETURN true;
  END IF;

  IF v_row.blocked_until IS NOT NULL AND v_now < v_row.blocked_until THEN
    RETURN false;
  END IF;

  IF v_now >= v_row.window_started_at + make_interval(secs => p_window_seconds) THEN
    UPDATE public.lb_rate_limits
    SET attempt_count = 1,
        window_started_at = v_now,
        blocked_until = NULL
    WHERE bucket_key = p_bucket_key;
    RETURN true;
  END IF;

  IF v_row.attempt_count >= p_max_attempts THEN
    UPDATE public.lb_rate_limits
    SET blocked_until = v_now + make_interval(secs => p_block_seconds)
    WHERE bucket_key = p_bucket_key;
    RETURN false;
  END IF;

  UPDATE public.lb_rate_limits
  SET attempt_count = v_row.attempt_count + 1
  WHERE bucket_key = p_bucket_key;
  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION public._lb_user_from_token(p_token text)
RETURNS public.users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_token_hash text;
  v_user public.users%ROWTYPE;
BEGIN
  IF p_token IS NULL OR length(trim(p_token)) = 0 THEN
    RAISE EXCEPTION 'UNAUTHORIZED: missing session token' USING ERRCODE = '42501';
  END IF;
  v_token_hash := public._lb_sha256_hex(trim(p_token));
  SELECT u.* INTO v_user
  FROM public.lb_sessions s
  JOIN public.users u ON u.id = s.user_id
  WHERE s.token_hash = v_token_hash
    AND s.expires_at > now();

  IF NOT FOUND THEN
    RAISE EXCEPTION 'UNAUTHORIZED: invalid or expired session' USING ERRCODE = '42501';
  END IF;
  RETURN v_user;
END;
$$;

CREATE OR REPLACE FUNCTION public._lb_create_session(p_user_id uuid, p_ttl_days integer DEFAULT 30)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_raw_token text := encode(extensions.gen_random_bytes(32), 'hex');
  v_token_hash text := public._lb_sha256_hex(v_raw_token);
BEGIN
  INSERT INTO public.lb_sessions (user_id, token_hash, expires_at)
  VALUES (p_user_id, v_token_hash, now() + make_interval(days => p_ttl_days));
  RETURN v_raw_token;
END;
$$;

CREATE OR REPLACE FUNCTION public._lb_user_json(p_user public.users)
RETURNS jsonb
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT jsonb_build_object(
    'id', p_user.id,
    'username', p_user.username,
    'email', p_user.email,
    'must_change_password', p_user.must_change_password,
    'has_password', p_user.has_password
  );
$$;

CREATE OR REPLACE FUNCTION public._lb_request_ip()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(
    NULLIF(split_part(current_setting('request.headers', true)::jsonb ->> 'x-forwarded-for', ',', 1), ''),
    NULLIF(current_setting('request.headers', true)::jsonb ->> 'x-real-ip', ''),
    'unknown'
  );
$$;

-- ---------------------------------------------------------------------------
-- User / Session RPCs (anon, authenticated)
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.lb_login(p_username text, p_password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_ident text := lower(trim(COALESCE(p_username, '')));
  v_user public.users%ROWTYPE;
  v_token text;
  v_ip text := public._lb_request_ip();
BEGIN
  IF NOT public._lb_check_rate_limit('login:ip:' || public._lb_sha256_hex(v_ip), 30, 900, 900)
     OR NOT public._lb_check_rate_limit('login:id:' || public._lb_sha256_hex(v_ident), 10, 900, 900) THEN
    RAISE EXCEPTION 'RATE_LIMITED: too many login attempts' USING ERRCODE = 'P0001';
  END IF;

  IF v_ident = '' OR p_password IS NULL OR p_password = '' THEN
    RAISE EXCEPTION 'INVALID_CREDENTIALS: invalid username or password' USING ERRCODE = '28P01';
  END IF;

  SELECT * INTO v_user
  FROM public.users
  WHERE lower(username) = v_ident
     OR (email IS NOT NULL AND lower(email) = v_ident)
  LIMIT 1;

  IF NOT FOUND OR NOT public._lb_verify_password(p_password, v_user.password_hash) THEN
    RAISE EXCEPTION 'INVALID_CREDENTIALS: invalid username or password' USING ERRCODE = '28P01';
  END IF;

  IF NOT v_user.email_verified THEN
    RAISE EXCEPTION 'EMAIL_NOT_VERIFIED: email address is not verified' USING ERRCODE = 'P0001';
  END IF;

  v_token := public._lb_create_session(v_user.id, 30);
  RETURN jsonb_build_object(
    'token', v_token,
    'user', public._lb_user_json(v_user)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_me(p_token text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_user public.users%ROWTYPE;
BEGIN
  v_user := public._lb_user_from_token(p_token);
  RETURN public._lb_user_json(v_user);
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_verify_email(p_email text, p_code text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email text := lower(trim(COALESCE(p_email, '')));
  v_code text := trim(COALESCE(p_code, ''));
  v_user public.users%ROWTYPE;
  v_otp public.lb_email_otps%ROWTYPE;
  v_ip text := public._lb_request_ip();
BEGIN
  IF NOT public._lb_check_rate_limit('verify:ip:' || public._lb_sha256_hex(v_ip), 30, 900, 900)
     OR NOT public._lb_check_rate_limit('verify:email:' || public._lb_sha256_hex(v_email), 15, 900, 900) THEN
    RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'RATE_LIMITED', 'message', 'Too many verification attempts. Please try again later.');
  END IF;

  SELECT * INTO v_user FROM public.users WHERE lower(email) = v_email LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'INVALID_OTP', 'message', 'Invalid or expired verification code.');
  END IF;

  IF v_user.email_verified THEN
    RETURN jsonb_build_object('ok', true, 'verified', true, 'code', 'ALREADY_VERIFIED', 'message', 'Email is already verified.');
  END IF;

  SELECT * INTO v_otp FROM public.lb_email_otps WHERE user_id = v_user.id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'INVALID_OTP', 'message', 'Invalid or expired verification code.');
  END IF;

  IF v_otp.attempts >= v_otp.max_attempts THEN
    RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'OTP_LOCKED', 'message', 'Too many failed attempts. Please request a new code.');
  END IF;

  IF v_otp.expires_at < now() THEN
    DELETE FROM public.lb_email_otps WHERE user_id = v_user.id;
    RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'OTP_EXPIRED', 'message', 'Verification code has expired. Please request a new one.');
  END IF;

  IF NOT public._lb_constant_time_eq(public._lb_sha256_hex(v_code), v_otp.code_hash) THEN
    UPDATE public.lb_email_otps SET attempts = attempts + 1 WHERE user_id = v_user.id;
    IF v_otp.attempts + 1 >= v_otp.max_attempts THEN
      RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'OTP_LOCKED', 'message', 'Too many failed attempts. Please request a new code.');
    END IF;
    RETURN jsonb_build_object('ok', false, 'verified', false, 'code', 'INVALID_OTP', 'message', 'Invalid verification code.');
  END IF;

  UPDATE public.users SET email_verified = true WHERE id = v_user.id;
  DELETE FROM public.lb_email_otps WHERE user_id = v_user.id;
  RETURN jsonb_build_object('ok', true, 'verified', true, 'code', 'EMAIL_VERIFIED', 'message', 'Email verified successfully.');
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_reset_password(p_email text, p_code text, p_new_password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email text := lower(trim(COALESCE(p_email, '')));
  v_code text := trim(COALESCE(p_code, ''));
  v_user public.users%ROWTYPE;
  v_reset public.lb_password_resets%ROWTYPE;
  v_ip text := public._lb_request_ip();
BEGIN
  IF NOT public._lb_check_rate_limit('reset:ip:' || public._lb_sha256_hex(v_ip), 30, 900, 900)
     OR NOT public._lb_check_rate_limit('reset:email:' || public._lb_sha256_hex(v_email), 15, 900, 900) THEN
    RETURN jsonb_build_object('ok', false, 'code', 'RATE_LIMITED', 'message', 'Too many password reset attempts. Please try again later.');
  END IF;

  IF p_new_password IS NULL OR length(p_new_password) < 6 OR length(p_new_password) > 128 THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_PASSWORD', 'message', 'Password must be between 6 and 128 characters.');
  END IF;

  IF v_code !~ '^[0-9]{6}$' THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_OTP', 'message', 'Please enter a valid 6-digit reset code.');
  END IF;

  SELECT * INTO v_user FROM public.users WHERE lower(email) = v_email LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_OTP', 'message', 'Invalid or expired reset code.');
  END IF;

  SELECT * INTO v_reset FROM public.lb_password_resets WHERE user_id = v_user.id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_OTP', 'message', 'Invalid or expired reset code.');
  END IF;

  IF v_reset.attempts >= v_reset.max_attempts THEN
    RETURN jsonb_build_object('ok', false, 'code', 'OTP_LOCKED', 'message', 'Too many failed attempts. Please request a new reset code.');
  END IF;

  IF v_reset.expires_at < now() THEN
    DELETE FROM public.lb_password_resets WHERE user_id = v_user.id;
    RETURN jsonb_build_object('ok', false, 'code', 'OTP_EXPIRED', 'message', 'Reset code has expired. Please request a new one.');
  END IF;

  IF NOT public._lb_constant_time_eq(public._lb_sha256_hex(v_code), v_reset.code_hash) THEN
    UPDATE public.lb_password_resets SET attempts = attempts + 1 WHERE user_id = v_user.id;
    IF v_reset.attempts + 1 >= v_reset.max_attempts THEN
      RETURN jsonb_build_object('ok', false, 'code', 'OTP_LOCKED', 'message', 'Too many failed attempts. Please request a new reset code.');
    END IF;
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_OTP', 'message', 'Invalid reset code.');
  END IF;

  UPDATE public.users
  SET password_hash = public._lb_hash_password(p_new_password),
      has_password = true,
      must_change_password = false,
      email_verified = true
  WHERE id = v_user.id;

  DELETE FROM public.lb_password_resets WHERE user_id = v_user.id;
  DELETE FROM public.lb_sessions WHERE user_id = v_user.id;

  RETURN jsonb_build_object('ok', true, 'code', 'PASSWORD_RESET', 'message', 'Password reset successfully. Please sign in with your new password.');
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_change_password(
  p_token text,
  p_current_password text,
  p_new_password text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_user public.users%ROWTYPE;
  v_new_token text;
BEGIN
  v_user := public._lb_user_from_token(p_token);

  IF p_new_password IS NULL OR length(p_new_password) < 6 OR length(p_new_password) > 128 THEN
    RAISE EXCEPTION 'INVALID_PASSWORD: password must be between 6 and 128 characters' USING ERRCODE = 'P0001';
  END IF;

  IF NOT public._lb_verify_password(p_current_password, v_user.password_hash) THEN
    RAISE EXCEPTION 'INVALID_CREDENTIALS: current password is incorrect' USING ERRCODE = '28P01';
  END IF;

  UPDATE public.users
  SET password_hash = public._lb_hash_password(p_new_password),
      has_password = true,
      must_change_password = false
  WHERE id = v_user.id
  RETURNING * INTO v_user;

  DELETE FROM public.lb_sessions WHERE user_id = v_user.id;
  v_new_token := public._lb_create_session(v_user.id, 30);

  RETURN jsonb_build_object(
    'ok', true,
    'token', v_new_token,
    'user', public._lb_user_json(v_user)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_set_password(p_token text, p_new_password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_user public.users%ROWTYPE;
  v_new_token text;
BEGIN
  v_user := public._lb_user_from_token(p_token);

  IF v_user.has_password THEN
    RAISE EXCEPTION 'PASSWORD_ALREADY_SET: account already has a password; use change password instead' USING ERRCODE = 'P0001';
  END IF;

  IF p_new_password IS NULL OR length(p_new_password) < 6 OR length(p_new_password) > 128 THEN
    RAISE EXCEPTION 'INVALID_PASSWORD: password must be between 6 and 128 characters' USING ERRCODE = 'P0001';
  END IF;

  UPDATE public.users
  SET password_hash = public._lb_hash_password(p_new_password),
      has_password = true,
      must_change_password = false
  WHERE id = v_user.id
  RETURNING * INTO v_user;

  DELETE FROM public.lb_sessions WHERE user_id = v_user.id;
  v_new_token := public._lb_create_session(v_user.id, 30);

  RETURN jsonb_build_object(
    'ok', true,
    'token', v_new_token,
    'user', public._lb_user_json(v_user)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_change_username(p_token text, p_new_username text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_user public.users%ROWTYPE;
  v_new text := lower(trim(COALESCE(p_new_username, '')));
BEGIN
  v_user := public._lb_user_from_token(p_token);

  IF v_new !~ '^[a-z0-9][a-z0-9._-]{1,63}$' THEN
    RETURN jsonb_build_object(
      'ok', false,
      'code', 'INVALID_USERNAME',
      'message', 'Username must be 2-64 characters, start with a letter or digit, and contain only lowercase letters, digits, dots, underscores, or hyphens.'
    );
  END IF;

  IF v_new = 'admin' THEN
    RETURN jsonb_build_object(
      'ok', false,
      'code', 'USERNAME_RESERVED',
      'message', 'This username is reserved.'
    );
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.users
    WHERE lower(username) = v_new AND id <> v_user.id
  ) THEN
    RETURN jsonb_build_object(
      'ok', false,
      'code', 'USERNAME_TAKEN',
      'message', 'This username is already taken.'
    );
  END IF;

  UPDATE public.users
  SET username = v_new
  WHERE id = v_user.id
  RETURNING * INTO v_user;

  RETURN jsonb_build_object(
    'ok', true,
    'user', public._lb_user_json(v_user)
  );
END;
$$;

-- ---------------------------------------------------------------------------
-- Service-role only RPCs
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.lb_service_request_password_reset(
  p_email text,
  p_code_hash text,
  p_ttl_minutes integer DEFAULT 10
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email text := lower(trim(COALESCE(p_email, '')));
  v_user public.users%ROWTYPE;
  v_existing public.lb_password_resets%ROWTYPE;
  v_expires_at timestamp with time zone := now() + make_interval(mins => GREATEST(1, COALESCE(p_ttl_minutes, 10)));
BEGIN
  IF v_email = '' THEN
    RETURN jsonb_build_object('ok', true, 'should_send', false);
  END IF;

  SELECT * INTO v_user FROM public.users WHERE lower(email) = v_email LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', true, 'should_send', false);
  END IF;

  SELECT * INTO v_existing FROM public.lb_password_resets WHERE user_id = v_user.id FOR UPDATE;
  IF FOUND AND v_existing.last_sent_at > now() - interval '60 seconds' THEN
    RAISE EXCEPTION 'OTP_COOLDOWN: please wait 60 seconds before requesting another reset code' USING ERRCODE = 'P0001';
  END IF;

  INSERT INTO public.lb_password_resets (user_id, email, code_hash, attempts, max_attempts, expires_at, last_sent_at)
  VALUES (v_user.id, v_user.email, p_code_hash, 0, 5, v_expires_at, now())
  ON CONFLICT (user_id) DO UPDATE
  SET email = EXCLUDED.email,
      code_hash = EXCLUDED.code_hash,
      attempts = 0,
      max_attempts = 5,
      expires_at = EXCLUDED.expires_at,
      last_sent_at = now();

  RETURN jsonb_build_object(
    'ok', true,
    'should_send', true,
    'email', v_user.email,
    'username', v_user.username,
    'expires_at', v_expires_at
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.lb_service_clear_reset_cooldown(p_email text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
  DELETE FROM public.lb_password_resets
  WHERE lower(email) = lower(trim(COALESCE(p_email, '')));
END;
$$;

-- Grants
REVOKE ALL ON FUNCTION public.lb_service_request_password_reset(text, text, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.lb_service_clear_reset_cooldown(text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.lb_login(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_me(text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_verify_email(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_reset_password(text, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_change_password(text, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_set_password(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_change_username(text, text) TO anon, authenticated;

GRANT EXECUTE ON FUNCTION public.lb_service_request_password_reset(text, text, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.lb_service_clear_reset_cooldown(text) TO service_role;
