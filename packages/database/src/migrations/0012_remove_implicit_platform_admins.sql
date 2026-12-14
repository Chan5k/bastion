-- Revoke the historical email-based bootstrap. Operators can restore an
-- intended owner explicitly with `npm run db:bootstrap-admins` and the
-- PLATFORM_OWNER_EMAILS environment variable.
UPDATE users
   SET is_platform_admin = false,
       platform_role = CASE WHEN platform_role = 'owner' THEN 'user' ELSE platform_role END
 WHERE email IN ('owner@bastion.dev', 'capatinamatei@gmail.com');
