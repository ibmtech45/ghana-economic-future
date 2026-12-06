# Security rollout notes

This branch prepares a non-blocking CSP report policy and separates public Supabase reads from privileged server writes. Nothing changes in production until this branch is merged and Render deploys it.

## Supabase read-only RLS

1. In the Supabase SQL Editor, select the `ghana-economic-future` production project and review `supabase/migrations/20261207000000_public_read_only_rls.sql` before running it. The migration grants `anon` read access to the public article, gallery, and comment columns used by the site. It removes direct API table access for `anon` and `authenticated` on these tables and on `submissions`; it creates no public write policies.
2. In Render, add `SUPABASE_PUBLISHABLE_KEY` using the Supabase publishable key (`sb_publishable_...`) or the legacy anon key. Keep the existing server secret (`SUPABASE_KEY`, or optionally rename it to `SUPABASE_SECRET_KEY`) in Render only. Never put a secret/service-role key in HTML or GitHub.
3. Deploy this branch only after the SQL migration is applied and the publishable key is present. If the publishable key is absent, the application logs a warning and temporarily uses the privileged client for public reads so the current site can continue to load; RLS is not applied to those fallback reads.
4. Confirm Articles, Gallery, comments, admin publishing, quote submissions, and Render logs after deployment. The secret client remains in use for writes and admin routes, protected by server-side validation, rate limits, and `adminAuth`.

The existing password-based admin routes still use a server-side privileged client, so those operations intentionally bypass RLS. Making RLS authorize admin mutations requires a separate admin authentication migration to Supabase Auth and must be planned separately.

## CSP report-only phase

The server sends `Content-Security-Policy-Report-Only`; it does not block resources. Sanitized violation summaries are rate-limited and written to Render logs with the `[CSP REPORT]` prefix. Inline scripts, inline event handlers, and inline styles are expected to produce reports because the current pages use them. Use the reports to inventory dependencies, then move inline handlers/scripts/styles to safer forms before enforcing CSP. Do not change the header to enforcing `Content-Security-Policy` until those violations have been addressed and the site has been checked in a staging environment.
