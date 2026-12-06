-- Enable the public website's read-only content queries through the publishable/anon key.
-- Apply this migration before setting SUPABASE_PUBLISHABLE_KEY in Render.
-- Writes remain behind the Express server, where adminAuth, validation, and rate limits run.

begin;

alter table public.articles enable row level security;
alter table public.gallery enable row level security;
alter table public.comments enable row level security;
alter table public.submissions enable row level security;

grant usage on schema public to anon;

-- Remove direct table access, then grant only the columns required by public read endpoints.
-- The Express server continues to use its server-only privileged client for writes/admin actions.
revoke all privileges on table public.articles, public.gallery, public.comments, public.submissions
  from public, anon, authenticated;

grant select (id, title, category, summary, content, image, date, created_at)
  on table public.articles to anon;
grant select (id, title, credit, image, created_at)
  on table public.gallery to anon;
grant select (id, article_id, author_name, comment_text, created_at)
  on table public.comments to anon;

drop policy if exists gef_public_read_articles on public.articles;
create policy gef_public_read_articles
  on public.articles for select to anon using (true);

drop policy if exists gef_public_read_gallery on public.gallery;
create policy gef_public_read_gallery
  on public.gallery for select to anon using (true);

drop policy if exists gef_public_read_comments on public.comments;
create policy gef_public_read_comments
  on public.comments for select to anon using (true);

-- Submissions remain private: no anon/authenticated grants or policies are created.

commit;
