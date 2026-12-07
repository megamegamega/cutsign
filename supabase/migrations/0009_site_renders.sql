-- Site load log. Paste into the Supabase SQL editor once (after 0008).
-- One row each time the site's code builds a page or feed (lib/sitelog.js): a request the edge cache
-- could not answer, or redirects a link that carried tracking parameters (status 302). Views served
-- from the cache never reach the code and are not here. Every column
-- is a number, a time or a word from a fixed list written by the code: which kind of page, which
-- format, how long it took, how large it was, the two-letter country the platform resolved, the
-- referrer as one of a dozen named buckets (never its address), and whether the client looked like a
-- person or a program. No IP address, no user agent, no URL, no query text. Rows older than 90 days
-- are deleted by the daily summary. With this table missing nothing is recorded and the daily
-- self-check says which migration to apply, so the code can deploy before it. Same lockdown as
-- 0001: RLS on, no policies, service role only.

create table if not exists site_renders (
  id        bigint generated always as identity primary key,
  at        timestamptz not null default now(),
  view      text not null check (view ~ '^[a-z]{2,12}$'),
  format    text not null default 'html' check (format in ('html', 'json', 'tsv')),
  status    int  not null,
  ms        int  not null,
  bytes     int  not null,
  country   text check (country is null or country ~ '^[A-Z]{2}$'),
  referrer  text not null default 'none' check (referrer ~ '^[a-z]{2,12}$'),
  agent     text not null default 'human' check (agent in ('human', 'bot'))
);
create index if not exists site_renders_at_idx on site_renders (at);

do $$
declare t text;
begin
  foreach t in array array['site_renders'] loop
    execute format('alter table %I enable row level security', t);
    execute format('revoke all on table %I from anon, authenticated', t);
  end loop;
end $$;
