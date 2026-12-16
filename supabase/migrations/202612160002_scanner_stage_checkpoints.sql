-- Persist bounded scanner output so a retryable AI/provider failure can resume
-- without reacquiring the repository snapshot or rerunning mandatory scanners.
begin;

create table public.scanner_stage_checkpoints (
  job_id uuid primary key references public.scan_jobs(id) on delete cascade,
  scan_id uuid not null,
  organization_id uuid not null,
  commit_sha text not null check (commit_sha ~ '^[0-9a-f]{40}$'),
  checkpoint jsonb not null check (
    jsonb_typeof(checkpoint) = 'object'
    and octet_length(checkpoint::text) <= 5242880
  ),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (scan_id, organization_id)
    references public.scans(id, organization_id) on delete cascade
);
create index scanner_stage_checkpoints_expiry_idx
  on public.scanner_stage_checkpoints(expires_at);
alter table public.scanner_stage_checkpoints enable row level security;
revoke all on public.scanner_stage_checkpoints from public, anon, authenticated;
grant all on public.scanner_stage_checkpoints to service_role;

create function public.put_scanner_stage_checkpoint(
  p_job_id uuid, p_lease_token uuid, p_checkpoint jsonb
) returns boolean language plpgsql security invoker set search_path = '' as $$
declare
  target record;
  graph jsonb;
begin
  delete from public.scanner_stage_checkpoints where expires_at <= now();
  select j.scan_id, j.organization_id, j.status, j.lease_token, j.lease_expires_at,
         s.commit_sha
    into target
    from public.scan_jobs j join public.scans s on s.id = j.scan_id
    where j.id = p_job_id;
  if not found or target.status <> 'running'
    or target.lease_token is distinct from p_lease_token
    or target.lease_expires_at <= now()
    or jsonb_typeof(p_checkpoint) is distinct from 'object'
    or not (p_checkpoint ?& array[
      'version','commit_sha','scanner_result','snapshot_paths','graph_result'
    ])
    or p_checkpoint - array[
      'version','commit_sha','scanner_result','snapshot_paths','graph_result'
    ]::text[] <> '{}'::jsonb
    or p_checkpoint->>'version' is distinct from 'scanner-v1'
    or p_checkpoint->>'commit_sha' is distinct from target.commit_sha
    or jsonb_typeof(p_checkpoint->'scanner_result') is distinct from 'object'
    or not (p_checkpoint->'scanner_result' ?& array[
      'findings','findings_omitted','image_scans_total','image_scans_omitted',
      'engine_version','review_mode','coverage','context_graph'
    ])
    or (p_checkpoint->'scanner_result') - array[
      'findings','findings_omitted','image_scans_total','image_scans_omitted',
      'engine_version','review_mode','coverage','context_graph'
    ]::text[] <> '{}'::jsonb
    or jsonb_typeof(p_checkpoint->'scanner_result'->'findings') is distinct from 'array'
    or jsonb_array_length(p_checkpoint->'scanner_result'->'findings') > 500
    or length(p_checkpoint->'scanner_result'->>'engine_version') not between 1 and 100
    or p_checkpoint->'scanner_result'->>'review_mode' is distinct from 'scanner_only'
    or jsonb_typeof(p_checkpoint->'scanner_result'->'coverage') is distinct from 'array'
    or jsonb_array_length(p_checkpoint->'scanner_result'->'coverage') <> 0
    or p_checkpoint->'scanner_result'->'context_graph' <> 'null'::jsonb
    or jsonb_typeof(p_checkpoint->'snapshot_paths') is distinct from 'array'
    or jsonb_array_length(p_checkpoint->'snapshot_paths') > 2000
    or jsonb_typeof(p_checkpoint->'graph_result') not in ('object','null')
    or octet_length(p_checkpoint::text) > 5242880 then
    return false;
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_checkpoint->'snapshot_paths') item
    where jsonb_typeof(item) <> 'string'
      or length(item #>> '{}') not between 1 and 1024
      or item #>> '{}' like '/%'
      or position(E'\\' in item #>> '{}') > 0
      or position(E'\n' in item #>> '{}') > 0
      or position(E'\r' in item #>> '{}') > 0
  ) then return false; end if;
  graph := p_checkpoint->'graph_result';
  if jsonb_typeof(graph) = 'object' and (
    graph->>'commit' is distinct from target.commit_sha
    or jsonb_typeof(graph->'candidates') is distinct from 'array'
    or jsonb_array_length(graph->'candidates') > 32
    or octet_length(graph::text) > 32768
  ) then return false; end if;
  insert into public.scanner_stage_checkpoints(
    job_id, scan_id, organization_id, commit_sha, checkpoint, expires_at
  ) values (
    p_job_id, target.scan_id, target.organization_id, target.commit_sha,
    p_checkpoint, now() + interval '24 hours'
  ) on conflict (job_id) do update set
    checkpoint = excluded.checkpoint,
    expires_at = excluded.expires_at,
    updated_at = now()
  where public.scanner_stage_checkpoints.commit_sha = excluded.commit_sha;
  return true;
end;
$$;

create function public.get_scanner_stage_checkpoint(
  p_job_id uuid, p_lease_token uuid, p_commit_sha text
) returns jsonb language plpgsql security invoker set search_path = '' as $$
declare
  target record;
begin
  select j.status, j.lease_token, j.lease_expires_at, s.commit_sha,
         c.checkpoint, c.expires_at
    into target
    from public.scan_jobs j
    join public.scans s on s.id = j.scan_id
    left join public.scanner_stage_checkpoints c on c.job_id = j.id
    where j.id = p_job_id;
  if not found or target.status <> 'running'
    or target.lease_token is distinct from p_lease_token
    or target.lease_expires_at <= now()
    or target.commit_sha is distinct from p_commit_sha then
    return null;
  end if;
  if target.checkpoint is null then return null; end if;
  if target.expires_at <= now() then
    delete from public.scanner_stage_checkpoints where job_id = p_job_id;
    return null;
  end if;
  return target.checkpoint;
end;
$$;

create function public.clear_scanner_stage_checkpoint(
  p_job_id uuid, p_commit_sha text
) returns boolean language plpgsql security invoker set search_path = '' as $$
declare
  target record;
begin
  select j.status, s.commit_sha into target
    from public.scan_jobs j join public.scans s on s.id = j.scan_id
    where j.id = p_job_id;
  if not found or target.status not in ('completed','failed')
    or target.commit_sha is distinct from p_commit_sha then
    return false;
  end if;
  delete from public.scanner_stage_checkpoints where job_id = p_job_id;
  return true;
end;
$$;

revoke all on function public.put_scanner_stage_checkpoint(uuid,uuid,jsonb)
  from public, anon, authenticated;
revoke all on function public.get_scanner_stage_checkpoint(uuid,uuid,text)
  from public, anon, authenticated;
revoke all on function public.clear_scanner_stage_checkpoint(uuid,text)
  from public, anon, authenticated;
grant execute on function public.put_scanner_stage_checkpoint(uuid,uuid,jsonb)
  to service_role;
grant execute on function public.get_scanner_stage_checkpoint(uuid,uuid,text)
  to service_role;
grant execute on function public.clear_scanner_stage_checkpoint(uuid,text)
  to service_role;

commit;
