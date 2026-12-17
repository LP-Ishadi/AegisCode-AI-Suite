-- Resume bounded Groq work across leases without persisting repository file bodies.
begin;

alter table public.scan_jobs
  add column ai_continuations smallint not null default 0
  check (ai_continuations between 0 and 8);

create table public.ai_stage_checkpoints (
  job_id uuid primary key references public.scan_jobs(id) on delete cascade,
  scan_id uuid not null,
  organization_id uuid not null,
  commit_sha text not null check (commit_sha ~ '^[0-9a-f]{40}$'),
  checkpoint jsonb not null check (
    jsonb_typeof(checkpoint) = 'object'
    and octet_length(checkpoint::text) <= 524288
  ),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (scan_id, organization_id)
    references public.scans(id, organization_id) on delete cascade
);
create index ai_stage_checkpoints_expiry_idx
  on public.ai_stage_checkpoints(expires_at);
alter table public.ai_stage_checkpoints enable row level security;
revoke all on public.ai_stage_checkpoints from public, anon, authenticated;
grant all on public.ai_stage_checkpoints to service_role;

create function public.put_ai_stage_checkpoint(
  p_job_id uuid, p_lease_token uuid, p_checkpoint jsonb
) returns boolean language plpgsql security invoker set search_path = '' as $$
declare target record;
begin
  delete from public.ai_stage_checkpoints where expires_at <= now();
  select j.scan_id, j.organization_id, j.status, j.lease_token, j.lease_expires_at,
         s.commit_sha into target
    from public.scan_jobs j join public.scans s on s.id = j.scan_id
    where j.id = p_job_id;
  if not found or target.status <> 'running'
    or target.lease_token is distinct from p_lease_token
    or target.lease_expires_at <= now()
    or jsonb_typeof(p_checkpoint) is distinct from 'object'
    or not (p_checkpoint ?& array[
      'version','commit_sha','model','request_fingerprint','next_step',
      'next_batch_index','tool_phase_complete','coverage_pending',
      'read_file_paths','read_file_ranges','file_read_completed',
      'batch_candidates','last_tool','final_findings'
    ])
    or p_checkpoint - array[
      'version','commit_sha','model','request_fingerprint','next_step',
      'next_batch_index','tool_phase_complete','coverage_pending',
      'read_file_paths','read_file_ranges','file_read_completed',
      'batch_candidates','last_tool','final_findings'
    ]::text[] <> '{}'::jsonb
    or p_checkpoint->>'version' is distinct from 'groq-ai-v1'
    or p_checkpoint->>'commit_sha' is distinct from target.commit_sha
    or length(p_checkpoint->>'model') not between 1 and 100
    or p_checkpoint->>'request_fingerprint' !~ '^[0-9a-f]{64}$'
    or p_checkpoint->>'next_step' !~ '^[0-8]$'
    or p_checkpoint->>'next_batch_index' !~ '^[0-4]$'
    or jsonb_typeof(p_checkpoint->'tool_phase_complete') <> 'boolean'
    or jsonb_typeof(p_checkpoint->'coverage_pending') <> 'array'
    or jsonb_array_length(p_checkpoint->'coverage_pending') > 1000
    or jsonb_typeof(p_checkpoint->'read_file_paths') <> 'array'
    or jsonb_array_length(p_checkpoint->'read_file_paths') > 1000
    or jsonb_typeof(p_checkpoint->'read_file_ranges') <> 'object'
    or jsonb_typeof(p_checkpoint->'file_read_completed') <> 'boolean'
    or jsonb_typeof(p_checkpoint->'batch_candidates') <> 'array'
    or jsonb_array_length(p_checkpoint->'batch_candidates') > 100
    or jsonb_typeof(p_checkpoint->'last_tool') not in ('object','null')
    or jsonb_typeof(p_checkpoint->'final_findings') not in ('array','null')
    or (jsonb_typeof(p_checkpoint->'final_findings') = 'array'
        and jsonb_array_length(p_checkpoint->'final_findings') > 100)
    or octet_length(p_checkpoint::text) > 524288 then return false;
  end if;
  if exists (
    select 1 from jsonb_array_elements(
      (p_checkpoint->'coverage_pending') || (p_checkpoint->'read_file_paths')
    ) item where jsonb_typeof(item) <> 'string'
      or length(item #>> '{}') not between 1 and 1024
      or item #>> '{}' like '/%'
      or position(E'\\' in item #>> '{}') > 0
      or position(E'\n' in item #>> '{}') > 0
      or position(E'\r' in item #>> '{}') > 0
  ) then return false; end if;
  insert into public.ai_stage_checkpoints(
    job_id, scan_id, organization_id, commit_sha, checkpoint, expires_at
  ) values (
    p_job_id, target.scan_id, target.organization_id, target.commit_sha,
    p_checkpoint, now() + interval '24 hours'
  ) on conflict (job_id) do update set checkpoint = excluded.checkpoint,
      expires_at = excluded.expires_at, updated_at = now()
    where public.ai_stage_checkpoints.commit_sha = excluded.commit_sha;
  return true;
end;
$$;

create function public.get_ai_stage_checkpoint(
  p_job_id uuid, p_lease_token uuid, p_commit_sha text
) returns jsonb language plpgsql security invoker set search_path = '' as $$
declare target record;
begin
  select j.status, j.lease_token, j.lease_expires_at, s.commit_sha,
         c.checkpoint, c.expires_at into target
    from public.scan_jobs j join public.scans s on s.id = j.scan_id
    left join public.ai_stage_checkpoints c on c.job_id = j.id
    where j.id = p_job_id;
  if not found or target.status <> 'running'
    or target.lease_token is distinct from p_lease_token
    or target.lease_expires_at <= now()
    or target.commit_sha is distinct from p_commit_sha then return null; end if;
  if target.checkpoint is null then return null; end if;
  if target.expires_at <= now() then
    delete from public.ai_stage_checkpoints where job_id = p_job_id;
    return null;
  end if;
  return target.checkpoint;
end;
$$;

create function public.continue_ai_scan_job(
  p_job_id uuid, p_lease_token uuid, p_commit_sha text
) returns boolean language plpgsql security invoker set search_path = '' as $$
declare target record;
begin
  select j.scan_id, j.status, j.lease_token, j.lease_expires_at,
         j.ai_continuations, s.commit_sha into target
    from public.scan_jobs j join public.scans s on s.id = j.scan_id
    join public.ai_stage_checkpoints c on c.job_id = j.id
    where j.id = p_job_id for update of j;
  if not found or target.status <> 'running'
    or target.lease_token is distinct from p_lease_token
    or target.lease_expires_at <= now()
    or target.commit_sha is distinct from p_commit_sha
    or target.ai_continuations >= 8 then return false; end if;
  update public.scan_jobs set status = 'queued', attempts = 0,
    ai_continuations = ai_continuations + 1, available_at = now() + interval '5 seconds',
    last_error = null, lease_token = null, lease_expires_at = null
    where id = p_job_id;
  update public.scans set status = 'queued', error_code = null, completed_at = null
    where id = target.scan_id;
  update public.pull_requests set status = 'queued', updated_at = now()
    where latest_scan_id = target.scan_id;
  return true;
end;
$$;

create function public.clear_ai_stage_checkpoint(p_job_id uuid, p_commit_sha text)
returns boolean language plpgsql security invoker set search_path = '' as $$
declare target record;
begin
  select j.status, s.commit_sha into target
    from public.scan_jobs j join public.scans s on s.id = j.scan_id
    where j.id = p_job_id;
  if not found or target.status not in ('completed','failed')
    or target.commit_sha is distinct from p_commit_sha then return false; end if;
  delete from public.ai_stage_checkpoints where job_id = p_job_id;
  return true;
end;
$$;

revoke all on function public.put_ai_stage_checkpoint(uuid,uuid,jsonb)
  from public, anon, authenticated;
revoke all on function public.get_ai_stage_checkpoint(uuid,uuid,text)
  from public, anon, authenticated;
revoke all on function public.continue_ai_scan_job(uuid,uuid,text)
  from public, anon, authenticated;
revoke all on function public.clear_ai_stage_checkpoint(uuid,text)
  from public, anon, authenticated;
grant execute on function public.put_ai_stage_checkpoint(uuid,uuid,jsonb) to service_role;
grant execute on function public.get_ai_stage_checkpoint(uuid,uuid,text) to service_role;
grant execute on function public.continue_ai_scan_job(uuid,uuid,text) to service_role;
grant execute on function public.clear_ai_stage_checkpoint(uuid,text) to service_role;

commit;
