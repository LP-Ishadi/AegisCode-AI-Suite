-- Allow an automated review to persist honest partial scanner coverage when
-- findings exist. Mandatory scanner completion is still enforced by the
-- worker; an incomplete clean result remains rejected here.
begin;

create or replace function public.finish_scan_job_v3(
  p_job_id uuid, p_lease_token uuid, p_findings jsonb default '[]',
  p_engine_version text default null, p_error_code text default null,
  p_retryable boolean default false, p_review_mode text default 'scanner_only',
  p_coverage jsonb default null
) returns boolean language plpgsql security invoker set search_path = '' as $$
declare
  sid uuid;
  target public.scans%rowtype;
  item jsonb;
  primary_status text;
  job_status text;
  accepted boolean;
begin
  select scan_id into sid from public.scan_jobs where id = p_job_id;
  if sid is null then return false; end if;
  select * into target from public.scans where id = sid;
  if jsonb_typeof(p_coverage) <> 'array'
    or jsonb_array_length(p_coverage) not between 1 and 2 then
    raise exception 'Coverage is required for scan completion';
  end if;
  if exists(select 1 from jsonb_array_elements(p_coverage) entry
    where entry->>'commit_sha' is distinct from target.commit_sha) then
    raise exception 'Coverage commit mismatch';
  end if;
  if (select count(distinct entry->>'mode')
      from jsonb_array_elements(p_coverage) entry) < jsonb_array_length(p_coverage)
    or exists(select 1 from jsonb_array_elements(p_coverage) entry
      where entry->>'mode' is null
        or entry->>'mode' not in ('scanner_only','automated','legacy_ai')) then
    raise exception 'Invalid coverage modes';
  end if;
  if p_error_code is null then
    select entry->>'status' into primary_status
      from jsonb_array_elements(p_coverage) entry
      where entry->>'mode' = p_review_mode;
    if primary_status is null or primary_status not in ('complete','partial')
      or (primary_status = 'partial' and jsonb_array_length(p_findings) = 0)
      or (p_review_mode = 'scanner_only' and primary_status <> 'complete')
      or (p_review_mode = 'automated' and not exists (
        select 1 from jsonb_array_elements(p_coverage) entry
        where entry->>'mode' = 'scanner_only'
          and (entry->>'status' = 'complete'
            or (entry->>'status' = 'partial'
              and jsonb_array_length(p_findings) > 0))
      )) then
      raise exception 'Incomplete review cannot complete a clean scan';
    end if;
  end if;
  accepted := public.finish_scan_job_v2(
    p_job_id, p_lease_token, p_findings, p_engine_version, p_error_code,
    p_retryable, p_review_mode
  );
  if not accepted then return false; end if;
  select status into job_status from public.scan_jobs where id = p_job_id;
  for item in select value from jsonb_array_elements(p_coverage) loop
    if p_error_code is not null then
      item := jsonb_set(item, '{status}', to_jsonb(
        case when job_status = 'queued' then 'pending' else 'failed' end::text
      ));
    end if;
    perform public.save_review_coverage_v2(sid, item);
  end loop;
  if p_error_code is null then
    perform public.save_ai_evidence_v2(sid, p_findings, p_review_mode);
  end if;
  return true;
end;
$$;

revoke all on function public.finish_scan_job_v3(uuid,uuid,jsonb,text,text,boolean,text,jsonb)
  from public, anon, authenticated;
grant execute on function public.finish_scan_job_v3(uuid,uuid,jsonb,text,text,boolean,text,jsonb)
  to service_role;

commit;
