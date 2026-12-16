-- A manual review may finish only after every pending changed file has been
-- supplied. Findings do not turn incomplete review coverage into completion.
begin;

create or replace function public.advance_manual_review_v2(
  p_review_id uuid, p_step integer, p_action text, p_response jsonb,
  p_tool_summary jsonb, p_next_prompt jsonb, p_findings jsonb default '[]',
  p_coverage jsonb default null
) returns boolean language plpgsql security invoker set search_path = '' as $$
declare
  sid uuid;
  accepted boolean;
begin
  select scan_id into sid from public.manual_reviews where id = p_review_id;
  if sid is null then return false; end if;
  if jsonb_typeof(p_coverage) is distinct from 'object'
    or p_coverage->>'mode' is distinct from 'manual'
    or (p_action = 'tool' and p_coverage->>'status' is distinct from 'pending')
    or (p_action = 'final' and p_coverage->>'status' is distinct from 'complete') then
    raise exception 'Invalid manual coverage';
  end if;
  accepted := public.advance_manual_review(
    p_review_id, p_step, p_action, p_response, p_tool_summary,
    p_next_prompt, p_findings
  );
  if not accepted then return false; end if;
  perform public.save_review_coverage_v2(sid, p_coverage);
  if p_action = 'final' then
    perform public.save_ai_evidence_v2(sid, p_findings, 'manual');
  end if;
  return true;
end;
$$;

revoke all on function public.advance_manual_review_v2(uuid,integer,text,jsonb,jsonb,jsonb,jsonb,jsonb)
  from public, anon, authenticated;
grant execute on function public.advance_manual_review_v2(uuid,integer,text,jsonb,jsonb,jsonb,jsonb,jsonb)
  to service_role;

commit;
