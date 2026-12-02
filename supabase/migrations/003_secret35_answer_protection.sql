-- SECRET35: atomic answer submission protection.
-- Lock the player row so simultaneous requests cannot bypass the cooldown or stage order.

create or replace function public.secret35_submit_answer(
  p_player_id uuid,
  p_challenge_id uuid,
  p_challenge_number integer,
  p_submitted_answer text,
  p_is_correct boolean
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_last_attempt timestamptz;
  v_last_correct boolean;
  v_attempt_count integer;
  v_attempts integer;
  v_completed integer;
  v_retry_ms integer;
begin
  perform 1 from public.players where id = p_player_id and status = 'active' for update;
  if not found then
    return jsonb_build_object('error', 'unauthorized');
  end if;

  if not exists (
    select 1 from public.challenges
    where id = p_challenge_id and challenge_number = p_challenge_number and active = true
  ) then
    return jsonb_build_object('error', 'challenge_locked');
  end if;

  if exists (
    select 1 from public.player_progress
    where player_id = p_player_id and challenge_id = p_challenge_id
      and status = 'completed' and completed_at is not null
  ) then
    return jsonb_build_object('error', 'already_completed');
  end if;

  if p_challenge_number > 1 and not exists (
    select 1
    from public.player_progress pp
    join public.challenges previous_challenge on previous_challenge.id = pp.challenge_id
    where pp.player_id = p_player_id
      and previous_challenge.challenge_number = p_challenge_number - 1
      and pp.status = 'completed'
      and pp.completed_at is not null
  ) then
    return jsonb_build_object('error', 'challenge_locked');
  end if;

  select submitted_at, is_correct
    into v_last_attempt, v_last_correct
  from public.answer_attempts
  where player_id = p_player_id
  order by submitted_at desc
  limit 1;

  if found and not v_last_correct and v_last_attempt > now() - interval '2 seconds' then
    v_retry_ms := greatest(1, ceil(extract(epoch from ((v_last_attempt + interval '2 seconds') - now())) * 1000)::integer);
    return jsonb_build_object('error', 'retry_cooldown', 'retry_after_ms', v_retry_ms);
  end if;

  select count(*) into v_attempt_count
  from public.answer_attempts
  where player_id = p_player_id and submitted_at >= now() - interval '1 minute';

  if v_attempt_count >= 10 then
    return jsonb_build_object('error', 'rate_limited');
  end if;

  insert into public.answer_attempts(player_id, challenge_id, submitted_answer, is_correct)
  values (p_player_id, p_challenge_id, left(coalesce(p_submitted_answer, ''), 200), coalesce(p_is_correct, false));

  select attempts into v_attempts
  from public.player_progress
  where player_id = p_player_id and challenge_id = p_challenge_id;

  insert into public.player_progress(player_id, challenge_id, status, attempts, completed_at)
  values (
    p_player_id, p_challenge_id,
    case when p_is_correct then 'completed' else 'unlocked' end,
    coalesce(v_attempts, 0) + 1,
    case when p_is_correct then now() else null end
  )
  on conflict (player_id, challenge_id) do update set
    status = excluded.status,
    attempts = excluded.attempts,
    completed_at = excluded.completed_at;

  select count(*) into v_completed
  from public.player_progress
  where player_id = p_player_id and status = 'completed' and completed_at is not null;

  return jsonb_build_object('correct', coalesce(p_is_correct, false), 'completed', v_completed, 'total', 15);
end;
$$;

revoke all on function public.secret35_submit_answer(uuid, uuid, integer, text, boolean) from public, anon, authenticated;
grant execute on function public.secret35_submit_answer(uuid, uuid, integer, text, boolean) to service_role;
