-- «Está repetida»: cancelar la reserva que sobra sin cargo ni antecedente para el huésped.
-- Requiere 20270109 (pms_clave_nombre).
begin;

alter table public.reservas add column if not exists repetida_de uuid;
comment on column public.reservas.repetida_de is 'Se canceló por estar repetida: id de la reserva que quedó vigente. No cuenta como cancelación del huésped';

-- La otra reserva activa de la misma persona (misma ficha o mismo nombre) que se cruza en fechas.
create or replace function public.pms_reserva_gemela(p_reserva_id uuid) returns uuid
language sql stable security definer
set search_path to 'pg_catalog', 'public', 'pg_temp'
as $f$
  select q.id
  from public.reservas r join public.huespedes h on h.id = r.huesped_id
  join public.reservas q on q.id <> r.id and q.estado in ('tentativa', 'confirmada', 'en_casa')
    and q.fecha_entrada < r.fecha_salida and q.fecha_salida > r.fecha_entrada
  join public.huespedes g on g.id = q.huesped_id
  where r.id = p_reserva_id
    and (g.id = h.id or (public.pms_clave_nombre(h.nombre_completo) <> ''
         and public.pms_clave_nombre(g.nombre_completo) = public.pms_clave_nombre(h.nombre_completo)))
  order by (q.estado = 'en_casa') desc, (g.id = h.id) desc,
    (q.fecha_entrada = r.fecha_entrada and q.fecha_salida = r.fecha_salida) desc, q.creado_en desc, q.id
  limit 1;
$f$;
revoke all on function public.pms_reserva_gemela(uuid) from public, anon, authenticated;

-- Para mostrar antes de confirmar. De otro edificio solo se sabe que existe.
create or replace function public.buscar_reserva_gemela(p_reserva_id uuid)
returns table(id uuid, unidad text, entrada date, salida date, estado text)
language plpgsql stable security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
begin
  if auth.uid() is null or coalesce(public.pms_rol(), '') not in ('recepcion', 'administracion', 'gerencia', 'sysadmin')
     or not exists (select 1 from public.reservas r join public.unidades u on u.id = r.unidad_id
                    where r.id = p_reserva_id and public.puede_ver_edificio(u.edificio_id)) then
    raise exception 'No tienes acceso a esta reserva';
  end if;
  return query
  select case when v.ve then q.id end, case when v.ve then e.nombre || ' ' || u.codigo end,
    case when v.ve then q.fecha_entrada end, case when v.ve then q.fecha_salida end, case when v.ve then q.estado::text end
  from public.reservas q join public.unidades u on u.id = q.unidad_id join public.edificios e on e.id = u.edificio_id
  cross join lateral (select public.puede_ver_edificio(u.edificio_id) ve) v
  where q.id = public.pms_reserva_gemela(p_reserva_id);
end $f$;

create or replace function public.cancelar_reserva_repetida(p_reserva_id uuid) returns void
language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
declare r public.reservas%rowtype; v_gemela uuid;
begin
  if auth.uid() is null or coalesce(public.pms_rol(), '') not in ('recepcion', 'administracion', 'gerencia', 'sysadmin') then
    raise exception 'Sesión o rol no autorizado';
  end if;
  -- De a una: dos personas no pueden cancelar a la vez cada reserva del par.
  perform pg_advisory_xact_lock(hashtext('cancelar_reserva_repetida'));
  select * into r from public.reservas where id = p_reserva_id for update;
  if not found or not exists (select 1 from public.unidades u where u.id = r.unidad_id and public.puede_ver_edificio(u.edificio_id)) then
    raise exception 'No tienes acceso a esta reserva';
  end if;
  if r.estado not in ('tentativa', 'confirmada') then
    raise exception 'Solo se pueden cancelar reservas tentativas o confirmadas';
  end if;
  v_gemela := public.pms_reserva_gemela(r.id);
  if v_gemela is null then
    raise exception 'No hay otra reserva activa de este huésped en esas fechas: no se puede cancelar como repetida';
  end if;
  update public.reservas set estado = 'cancelada', cancelada_en = now(), cancelada_por = auth.uid(), repetida_de = v_gemela,
    motivo_cancelacion = 'Reserva repetida: queda vigente ' || (select q.uid_reserva from public.reservas q where q.id = v_gemela)
  where id = r.id;
end $f$;
revoke all on function public.buscar_reserva_gemela(uuid), public.cancelar_reserva_repetida(uuid) from public, anon;
grant execute on function public.buscar_reserva_gemela(uuid), public.cancelar_reserva_repetida(uuid) to authenticated;

-- Si se reactiva la reserva, una cancelación posterior vuelve a contar.
create or replace function public.pms_limpiar_repetida() returns trigger
language plpgsql set search_path to 'pg_catalog', 'public', 'pg_temp'
as $f$ begin if new.estado <> 'cancelada' then new.repetida_de := null; end if; return new; end $f$;
revoke all on function public.pms_limpiar_repetida() from public, anon, authenticated;
drop trigger if exists trg_pms_limpiar_repetida on public.reservas;
create trigger trg_pms_limpiar_repetida before update of estado on public.reservas
  for each row when (old.repetida_de is not null) execute function public.pms_limpiar_repetida();

-- Igual que antes, sin contar las repetidas.
create or replace view public.resumen_huesped with (security_invoker = true) as
 select h.id as huesped_id,
    count(r.id) filter (where r.estado = any (array['en_casa'::estado_reserva, 'check_out'::estado_reserva])) as estadias,
    count(r.id) filter (where r.estado = 'cancelada'::estado_reserva and r.repetida_de is null) as cancelaciones,
    count(r.id) filter (where r.estado = 'no_show'::estado_reserva) as no_shows,
    max(r.fecha_entrada) filter (where r.estado = any (array['en_casa'::estado_reserva, 'check_out'::estado_reserva])) as ultima_estadia
   from huespedes h left join reservas r on r.huesped_id = h.id
  group by h.id;

commit;
notify pgrst, 'reload schema';
