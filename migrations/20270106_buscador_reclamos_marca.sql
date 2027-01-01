-- 1. Lista negra: los documentos se guardan en mayúsculas y la comparación usaba minúsculas,
--    por lo que pasaportes y RUT terminados en K no se reconocían al elegir al huésped.
do $$
declare f text;
 v text := $a$regexp_replace(lower(trim(p_documento)),'[^a-z0-9]','','g')$a$;
 n text := $a$regexp_replace(upper(trim(p_documento)),'[^A-Z0-9]','','g')$a$;
begin
  f := pg_get_functiondef('public.revisar_lista_negra(text,text)'::regprocedure);
  if position(n in f) = 0 then
    if position(v in f) = 0 then raise exception 'revisar_lista_negra cambió: revisar antes de aplicar'; end if;
    execute replace(f, v, n);
  end if;
end $$;

-- 2. Buscador: también por código del canal, ordenado en casa → próximas → pasadas, y con el total encontrado.
drop function if exists public.buscar_reservas(text);
create function public.buscar_reservas(p_texto text)
returns table(reserva_id uuid, uid_reserva text, uid_huesped text, huesped text, telefono text, documento text,
  edificio text, unidad text, estado estado_reserva, fecha_entrada date, fecha_salida date,
  referencia_externa text, grupo int, total bigint)
language sql stable
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
  with q as (
    select trim(coalesce(p_texto, '')) as t,
           regexp_replace(upper(coalesce(p_texto, '')), '[^0-9A-Z]', '', 'g') as d,
           regexp_replace(coalesce(p_texto, ''), '[^0-9]', '', 'g') as n,
           (now() at time zone 'America/Santiago')::date as hoy
  ), h0 as (
    select r.id, r.uid_reserva, h.uid_huesped, h.nombre_completo, h.telefono, h.numero_documento,
           e.nombre, u.codigo, r.estado, r.fecha_entrada, r.fecha_salida, r.referencia_externa,
           case when r.estado = 'en_casa' then 0
                when r.estado in ('tentativa', 'confirmada') and r.fecha_salida >= q.hoy then 1
                else 2 end as g
    from q, reservas r
    join huespedes h on h.id = r.huesped_id
    join unidades u on u.id = r.unidad_id
    join edificios e on e.id = u.edificio_id
    where es_personal()
      and r.estado <> 'bloqueado'
      and length(q.t) >= 2
      and (
           r.uid_reserva ilike '%' || q.t || '%'
        or h.uid_huesped ilike '%' || q.t || '%'
        or (length(q.d) >= 4 and regexp_replace(upper(coalesce(r.referencia_externa, '')), '[^0-9A-Z]', '', 'g') like '%' || q.d || '%')
        or (length(q.d) >= 4 and h.documento_normalizado like '%' || q.d || '%')
        or (length(q.n) >= 6
            and regexp_replace(coalesce(h.telefono, ''), '[^0-9]', '', 'g') like '%' || q.n || '%')
        or not exists (
             select 1
             from unnest(string_to_array(unaccent(lower(q.t)), ' ')) w
             where w <> '' and unaccent(lower(h.nombre_completo)) not like '%' || w || '%')
      )
  )
  select h0.*, count(*) over ()
  from h0
  order by g, case when g < 2 then h0.fecha_entrada end asc, h0.fecha_entrada desc, h0.id
  limit 40;
$f$;
revoke all on function public.buscar_reservas(text) from public, anon;
grant execute on function public.buscar_reservas(text) to authenticated, service_role;

-- 3. Reclamos: estado, qué se hizo, quién y cuándo. Solo Administración y superiores los cierran.
alter table public.reclamos_sugerencias
  add column if not exists estado text not null default 'abierto' check (estado in ('abierto', 'resuelto')),
  add column if not exists solucion text,
  add column if not exists resuelto_por uuid,
  add column if not exists resuelto_por_nombre text,
  add column if not exists resuelto_en timestamptz;

create or replace function public.reclamos_cuidar_estado() returns trigger
language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
begin
  if tg_op = 'INSERT' then
    new.estado := 'abierto'; new.solucion := null;
    new.resuelto_por := null; new.resuelto_por_nombre := null; new.resuelto_en := null;
    return new;
  end if;
  if new.estado is distinct from old.estado or new.solucion is distinct from old.solucion then
    if auth.uid() is not null and not es_admin() then
      raise exception 'Solo Administración puede cerrar o reabrir un reclamo';
    end if;
  end if;
  new.resuelto_por := old.resuelto_por; new.resuelto_por_nombre := old.resuelto_por_nombre; new.resuelto_en := old.resuelto_en;
  if new.estado = 'resuelto' and old.estado <> 'resuelto' then
    if nullif(trim(new.solucion), '') is null then raise exception 'Escribe qué se hizo para cerrar el reclamo'; end if;
    new.resuelto_por := auth.uid();
    new.resuelto_por_nombre := (select nombre_completo from perfiles where id = auth.uid());
    new.resuelto_en := now();
  elsif new.estado = 'resuelto' and new.contenido is distinct from old.contenido then
    new.estado := 'abierto';  -- el huésped agregó algo: vuelve a quedar pendiente
  end if;
  if new.estado = 'abierto' then
    new.resuelto_por := null; new.resuelto_por_nombre := null; new.resuelto_en := null;
  end if;
  return new;
end $f$;
revoke all on function public.reclamos_cuidar_estado() from public, anon, authenticated;
drop trigger if exists reclamos_cuidar_estado on public.reclamos_sugerencias;
create trigger reclamos_cuidar_estado before insert or update on public.reclamos_sugerencias
  for each row execute function public.reclamos_cuidar_estado();

-- 4. Nombre, ciudad y razón social de la página pública de políticas, editables en Administración.
insert into public.configuracion (clave, valor, descripcion) values
  ('marca_nombre', 'Departamentos Madan', 'Nombre del alojamiento en la página pública de políticas'),
  ('marca_ciudad', 'Puerto Montt', 'Ciudad en la página pública de políticas'),
  ('marca_razon_social', 'INVERSIONES MADAN SpA', 'Razón social en la página pública de políticas')
on conflict (clave) do nothing;

-- Tildes de las descripciones que se ven en Administración.
update public.configuracion set descripcion = replace(replace(replace(replace(descripcion,
  'antelacion minimas', 'antelación mínimas'), 'Hora estandar', 'Hora estándar'), 'Hora mas ', 'Hora más '), 'tardio', 'tardío')
  where descripcion ~ 'antelacion minimas|Hora estandar|Hora mas |tardio';
update public.configuracion set descripcion = replace(descripcion, 'tardia', 'tardía') where descripcion like '%Hora más tardia%';

create or replace function public.marca_publica() returns jsonb
language sql stable security definer
set search_path to 'pg_catalog', 'public', 'pg_temp'
as $f$
  select coalesce(jsonb_object_agg(substr(clave, 7), valor), '{}'::jsonb)
  from configuracion where clave in ('marca_nombre', 'marca_ciudad', 'marca_razon_social')
$f$;
revoke all on function public.marca_publica() from public;
grant execute on function public.marca_publica() to anon, authenticated, service_role;
notify pgrst, 'reload schema';
