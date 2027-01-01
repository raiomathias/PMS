-- Tarifas por fecha y por demanda, adultos extra y detalle de precio por noche.
-- Todo queda APAGADO: un edificio calcula precios solo cuando se activa en Administración → Precios.
-- Las reservas existentes no cambian: sin detalle por noche siguen valiendo noches × tarifa_noche.

-- 1. Configuración ------------------------------------------------------------------------------
alter table public.tipos_unidad add column if not exists tarifa_minima integer, add column if not exists tarifa_maxima integer;
alter table public.tipos_unidad drop constraint if exists tipos_unidad_limites_chk;
alter table public.tipos_unidad add constraint tipos_unidad_limites_chk check (
  coalesce(tarifa_minima,1) > 0 and coalesce(tarifa_maxima,1) > 0 and (tarifa_minima is null or tarifa_maxima is null or tarifa_minima <= tarifa_maxima));

create table if not exists public.precios_edificio (
  edificio_id uuid primary key references public.edificios(id) on delete cascade,
  activo boolean not null default false,
  adultos_incluidos integer not null default 2 check (adultos_incluidos between 1 and 20),
  adulto_extra integer not null default 0 check (adulto_extra >= 0),
  recargo_finde numeric(5,1) not null default 0 check (recargo_finde between -90 and 300),
  demanda_activa boolean not null default true,
  dem_muy_baja numeric(5,1) not null default -10 check (dem_muy_baja between -90 and 300),
  dem_baja numeric(5,1) not null default -5 check (dem_baja between -90 and 300),
  dem_normal numeric(5,1) not null default 0 check (dem_normal between -90 and 300),
  dem_alta numeric(5,1) not null default 10 check (dem_alta between -90 and 300),
  dem_muy_alta numeric(5,1) not null default 20 check (dem_muy_alta between -90 and 300),
  actualizado_por uuid default auth.uid(),
  actualizado_en timestamptz not null default now(),
  check (dem_muy_baja <= dem_baja and dem_baja <= dem_normal and dem_normal <= dem_alta and dem_alta <= dem_muy_alta)
);

create table if not exists public.tarifas_fecha (
  id uuid primary key default gen_random_uuid(),
  edificio_id uuid not null references public.edificios(id) on delete cascade,
  tipo_unidad_id uuid references public.tipos_unidad(id) on delete cascade,
  nombre text not null check (length(trim(nombre)) > 0),
  especial boolean not null default false,
  desde date not null,
  hasta date not null,
  repite boolean not null default false,
  modo text not null default 'pct' check (modo in ('pct','fijo')),
  valor numeric(10,1) not null,
  creado_por uuid default auth.uid(),
  creado_en timestamptz not null default now(),
  check (hasta >= desde and (not repite or hasta - desde < 366)),
  check ((modo = 'pct' and valor between -90 and 300) or (modo = 'fijo' and valor > 0))
);
create index if not exists tarifas_fecha_edificio_idx on public.tarifas_fecha(edificio_id);

-- 2. Precio guardado en la reserva --------------------------------------------------------------
-- total_noches: suma de las noches sin adultos extra; null = reserva sin detalle (noches × tarifa_noche).
-- tarifa_noche sigue siendo la primera noche: garantía y cargo por cancelar se calculan con ella.
alter table public.reservas add column if not exists total_noches integer,
  add column if not exists adultos_extra integer not null default 0,
  add column if not exists adulto_extra_monto integer not null default 0;
alter table public.reservas drop constraint if exists reservas_adultos_extra_chk;
alter table public.reservas add constraint reservas_adultos_extra_chk check (adultos_extra >= 0 and adulto_extra_monto >= 0);

create table if not exists public.reserva_noches (
  reserva_id uuid not null references public.reservas(id) on delete cascade,
  fecha date not null,
  tarifa integer not null check (tarifa >= 0),
  calculada integer,
  nivel text,
  por_extension boolean not null default false,
  quitada_en timestamptz,
  primary key (reserva_id, fecha)
);

create table if not exists public.precio_cambios (
  id uuid primary key default gen_random_uuid(),
  reserva_id uuid not null references public.reservas(id) on delete cascade,
  tipo text not null check (tipo in ('reserva_nueva','cambio_tarifa','precio_anterior','persona_extra')),
  motivo text,
  detalle jsonb not null default '{}'::jsonb,
  creado_por uuid default auth.uid(),
  creado_en timestamptz not null default now()
);
create index if not exists precio_cambios_reserva_idx on public.precio_cambios(reserva_id);

create table if not exists public.precio_autorizaciones (
  reserva_id uuid not null references public.reservas(id) on delete cascade,
  fecha date not null,
  tarifa integer not null,
  motivo text not null,
  creado_por uuid not null,
  creado_en timestamptz not null default now(),
  primary key (reserva_id, fecha)
);

-- 3. Historia de ocupación ----------------------------------------------------------------------
create table if not exists public.ocupacion_fotos (
  tomada date not null,
  noche date not null,
  edificio_id uuid not null references public.edificios(id) on delete cascade,
  ocupadas integer not null,
  disponibles integer not null,
  primary key (tomada, noche, edificio_id)
);
create index if not exists ocupacion_fotos_noche_idx on public.ocupacion_fotos(noche);
-- Ocupación habitual según cuántos días faltan. edificio_id null = todos los edificios.
create table if not exists public.demanda_normal (
  edificio_id uuid references public.edificios(id) on delete cascade,
  dias integer not null,
  ocupacion numeric not null,
  muestras integer not null
);
create unique index if not exists demanda_normal_uidx on public.demanda_normal(coalesce(edificio_id,'00000000-0000-0000-0000-000000000000'::uuid), dias);

-- 4. Permisos -----------------------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array['precios_edificio','tarifas_fecha','reserva_noches','precio_cambios','precio_autorizaciones','ocupacion_fotos','demanda_normal'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant all on public.%I to service_role', t);
  end loop;
end $$;
grant select, insert, update on public.precios_edificio to authenticated;
grant select, insert, update, delete on public.tarifas_fecha to authenticated;
grant select on public.reserva_noches, public.precio_cambios, public.demanda_normal to authenticated;

drop policy if exists precios_edificio_leer on public.precios_edificio;
create policy precios_edificio_leer on public.precios_edificio for select to authenticated using (public.es_personal());
drop policy if exists precios_edificio_crear on public.precios_edificio;
create policy precios_edificio_crear on public.precios_edificio for insert to authenticated with check (public.es_admin());
drop policy if exists precios_edificio_cambiar on public.precios_edificio;
create policy precios_edificio_cambiar on public.precios_edificio for update to authenticated using (public.es_admin()) with check (public.es_admin());
drop policy if exists tarifas_fecha_leer on public.tarifas_fecha;
create policy tarifas_fecha_leer on public.tarifas_fecha for select to authenticated using (public.es_personal());
drop policy if exists tarifas_fecha_escribir on public.tarifas_fecha;
create policy tarifas_fecha_escribir on public.tarifas_fecha for all to authenticated using (public.es_admin()) with check (public.es_admin());
-- El detalle se ve solo si se puede ver la reserva (la subconsulta respeta las reglas de reservas).
drop policy if exists reserva_noches_leer on public.reserva_noches;
create policy reserva_noches_leer on public.reserva_noches for select to authenticated using (exists (select 1 from public.reservas r where r.id = reserva_id));
drop policy if exists demanda_normal_leer on public.demanda_normal;
create policy demanda_normal_leer on public.demanda_normal for select to authenticated using (public.es_admin());
drop policy if exists precio_cambios_leer on public.precio_cambios;
create policy precio_cambios_leer on public.precio_cambios for select to authenticated using (exists (select 1 from public.reservas r where r.id = reserva_id));

do $$
declare t text;
begin
  foreach t in array array['precios_edificio','tarifas_fecha','precio_cambios'] loop
    execute format('drop trigger if exists auditar_%I on public.%I', t, t);
    execute format('create trigger auditar_%I after insert or update or delete on public.%I for each row execute function public.registrar_auditoria()', t, t);
  end loop;
end $$;
-- precios_edificio no tiene columna id: la auditoría la identifica por el contenido guardado.
create or replace function public.pms_marcar_actualizado() returns trigger language plpgsql set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
begin
  new.actualizado_por := coalesce(auth.uid(), new.actualizado_por); new.actualizado_en := now(); return new;
end $f$;
drop trigger if exists precios_edificio_actualizado on public.precios_edificio;
create trigger precios_edificio_actualizado before update on public.precios_edificio for each row execute function public.pms_marcar_actualizado();

-- 5. Totales ------------------------------------------------------------------------------------
create or replace function public.reserva_estadia(p_total_noches integer, p_tarifa integer, p_noches integer, p_extra integer, p_monto integer)
returns integer language sql immutable as $f$
  select coalesce(p_total_noches, p_noches * p_tarifa) + p_noches * p_extra * p_monto
$f$;

create or replace view public.saldo_reserva with (security_invoker = true) as
 select id as reserva_id,
    case when estado = any (array['cancelada'::estado_reserva,'no_show'::estado_reserva,'bloqueado'::estado_reserva]) then 0
         else public.reserva_estadia(total_noches, tarifa_noche, noches, adultos_extra, adulto_extra_monto) end
    + coalesce((select sum(c.total) from public.cargos c where c.reserva_id = r.id), 0::bigint) as total_a_pagar,
    coalesce((select sum(p.monto_clp) from public.pagos p where p.reserva_id = r.id), 0::bigint) as total_pagado
   from public.reservas r;

create or replace view public.garantia_reserva with (security_invoker = true) as
 select id as reserva_id, unidad_id, fecha_entrada, fecha_salida, estado,
    (exists (select 1 from public.garantia_fechas g where g.unidad_id = r.unidad_id and g.fecha >= r.fecha_entrada and g.fecha < r.fecha_salida)) as requiere,
    tarifa_noche + adultos_extra * adulto_extra_monto as monto,
    coalesce((select sum(p.monto_clp) from public.pagos p where p.reserva_id = r.id), 0::bigint)::integer as pagado,
    garantia_omitida as omitida, garantia_omitida_motivo as omitida_motivo, garantia_omitida_por_nombre as omitida_por_nombre, garantia_omitida_en as omitida_en
   from public.reservas r;

-- Cargo por cancelar o no llegar: las primeras N noches.
create or replace function public.pms_cargo_noches(p_reserva uuid, p_n integer) returns integer
language sql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
  select (case when r.total_noches is null or p_n > r.noches then r.tarifa_noche * p_n
               else coalesce((select sum(x.tarifa) from (select n.tarifa from reserva_noches n where n.reserva_id = r.id and n.quitada_en is null order by n.fecha limit p_n) x), 0)::int end)
         + r.adultos_extra * r.adulto_extra_monto * p_n
    from reservas r where r.id = p_reserva
$f$;

-- Ingreso de una reserva dentro de un período, para estadísticas.
create or replace function public.pms_ingreso(p_reserva uuid, p_total_noches integer, p_tarifa integer, p_extra integer, p_desde date, p_hasta date) returns bigint
language sql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
  select greatest(p_hasta - p_desde, 0)::bigint * p_extra
       + case when p_total_noches is null then greatest(p_hasta - p_desde, 0)::bigint * p_tarifa
              else coalesce((select sum(n.tarifa) from reserva_noches n where n.reserva_id = p_reserva and n.quitada_en is null and n.fecha >= p_desde and n.fecha < p_hasta), 0) end
$f$;

-- 6. Demanda ------------------------------------------------------------------------------------
-- Unidades ocupadas y disponibles de una noche. Los bloqueos no cuentan como disponibles; las tentativas sí ocupan.
-- No cuenta la reserva p_excluir ni las creadas en esta misma transacción (grupos).
create or replace function public.pms_ocupacion(p_edificio uuid, p_noche date, p_excluir uuid default null, out ocupadas integer, out disponibles integer)
language sql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
  with u as (select x.id from unidades x join edificios e on e.id = x.edificio_id where x.activo and e.activo and (p_edificio is null or x.edificio_id = p_edificio)),
  r as (select q.unidad_id, bool_or(q.estado = 'bloqueado') bloqueada from reservas q join u on u.id = q.unidad_id
         where q.fecha_entrada <= p_noche and q.fecha_salida > p_noche and q.estado not in ('cancelada','no_show')
           and not (q.estado = 'check_out' and p_noche >= (now() at time zone 'America/Santiago')::date)
           and q.id is distinct from p_excluir and q.creado_en < now()
         group by 1)
  select (select count(*) from r where not bloqueada)::int, ((select count(*) from u) - (select count(*) from r where bloqueada))::int
$f$;

create or replace function public.pms_ocupacion_habitual(p_edificio uuid, p_dias integer) returns numeric
language sql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
  -- Hace falta un mínimo de 14 noches observadas; si no las hay para el edificio, se usa el total.
  select d.ocupacion from demanda_normal d
   where d.muestras >= 14 and d.dias <= p_dias and d.dias >= p_dias - 30 and (d.edificio_id = p_edificio or d.edificio_id is null)
   order by (d.edificio_id is null), d.dias desc limit 1
$f$;

-- Nivel de demanda de una noche: compara lo ocupado con lo habitual a esa misma anticipación.
create or replace function public.pms_demanda(p_edificio uuid, p_noche date, p_excluir uuid default null,
  out nivel text, out ocupacion numeric, out habitual numeric)
language plpgsql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare v_ahora timestamp := now() at time zone 'America/Santiago'; v_dias int; v_ed uuid := p_edificio; o record; v_fin numeric; v_ini numeric; v_frac numeric; v_dif int;
begin
  nivel := 'normal';
  v_dias := p_noche - v_ahora::date;
  if v_dias < 0 then return; end if;
  -- Un edificio de pocas unidades saltaría de 0 a 100 %: usa la ocupación de todos.
  if (select count(*) from unidades u where u.edificio_id = p_edificio and u.activo) < 5 then v_ed := null; end if;
  select * into o from pms_ocupacion(v_ed, p_noche, p_excluir);
  if coalesce(o.disponibles,0) <= 0 then return; end if;
  ocupacion := least(1, o.ocupadas::numeric / o.disponibles);
  v_fin := pms_ocupacion_habitual(v_ed, v_dias); v_ini := pms_ocupacion_habitual(v_ed, v_dias + 1);
  if v_fin is null then nivel := 'sin_historia'; return; end if;
  -- La historia guarda el cierre de cada día: durante el día se avanza desde el cierre anterior (8 a 22 h).
  v_frac := least(1, greatest(0, (extract(hour from v_ahora) + extract(minute from v_ahora)/60.0 - 8) / 14.0));
  habitual := coalesce(v_ini, v_fin) + (v_fin - coalesce(v_ini, v_fin)) * v_frac;
  v_dif := round((ocupacion - habitual) * 100);
  nivel := case when v_dif >= 25 then 'muy_alta' when v_dif >= 10 then 'alta'
                when v_dias > 14 then 'normal' -- con tanta anticipación, poca ocupación no significa noche floja
                when v_dif <= -25 then 'muy_baja' when v_dif <= -10 then 'baja' else 'normal' end;
end $f$;

-- 7. Precio de cada noche -----------------------------------------------------------------------
create or replace function public.pms_precio_noche(p_tipo uuid, p_noche date, p_excluir uuid default null, p_probar boolean default false,
  out precio integer, out base integer, out fecha_nombre text, out fecha_modo text, out fecha_valor numeric, out finde numeric,
  out precio_fecha integer, out nivel text, out demanda numeric, out ocupacion numeric, out habitual numeric, out limite text)
language plpgsql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare t tipos_unidad%rowtype; c precios_edificio%rowtype; f tarifas_fecha%rowtype; d record; v numeric; v_pct numeric := 0;
begin
  select * into t from tipos_unidad where id = p_tipo;
  if not found then return; end if;
  base := nullif(t.tarifa_base, 0); precio := base; precio_fecha := base; nivel := 'normal'; demanda := 0; finde := 0;
  select * into c from precios_edificio where edificio_id = t.edificio_id;
  if base is null or not (coalesce(c.activo,false) or p_probar) then return; end if;
  if c.edificio_id is null then -- probar sin haber guardado nada: valores iniciales
    c.recargo_finde := 0; c.demanda_activa := true; c.dem_muy_baja := -10; c.dem_baja := -5; c.dem_normal := 0; c.dem_alta := 10; c.dem_muy_alta := 20;
  end if;
  -- Una fecha especial reemplaza a la temporada; lo definido para la categoría gana a lo general; el tramo más corto gana al más largo.
  select x.* into f from tarifas_fecha x
   where x.edificio_id = t.edificio_id and (x.tipo_unidad_id is null or x.tipo_unidad_id = t.id)
     and (p_noche between x.desde and x.hasta
          or (x.repite and exists (select 1 from generate_series(-1,1) k
                where p_noche between (x.desde + make_interval(years => extract(year from p_noche)::int - extract(year from x.desde)::int + k))::date
                                  and (x.hasta + make_interval(years => extract(year from p_noche)::int - extract(year from x.desde)::int + k))::date)))
   order by x.especial desc, (x.tipo_unidad_id is null), (x.hasta - x.desde), x.creado_en desc limit 1;
  if f.id is not null then fecha_nombre := f.nombre; fecha_modo := f.modo; fecha_valor := f.valor; end if;
  if extract(isodow from p_noche) in (5,6) and not coalesce(f.especial,false) and coalesce(f.modo,'pct') = 'pct' then finde := c.recargo_finde; end if;
  if f.modo = 'fijo' then
    v := f.valor;
  else
    v := base * (1 + (coalesce(f.valor,0) + finde) / 100);
  end if;
  precio_fecha := round(v / 1000) * 1000;
  if c.demanda_activa then
    select * into d from pms_demanda(t.edificio_id, p_noche, p_excluir);
    nivel := d.nivel; ocupacion := d.ocupacion; habitual := d.habitual;
    if f.modo is distinct from 'fijo' then
      demanda := case d.nivel when 'muy_baja' then c.dem_muy_baja when 'baja' then c.dem_baja when 'alta' then c.dem_alta when 'muy_alta' then c.dem_muy_alta when 'normal' then c.dem_normal else 0 end;
      v := v * (1 + demanda / 100);
    end if;
  end if;
  precio := round(v / 1000) * 1000;
  if t.tarifa_minima is not null and precio < t.tarifa_minima then precio := t.tarifa_minima; limite := 'minimo'; end if;
  if t.tarifa_maxima is not null and precio > t.tarifa_maxima then precio := t.tarifa_maxima; limite := 'maximo'; end if;
end $f$;

-- Consulta para recepción: precio por categoría y noche. Sirve para cotizar, reservar, extender y probar.
create or replace function public.consultar_precio(p_entrada date, p_salida date, p_adultos integer default 2, p_edificio uuid default null, p_tipo uuid default null, p_reserva uuid default null)
returns jsonb language plpgsql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare v jsonb;
begin
  if auth.uid() is null or coalesce(public.pms_rol(),'') not in ('recepcion','administracion','gerencia','sysadmin','system_admin','systemadmin') then raise exception 'Sesión o rol no autorizado'; end if;
  if p_entrada is null or p_salida is null or p_salida <= p_entrada then raise exception 'La salida debe ser posterior a la entrada'; end if;
  if p_salida - p_entrada > 400 then raise exception 'Revisa las fechas: son demasiadas noches'; end if;
  select coalesce(jsonb_agg(to_jsonb(q) order by q.orden, q.categoria), '[]'::jsonb) into v from (
    select e.id edificio_id, e.nombre edificio, e.orden, t.id tipo_id, t.nombre categoria, t.max_adultos, t.max_menores,
           coalesce(c.activo,false) activo, coalesce(c.adultos_incluidos,2) adultos_incluidos, coalesce(c.adulto_extra,0) adulto_extra,
           case when coalesce(c.activo,false) then greatest(0, coalesce(p_adultos,1) - c.adultos_incluidos) else 0 end adultos_extra,
           (select count(*) from unidades u where u.tipo_unidad_id = t.id and u.activo) unidades,
           (select count(*) from unidades u where u.tipo_unidad_id = t.id and u.activo and not exists (select 1 from reservas r where r.unidad_id = u.id
              and r.estado in ('tentativa','confirmada','en_casa','bloqueado') and r.id is distinct from p_reserva and r.fecha_entrada < p_salida and r.fecha_salida > p_entrada)) libres,
           (select jsonb_agg(to_jsonb(n) || jsonb_build_object('fecha', g::date) order by g)
              from generate_series(p_entrada, p_salida - 1, interval '1 day') g cross join lateral public.pms_precio_noche(t.id, g::date, p_reserva) n) noches
      from tipos_unidad t join edificios e on e.id = t.edificio_id left join precios_edificio c on c.edificio_id = e.id
     where e.activo and (p_edificio is null or e.id = p_edificio) and (p_tipo is null or t.id = p_tipo)
       and exists (select 1 from unidades u where u.tipo_unidad_id = t.id and u.activo)) q;
  return v;
end $f$;

-- Simulador de Administración → Precios: funciona aunque el edificio esté apagado.
create or replace function public.probar_precio(p_noche date, p_tipo uuid) returns jsonb
language plpgsql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
begin
  if auth.uid() is null or not public.es_admin() then raise exception 'Solo Administración y Gerencia pueden probar precios'; end if;
  return (select to_jsonb(n) from public.pms_precio_noche(p_tipo, p_noche, null, true) n);
end $f$;

-- 8. Guardar el precio de la reserva ------------------------------------------------------------
-- Uso interno: fija las noches y actualiza los totales. Exige motivo cuando algo difiere de lo calculado.
create or replace function public.pms_fijar_noches(p_reserva uuid, p_noches jsonb, p_motivo text, p_tipo text) returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare r reservas%rowtype; v_cat uuid; x record; p record; v_dif jsonb := '[]'::jsonb; v_antes integer; v_n int := 0;
begin
  select * into r from reservas where id = p_reserva for update;
  select tipo_unidad_id into v_cat from unidades where id = r.unidad_id;
  if jsonb_typeof(p_noches) is distinct from 'array' then raise exception 'Falta el precio de las noches'; end if;
  for x in select (value->>'fecha')::date fecha, (value->>'tarifa')::int tarifa from jsonb_array_elements(p_noches) order by 1 loop
    if x.fecha is null or x.tarifa is null or x.tarifa < 0 or x.fecha < r.fecha_entrada or x.fecha >= r.fecha_salida then raise exception 'Hay una noche con fecha o precio no válido'; end if;
    v_n := v_n + 1;
    select * into p from pms_precio_noche(v_cat, x.fecha, r.id);
    select n.tarifa into v_antes from reserva_noches n where n.reserva_id = r.id and n.fecha = x.fecha and n.quitada_en is null;
    if p_tipo = 'reserva_nueva' then
      if x.tarifa is distinct from p.precio then v_dif := v_dif || jsonb_build_object('fecha', x.fecha, 'calculado', p.precio, 'cobrado', x.tarifa); end if;
    elsif x.tarifa is distinct from coalesce(v_antes, r.tarifa_noche) then
      v_dif := v_dif || jsonb_build_object('fecha', x.fecha, 'antes', coalesce(v_antes, r.tarifa_noche), 'cobrado', x.tarifa);
    end if;
    insert into reserva_noches(reserva_id, fecha, tarifa, calculada, nivel) values (r.id, x.fecha, x.tarifa, p.precio, p.nivel)
      on conflict (reserva_id, fecha) do update set tarifa = excluded.tarifa, quitada_en = null,
        calculada = case when reserva_noches.quitada_en is null then reserva_noches.calculada else excluded.calculada end;
  end loop;
  if v_n <> r.fecha_salida - r.fecha_entrada or (select count(*) from reserva_noches n where n.reserva_id = r.id and n.quitada_en is null) <> v_n then raise exception 'El precio debe cubrir todas las noches de la estadía'; end if;
  if jsonb_array_length(v_dif) > 0 then
    if length(trim(coalesce(p_motivo,''))) < 3 then
      if p_tipo = 'reserva_nueva' then raise exception 'PRECIO_CAMBIO: el precio calculado cambió o es distinto al escrito. Revísalo y, si lo mantienes, escribe el motivo.'; end if;
      raise exception 'Escribe el motivo del cambio de tarifa';
    end if;
    insert into precio_cambios(reserva_id, tipo, motivo, detalle) values (r.id, p_tipo, trim(p_motivo), jsonb_build_object('noches', v_dif));
  end if;
  perform set_config('pms.precio', '1', true);
  update reservas set total_noches = (select sum(n.tarifa) from reserva_noches n where n.reserva_id = r.id and n.quitada_en is null),
         tarifa_noche = (select n.tarifa from reserva_noches n where n.reserva_id = r.id and n.quitada_en is null order by n.fecha limit 1)
   where id = r.id;
  perform set_config('pms.precio', '', true);
end $f$;

-- Al crear: el precio por noche solo se guarda en reservas directas de edificios con precios activos.
create or replace function public.pms_precio_reserva_nueva(p_reserva uuid, p_datos jsonb) returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare r reservas%rowtype; c precios_edificio%rowtype;
begin
  if jsonb_typeof(p_datos->'noches_precio') is distinct from 'array' then return; end if;
  select * into r from reservas where id = p_reserva;
  select x.* into c from precios_edificio x join unidades u on u.edificio_id = x.edificio_id where u.id = r.unidad_id;
  if r.canal <> 'directo' or r.estado = 'bloqueado' or not coalesce(c.activo,false) then return; end if;
  perform pms_fijar_noches(r.id, p_datos->'noches_precio', p_datos->>'motivo_precio', 'reserva_nueva');
  perform set_config('pms.precio', '1', true);
  update reservas set adultos_extra = greatest(0, adultos - c.adultos_incluidos), adulto_extra_monto = c.adulto_extra where id = r.id;
  perform set_config('pms.precio', '', true);
end $f$;

-- Mantiene el detalle cuando cambian fechas, categoría o adultos, sin importar desde qué pantalla.
create or replace function public.pms_reserva_precio() returns trigger
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare c precios_edificio%rowtype; v_cat uuid; v_activo boolean; v_det boolean; v_rehacer boolean; g date; p record; a record; v_tar int; v_ult int; v_falta int; v_log jsonb := '[]'::jsonb; v_mot text;
begin
  if coalesce(current_setting('pms.precio', true), '') = '1' then return new; end if;
  if tg_op = 'INSERT' then
    new.total_noches := null; new.adultos_extra := 0; new.adulto_extra_monto := 0; return new;
  end if;
  if new.total_noches is distinct from old.total_noches or new.adultos_extra <> old.adultos_extra or new.adulto_extra_monto <> old.adulto_extra_monto then
    raise exception 'El detalle del precio se cambia desde «Cambiar tarifa» o «Agregar persona extra»';
  end if;
  v_det := old.total_noches is not null;
  v_rehacer := new.tarifa_noche = -1; -- las pantallas de mover piden así el precio de la categoría nueva
  if v_det and not v_rehacer and new.tarifa_noche is distinct from old.tarifa_noche then
    raise exception 'Esta reserva tiene precio por noche: usa «Cambiar tarifa» y escribe el motivo';
  end if;
  if new.estado = 'bloqueado' then return new; end if;
  if not v_rehacer and new.fecha_entrada = old.fecha_entrada and new.fecha_salida = old.fecha_salida and (new.adultos is not distinct from old.adultos or not v_det) then return new; end if;
  select u.tipo_unidad_id into v_cat from unidades u where u.id = new.unidad_id;
  select x.* into c from precios_edificio x join unidades u on u.edificio_id = x.edificio_id where u.id = new.unidad_id;
  v_activo := coalesce(c.activo, false) and new.canal = 'directo';

  if v_det and new.canal = 'directo' and new.adultos is distinct from old.adultos then
    new.adultos_extra := greatest(0, old.adultos_extra + greatest(0, new.adultos - coalesce(c.adultos_incluidos,2)) - greatest(0, old.adultos - coalesce(c.adultos_incluidos,2)));
    if new.adulto_extra_monto = 0 then new.adulto_extra_monto := coalesce(c.adulto_extra, 0); end if;
  end if;

  if not v_det and not v_activo then
    if v_rehacer then new.tarifa_noche := coalesce((select nullif(t.tarifa_base,0) from tipos_unidad t where t.id = v_cat), old.tarifa_noche); end if;
    return new;
  end if;
  if not v_rehacer and new.fecha_entrada = old.fecha_entrada and new.fecha_salida = old.fecha_salida then return new; end if;
  -- Acortar una reserva sin detalle no necesita crearlo.
  if not v_det and not v_rehacer and new.fecha_entrada >= old.fecha_entrada and new.fecha_salida <= old.fecha_salida then return new; end if;

  if not v_det then
    insert into reserva_noches(reserva_id, fecha, tarifa) select new.id, d::date, old.tarifa_noche from generate_series(old.fecha_entrada, old.fecha_salida - 1, interval '1 day') d
      on conflict (reserva_id, fecha) do update set tarifa = excluded.tarifa, quitada_en = null;
  end if;
  select n.tarifa into v_ult from reserva_noches n where n.reserva_id = new.id and n.quitada_en is null order by n.fecha desc limit 1;
  update reserva_noches set quitada_en = clock_timestamp() where reserva_id = new.id and quitada_en is null and (fecha < new.fecha_entrada or fecha >= new.fecha_salida);
  -- Extras que no están cobrados aparte (reservas antiguas): van dentro de las noches nuevas.
  v_falta := case when new.canal = 'directo' and coalesce(c.activo,false) then greatest(0, greatest(0, new.adultos - c.adultos_incluidos) - new.adultos_extra) * c.adulto_extra else 0 end;
  for g in select d::date from generate_series(new.fecha_entrada, new.fecha_salida - 1, interval '1 day') d loop
    if exists (select 1 from reserva_noches n where n.reserva_id = new.id and n.fecha = g and n.quitada_en is null) and not v_rehacer then continue; end if;
    -- Deshacer un movimiento recién hecho devuelve el precio que tenía la noche.
    if not v_rehacer then
      update reserva_noches set quitada_en = null where reserva_id = new.id and fecha = g and quitada_en > now() - interval '10 minutes';
      if found then continue; end if;
    end if;
    p := null; v_tar := null;
    if v_activo or v_rehacer then
      select * into p from pms_precio_noche(v_cat, g, new.id);
      v_tar := p.precio + v_falta;
    end if;
    v_tar := coalesce(v_tar, v_ult, old.tarifa_noche);
    delete from precio_autorizaciones z where z.reserva_id = new.id and z.fecha = g and z.creado_por = auth.uid() and z.creado_en > now() - interval '15 minutes' returning * into a;
    if found and not v_rehacer then
      v_log := v_log || jsonb_build_object('fecha', g, 'calculado', v_tar, 'cobrado', a.tarifa); v_mot := a.motivo; v_tar := a.tarifa;
    end if;
    insert into reserva_noches(reserva_id, fecha, tarifa, calculada, nivel, por_extension) values (new.id, g, v_tar, case when p is null then null else p.precio + v_falta end, case when p is null then null else p.nivel end, not v_rehacer)
      on conflict (reserva_id, fecha) do update set tarifa = excluded.tarifa, calculada = excluded.calculada, nivel = excluded.nivel, por_extension = excluded.por_extension, quitada_en = null;
  end loop;
  if jsonb_array_length(v_log) > 0 then
    insert into precio_cambios(reserva_id, tipo, motivo, detalle) values (new.id, 'precio_anterior', v_mot, jsonb_build_object('noches', v_log));
  end if;
  select sum(n.tarifa), (array_agg(n.tarifa order by n.fecha))[1] into new.total_noches, new.tarifa_noche from reserva_noches n where n.reserva_id = new.id and n.quitada_en is null;
  return new;
end $f$;
drop trigger if exists trg_pms_reserva_precio on public.reservas;
create trigger trg_pms_reserva_precio before insert or update on public.reservas for each row execute function public.pms_reserva_precio();

drop trigger if exists reservas_recalcular_pago on public.reservas;
create trigger reservas_recalcular_pago after update of tarifa_noche, fecha_entrada, fecha_salida, estado, adultos, total_noches, adultos_extra on public.reservas
  for each row execute function public.trg_recalcular_pago_reserva();

-- 9. Acciones de recepción ----------------------------------------------------------------------
create or replace function public.pms_reserva_para_precio(p_reserva uuid) returns public.reservas
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare r reservas%rowtype;
begin
  if auth.uid() is null or coalesce(public.pms_rol(),'') not in ('recepcion','administracion','gerencia','sysadmin','system_admin','systemadmin') then raise exception 'Sesión o rol no autorizado'; end if;
  select * into r from reservas where id = p_reserva for update;
  if not found or not public.puede_ver_edificio((select u.edificio_id from unidades u where u.id = r.unidad_id)) then raise exception 'No tienes acceso a esta reserva'; end if;
  if r.estado in ('cancelada','no_show','bloqueado') then raise exception 'Esta reserva no puede cambiar de precio en su estado actual'; end if;
  return r;
end $f$;

create or replace function public.cambiar_tarifa_noches(p_reserva uuid, p_noches jsonb, p_motivo text) returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare r reservas%rowtype;
begin
  r := pms_reserva_para_precio(p_reserva);
  if r.total_noches is null then raise exception 'Esta reserva no tiene precio por noche'; end if;
  if length(trim(coalesce(p_motivo,''))) < 3 then raise exception 'Escribe el motivo del cambio de tarifa'; end if;
  -- Sin esto se podría saltar el bloqueo de extender al precio anterior.
  if not public.es_admin() and exists (select 1 from jsonb_array_elements(p_noches) x join reserva_noches n on n.reserva_id = r.id and n.fecha = (x->>'fecha')::date and n.quitada_en is null
      where n.por_extension and n.nivel in ('alta','muy_alta') and (x->>'tarifa')::int < n.tarifa) then
    raise exception 'Hay demanda alta en una noche agregada: solo Administración o Gerencia puede bajar su precio';
  end if;
  perform pms_fijar_noches(r.id, p_noches, p_motivo, 'cambio_tarifa');
end $f$;

-- Prepara el precio anterior para las noches nuevas. Lo usa el cambio de fechas que se haga en los 15 minutos siguientes.
create or replace function public.autorizar_precio_anterior(p_reserva uuid, p_entrada date, p_salida date, p_motivo text) returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare r reservas%rowtype; v_cat uuid; g date; p record; v_tar int;
begin
  r := pms_reserva_para_precio(p_reserva);
  if length(trim(coalesce(p_motivo,''))) < 3 then raise exception 'Escribe el motivo para mantener el precio anterior'; end if;
  if p_entrada is null or p_salida is null or p_salida <= p_entrada or p_salida - p_entrada > 400 then raise exception 'La salida debe ser posterior a la entrada'; end if;
  select tipo_unidad_id into v_cat from unidades where id = r.unidad_id;
  delete from precio_autorizaciones where reserva_id = r.id or creado_en < now() - interval '1 day';
  for g in select d::date from generate_series(p_entrada, p_salida - 1, interval '1 day') d where d::date < r.fecha_entrada or d::date >= r.fecha_salida loop
    select * into p from pms_precio_noche(v_cat, g, r.id);
    if p.nivel in ('alta','muy_alta') and not public.es_admin() then
      raise exception 'Hay demanda alta el %: solo Administración o Gerencia puede mantener el precio anterior', to_char(g,'DD/MM');
    end if;
    select n.tarifa into v_tar from reserva_noches n where n.reserva_id = r.id and n.quitada_en is null order by abs(n.fecha - g) limit 1;
    insert into precio_autorizaciones(reserva_id, fecha, tarifa, motivo, creado_por) values (r.id, g, coalesce(case when r.total_noches is not null then v_tar end, r.tarifa_noche), trim(p_motivo), auth.uid());
  end loop;
end $f$;

-- Persona que no estaba en la reserva original. p_cantidad negativa quita extras ya agregados.
create or replace function public.agregar_persona_extra(p_reserva uuid, p_cantidad integer, p_motivo text default null) returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare r reservas%rowtype; v_monto integer;
begin
  r := pms_reserva_para_precio(p_reserva);
  if coalesce(p_cantidad,0) = 0 or abs(p_cantidad) > 20 then raise exception 'Indica cuántas personas'; end if;
  if r.adultos_extra + p_cantidad < 0 or r.adultos + p_cantidad < 1 then raise exception 'No hay tantas personas extra para quitar'; end if;
  if p_cantidad < 0 and length(trim(coalesce(p_motivo,''))) < 3 then raise exception 'Escribe por qué se quita el cobro'; end if;
  select x.adulto_extra into v_monto from precios_edificio x join unidades u on u.edificio_id = x.edificio_id where u.id = r.unidad_id;
  v_monto := case when r.adulto_extra_monto > 0 then r.adulto_extra_monto else coalesce(v_monto,0) end;
  if v_monto <= 0 then raise exception 'Falta definir el cobro por adulto extra en Administración → Precios'; end if;
  perform set_config('pms.precio', '1', true);
  update reservas set adultos = adultos + p_cantidad, adultos_extra = adultos_extra + p_cantidad, adulto_extra_monto = v_monto where id = r.id;
  perform set_config('pms.precio', '', true);
  insert into precio_cambios(reserva_id, tipo, motivo, detalle) values (r.id, 'persona_extra', nullif(trim(coalesce(p_motivo,'')),''), jsonb_build_object('cantidad', p_cantidad, 'monto_noche', v_monto));
end $f$;

-- 10. Foto diaria y ocupación habitual ----------------------------------------------------------
create or replace function public.pms_recalcular_demanda_normal() returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare v_hoy date := (now() at time zone 'America/Santiago')::date;
begin
  delete from demanda_normal where true;
  insert into demanda_normal(edificio_id, dias, ocupacion, muestras)
    select f.edificio_id, f.noche - f.tomada, avg(least(1, f.ocupadas::numeric / f.disponibles)), count(*)
      from ocupacion_fotos f where f.noche between v_hoy - 90 and v_hoy - 1 and f.disponibles > 0 group by 1, 2;
  insert into demanda_normal(edificio_id, dias, ocupacion, muestras)
    select null, q.dias, avg(least(1, q.o / q.d)), count(*) from
      (select f.noche - f.tomada dias, f.noche, sum(f.ocupadas)::numeric o, sum(f.disponibles) d from ocupacion_fotos f where f.noche between v_hoy - 90 and v_hoy - 1 group by 1, 2) q
     where q.d > 0 group by q.dias;
end $f$;

create or replace function public.pms_foto_ocupacion() returns void
language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare v_dia date := ((now() at time zone 'America/Santiago') - interval '2 hours')::date; -- corre cerca de medianoche: cierra el día que termina
begin
  insert into ocupacion_fotos(tomada, noche, edificio_id, ocupadas, disponibles)
    select v_dia, d::date, e.id, o.ocupadas, o.disponibles from edificios e cross join generate_series(v_dia, v_dia + 120, interval '1 day') d
      cross join lateral pms_ocupacion(e.id, d::date) o where e.activo and o.disponibles > 0
    on conflict (tomada, noche, edificio_id) do update set ocupadas = excluded.ocupadas, disponibles = excluded.disponibles;
  delete from ocupacion_fotos where noche < v_dia - 800;
  perform pms_recalcular_demanda_normal();
end $f$;

-- Punto de partida: se reconstruye lo reservado en cada fecha según cuándo se creó y canceló cada reserva.
-- Se saltan los primeros 10 días de uso, porque ahí se cargaron reservas antiguas de una vez.
insert into public.ocupacion_fotos(tomada, noche, edificio_id, ocupadas, disponibles)
select t::date, n::date, e.id,
       (select count(distinct r.unidad_id) from public.reservas r join public.unidades u on u.id = r.unidad_id and u.activo
         where u.edificio_id = e.id and r.estado <> 'bloqueado' and r.fecha_entrada <= n::date and r.fecha_salida > n::date
           and (r.creado_en at time zone 'America/Santiago')::date <= t::date
           and (coalesce(r.cancelada_en, r.no_show_en) is null or (coalesce(r.cancelada_en, r.no_show_en) at time zone 'America/Santiago')::date > t::date)
           and not (r.estado in ('cancelada','no_show') and coalesce(r.cancelada_en, r.no_show_en) is null)),
       x.c
  from (select min(creado_en)::date + 10 ini, (now() at time zone 'America/Santiago')::date - 1 fin from public.reservas) l
  cross join lateral generate_series(greatest(l.ini, l.fin - 90), l.fin, interval '1 day') t
  cross join lateral generate_series(t, t + interval '60 days', interval '1 day') n
  cross join public.edificios e
  cross join lateral (select count(*)::int c from public.unidades u where u.edificio_id = e.id and u.activo) x
 where e.activo and x.c > 0
on conflict do nothing;
select public.pms_recalcular_demanda_normal();

do $$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('pms_foto_ocupacion', '10 3 * * *', 'SELECT public.pms_foto_ocupacion();');
  end if;
end $$;

-- 11. Funciones existentes que multiplicaban noches × tarifa --------------------------------------
do $$
declare f text; n text; v_ing text := 'GREATEST(LEAST(r.fecha_salida,p_hasta+1)-GREATEST(r.fecha_entrada,p_desde),0)*r.tarifa_noche';
begin
  -- Cancelar y no-show cobran las primeras noches según su precio.
  f := pg_get_functiondef('public.cancelar_reserva(uuid,text)'::regprocedure);
  if position('pms_cargo_noches' in f) = 0 then
    n := replace(f, 'r.tarifa_noche * v_noches_cobro', 'public.pms_cargo_noches(r.id, v_noches_cobro)');
    if n = f then raise exception 'cancelar_reserva cambió: revisar antes de aplicar'; end if; execute n;
  end if;
  f := pg_get_functiondef('public.marcar_no_show(uuid,text)'::regprocedure);
  if position('pms_cargo_noches' in f) = 0 then
    n := replace(f, 'r.tarifa_noche * coalesce(v_noches_cobro, 1)', 'public.pms_cargo_noches(r.id, coalesce(v_noches_cobro, 1))');
    if n = f then raise exception 'marcar_no_show cambió: revisar antes de aplicar'; end if; execute n;
  end if;
  -- Crear: guarda el detalle por noche si la pantalla lo envía.
  f := pg_get_functiondef('public.crear_reserva_con_reacomodacion(jsonb,jsonb,integer,integer)'::regprocedure);
  if position('pms_precio_reserva_nueva' in f) = 0 then
    n := replace(f, ' IF COALESCE(p_iva,0)<>0 THEN INSERT', ' PERFORM public.pms_precio_reserva_nueva(v_id, p_reserva);'||chr(10)||' IF COALESCE(p_iva,0)<>0 THEN INSERT');
    if n = f then raise exception 'crear_reserva_con_reacomodacion cambió: revisar antes de aplicar'; end if; execute n;
  end if;
  -- Estadísticas: cada noche con su precio y los adultos extra.
  f := pg_get_functiondef('public.estadisticas_gerencia(date,date,uuid,uuid)'::regprocedure);
  if position('pms_ingreso' in f) = 0 then
    if (length(f) - length(replace(f, v_ing, ''))) / length(v_ing) <> 3 or position('GREATEST(o_sal-o_ent,0)*tarifa_noche' in f) = 0 then raise exception 'estadisticas_gerencia cambió: revisar antes de aplicar'; end if;
    n := replace(f, v_ing, 'public.pms_ingreso(r.id,r.total_noches,r.tarifa_noche,r.adultos_extra*r.adulto_extra_monto,GREATEST(r.fecha_entrada,p_desde),LEAST(r.fecha_salida,p_hasta+1))');
    n := replace(n, 'GREATEST(o_sal-o_ent,0)*tarifa_noche', 'public.pms_ingreso(id,total_noches,tarifa_noche,adultos_extra*adulto_extra_monto,o_ent,o_sal)');
    execute n;
  end if;
  -- Total escrito a mano: se compara con el total de la estadía, no con noches × tarifa.
  f := pg_get_functiondef('public.editar_reserva_completa(uuid,text,text,text,text,text,text,text,text,date,date,uuid,text,text,integer,integer,integer,integer,text,text,integer,boolean,text,integer,integer,integer)'::regprocedure);
  if position('reserva_estadia' in f) = 0 then
    n := regexp_replace(f, 'select \(v_sal-v_ent\) \* coalesce\(\s*\(select tarifa_noche from reservas where id=r\.id\),\s*r\.tarifa_noche\s*\)',
      'select (select public.reserva_estadia(x.total_noches,x.tarifa_noche,v_sal-v_ent,x.adultos_extra,x.adulto_extra_monto) from reservas x where x.id=r.id)');
    if n = f then raise exception 'editar_reserva_completa cambió: revisar antes de aplicar'; end if; execute n;
  end if;
end $$;

-- Las pantallas abiertas se enteran cuando se activan o cambian los precios.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') and not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'precios_edificio') then
    alter publication supabase_realtime add table public.precios_edificio;
  end if;
end $$;

-- 12. Quién puede llamar cada función -------------------------------------------------------------
do $$
declare f text;
begin
  foreach f in array array['pms_ocupacion(uuid,date,uuid)','pms_ocupacion_habitual(uuid,integer)','pms_demanda(uuid,date,uuid)','pms_precio_noche(uuid,date,uuid,boolean)',
    'pms_fijar_noches(uuid,jsonb,text,text)','pms_precio_reserva_nueva(uuid,jsonb)','pms_reserva_precio()','pms_reserva_para_precio(uuid)','pms_recalcular_demanda_normal()','pms_foto_ocupacion()','pms_marcar_actualizado()'] loop
    execute 'revoke all on function public.'||f||' from public, anon, authenticated';
  end loop;
  foreach f in array array['consultar_precio(date,date,integer,uuid,uuid,uuid)','probar_precio(date,uuid)','cambiar_tarifa_noches(uuid,jsonb,text)','autorizar_precio_anterior(uuid,date,date,text)','agregar_persona_extra(uuid,integer,text)',
    'reserva_estadia(integer,integer,integer,integer,integer)','pms_cargo_noches(uuid,integer)','pms_ingreso(uuid,integer,integer,integer,date,date)'] loop
    execute 'revoke all on function public.'||f||' from public, anon'; execute 'grant execute on function public.'||f||' to authenticated, service_role';
  end loop;
end $$;
notify pgrst, 'reload schema';
