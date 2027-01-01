-- Huéspedes repetidos: avisar antes de crear otra ficha, buscar por teléfono y sin acentos,
-- y recordar qué fichas con el mismo nombre son personas distintas.
begin;

create or replace function public.pms_clave_nombre(p text) returns text
language sql immutable parallel safe
set search_path to 'pg_catalog', 'pg_temp'
as $f$
  select trim(regexp_replace(
    translate(lower(coalesce(p, '')), 'áàâäãåéèêëíìîïóòôöõúùûüñçý', 'aaaaaaeeeeiiiiooooouuuuncy'),
    '[^a-z0-9]+', ' ', 'g'));
$f$;

-- Últimos 8 dígitos: el mismo número escrito con o sin código de país coincide.
create or replace function public.pms_clave_telefono(p text) returns text
language sql immutable parallel safe
set search_path to 'pg_catalog', 'pg_temp'
as $f$
  select case when length(d) >= 8 then right(d, 8) end
  from (select regexp_replace(coalesce(p, ''), '\D', '', 'g') d) x;
$f$;

-- Sin claves foráneas a huespedes a propósito: combinar_huespedes reescribe todas las que encuentra
-- y aquí podría dejar una ficha comparada consigo misma.
create table if not exists public.huespedes_distintos (
  huesped_id uuid not null,
  parecido_id uuid not null,
  motivo text not null check (length(trim(motivo)) between 1 and 500),
  creado_por uuid default auth.uid() references public.perfiles(id),
  creado_en timestamptz not null default now(),
  primary key (huesped_id, parecido_id),
  check (huesped_id <> parecido_id)
);
comment on table public.huespedes_distintos is 'Fichas parecidas que el personal declaró de personas distintas, con el motivo';
alter table public.huespedes_distintos enable row level security;
revoke all on public.huespedes_distintos from public, anon, authenticated;
grant select on public.huespedes_distintos to authenticated;
drop policy if exists huespedes_distintos_lectura on public.huespedes_distintos;
create policy huespedes_distintos_lectura on public.huespedes_distintos for select to authenticated
  using (public.pms_rol() in ('administracion', 'gerencia', 'sysadmin'));

-- Coincidencias exactas de nombre, teléfono o documento en todos los edificios.
-- De una ficha que la persona no puede ver solo salen el nombre y los 4 últimos dígitos del teléfono.
create or replace function public.buscar_huespedes_parecidos(p_nombre text, p_telefono text default null, p_documento text default null)
returns table(id uuid, nombre_completo text, telefono text, visible boolean,
  mismo_nombre boolean, mismo_telefono boolean, mismo_documento boolean,
  en_lista_negra boolean, ultima_unidad text, ultima_entrada date)
language plpgsql stable security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
declare
  v_nom text := public.pms_clave_nombre(p_nombre);
  v_tel text := public.pms_clave_telefono(p_telefono);
  v_doc text := regexp_replace(upper(coalesce(p_documento, '')), '[^0-9A-Z]', '', 'g');
begin
  if auth.uid() is null or coalesce(public.pms_rol(), '') not in ('recepcion', 'administracion', 'gerencia', 'sysadmin') then
    raise exception 'No tienes permiso para buscar huéspedes';
  end if;
  return query
  with c as (
    select h.id, h.nombre_completo, h.telefono, h.numero_documento,
      public.pms_huesped_visible(h.id, h.creado_por) ve,
      (v_nom <> '' and public.pms_clave_nombre(h.nombre_completo) = v_nom) n,
      coalesce(public.pms_clave_telefono(h.telefono) = v_tel, false) t,
      (v_doc <> '' and h.documento_normalizado = v_doc) d
    from public.huespedes h
    where (v_nom <> '' and public.pms_clave_nombre(h.nombre_completo) = v_nom)
       or (v_tel is not null and public.pms_clave_telefono(h.telefono) = v_tel)
       or (v_doc <> '' and h.documento_normalizado = v_doc)
  )
  select c.id, c.nombre_completo,
    case when c.ve then c.telefono
         when public.pms_clave_telefono(c.telefono) is not null then '…' || right(public.pms_clave_telefono(c.telefono), 4) end,
    c.ve, c.n, c.t, c.d,
    exists (select 1 from public.revisar_lista_negra(c.numero_documento, c.nombre_completo)),
    u.nom, u.ent
  from c
  left join lateral (
    select e.nombre || ' ' || un.codigo nom, r.fecha_entrada ent
    from public.reservas r join public.unidades un on un.id = r.unidad_id join public.edificios e on e.id = un.edificio_id
    where r.huesped_id = c.id and r.estado not in ('cancelada', 'no_show') and public.puede_ver_edificio(un.edificio_id)
    order by r.fecha_entrada desc limit 1
  ) u on c.ve
  order by c.d desc, (c.n and c.t) desc, c.n desc, c.ve desc, u.ent desc nulls last, c.id
  limit 5;
end $f$;

create or replace function public.pms_huesped_existe(p_id uuid) returns boolean
language sql stable security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
  select public.pms_rol() in ('recepcion', 'administracion', 'gerencia', 'sysadmin')
     and exists (select 1 from public.huespedes where id = p_id);
$f$;

-- «Es otra persona»: queda quién lo dijo, cuándo y por qué.
create or replace function public.registrar_huesped_distinto(p_huesped uuid, p_parecidos uuid[], p_motivo text) returns void
language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
begin
  if auth.uid() is null or coalesce(public.pms_rol(), '') not in ('recepcion', 'administracion', 'gerencia', 'sysadmin') then
    raise exception 'Sesión o rol no autorizado';
  end if;
  if nullif(trim(p_motivo), '') is null then raise exception 'Escribe por qué es otra persona'; end if;
  if not exists (select 1 from public.huespedes h where h.id = p_huesped and public.pms_huesped_visible(h.id, h.creado_por)) then
    raise exception 'No se encontró el huésped';
  end if;
  insert into public.huespedes_distintos(huesped_id, parecido_id, motivo)
  select p_huesped, h.id, left(trim(p_motivo), 500)
  from public.huespedes h where h.id = any(p_parecidos) and h.id <> p_huesped
  on conflict do nothing;
end $f$;

-- Buscador de la reserva: cada palabra en cualquier orden, sin acentos, y también por teléfono.
create or replace function public.buscar_huespedes_reserva(p_query text, p_documento text default null, p_limite integer default 6)
returns table(id uuid, uid_huesped text, nombre_completo text, tipo_documento text, numero_documento text, telefono text, correo text, nacionalidad text, ciudad_origen text)
language plpgsql stable security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
declare
  v_pal text[] := string_to_array(nullif(public.pms_clave_nombre(p_query), ''), ' ');
  v_doc text := regexp_replace(upper(trim(coalesce(p_documento, ''))), '[^0-9A-Z]', '', 'g');
  v_tel text := case when coalesce(p_query, '') ~ '^[0-9+() .-]+$' then regexp_replace(p_query, '\D', '', 'g') else '' end;
begin
  if auth.uid() is null then raise exception 'Debes iniciar sesión para buscar huéspedes'; end if;
  if coalesce(public.pms_rol(), '') not in ('recepcion', 'administracion', 'gerencia', 'sysadmin', 'system_admin', 'systemadmin') then
    raise exception 'No tienes permiso para buscar huéspedes';
  end if;
  if char_length(trim(coalesce(p_query, ''))) < 2 then return; end if;
  return query
  with candidatos as materialized (
    select h.* from public.huespedes h
    where (v_pal is not null and not exists (
             select 1 from unnest(v_pal) w where strpos(public.pms_clave_nombre(h.nombre_completo), w) = 0))
       or (length(v_doc) >= 4 and strpos(h.documento_normalizado, v_doc) > 0)
       or (length(v_tel) >= 4 and strpos(regexp_replace(coalesce(h.telefono, ''), '\D', '', 'g'), v_tel) > 0)
       or (length(v_tel) >= 8 and public.pms_clave_telefono(h.telefono) = right(v_tel, 8))
  )
  select c.id, c.uid_huesped, c.nombre_completo, c.tipo_documento, c.numero_documento, c.telefono, c.correo, c.nacionalidad, c.ciudad_origen
  from candidatos c
  where public.pms_huesped_visible(c.id, c.creado_por)
  order by c.nombre_completo, c.id
  limit greatest(1, least(coalesce(p_limite, 6), 20));
end $f$;

-- Reservas activas del huésped que se cruzan con esas fechas. De otro edificio solo se sabe que existe.
create or replace function public.reservas_cruzadas_huesped(p_huesped uuid, p_entrada date, p_salida date)
returns table(id uuid, nombre text, unidad text, entrada date, salida date, estado text)
language plpgsql stable security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $f$
begin
  if auth.uid() is null or coalesce(public.pms_rol(), '') not in ('recepcion', 'administracion', 'gerencia', 'sysadmin') then
    raise exception 'Sesión o rol no autorizado';
  end if;
  return query
  select case when v.ve then r.id end, h.nombre_completo, case when v.ve then e.nombre || ' ' || u.codigo end,
    case when v.ve then r.fecha_entrada end, case when v.ve then r.fecha_salida end, case when v.ve then r.estado::text end
  from public.reservas r join public.huespedes h on h.id = r.huesped_id
  join public.unidades u on u.id = r.unidad_id join public.edificios e on e.id = u.edificio_id
  cross join lateral (select public.puede_ver_edificio(u.edificio_id) ve) v
  where r.huesped_id = p_huesped and r.estado in ('tentativa', 'confirmada', 'en_casa')
    and r.fecha_entrada < p_salida and r.fecha_salida > p_entrada
  order by v.ve desc, r.fecha_entrada, r.id limit 10;
end $f$;

-- Reserva grupal: única diferencia con la versión anterior, aceptar una ficha de otro edificio.
CREATE OR REPLACE FUNCTION public.crear_reserva_grupal_completa(p_nombre_grupo text, p_reservas jsonb, p_pago jsonb DEFAULT NULL::jsonb, p_observaciones_grupo text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
DECLARE
  v_grupo uuid; v_item jsonb; v_guest jsonb; v_reserva jsonb;
  v_huesped uuid; v_shared_huesped uuid; v_reserva_id uuid; v_pago_id uuid; v_pago_fila uuid;
  v_metodo metodo_pago; v_moneda char(3); v_tipo_cambio numeric;
  v_monto_original numeric; v_total_asignado integer := 0; v_total_pago integer := 0;
  v_fechas date[]; v_ids jsonb := '[]'::jsonb; v_idx integer := 0;
  v_alloc integer; v_perm_sobrecupo boolean;
BEGIN
  IF auth.uid() IS NULL OR COALESCE(public.pms_rol(), '') NOT IN ('recepcion','administracion','gerencia','sysadmin') THEN RAISE EXCEPTION 'Sesión o rol no autorizado para crear grupos'; END IF;
  IF jsonb_typeof(p_reservas) <> 'array' OR jsonb_array_length(p_reservas) < 2 OR jsonb_array_length(p_reservas) > 20 THEN
    RAISE EXCEPTION 'El grupo debe contener entre 2 y 20 reservas';
  END IF;

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_reservas) LOOP
    v_reserva := v_item->'reserva';
    IF NULLIF(v_reserva->>'unidad_id','') IS NULL OR NULLIF(v_reserva->>'fecha_entrada','') IS NULL
       OR NULLIF(v_reserva->>'fecha_salida','') IS NULL
       OR (v_reserva->>'fecha_salida')::date <= (v_reserva->>'fecha_entrada')::date THEN
      RAISE EXCEPTION 'Una reserva del grupo tiene unidad o fechas inválidas';
    END IF;
    IF NULLIF(v_item->'huesped'->>'nombre_completo','') IS NULL THEN RAISE EXCEPTION 'Cada reserva debe tener un huésped principal'; END IF;
    IF NOT EXISTS (SELECT 1 FROM public.unidades u WHERE u.id=(v_reserva->>'unidad_id')::uuid AND public.puede_ver_edificio(u.edificio_id)) THEN RAISE EXCEPTION 'No tienes acceso a una unidad del grupo'; END IF;
    IF jsonb_typeof(COALESCE(v_item->'plan','[]'::jsonb))='array' AND EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(v_item->'plan','[]'::jsonb)) pl(value) JOIN public.reservas r0 ON r0.id=(pl.value->>'reserva_id')::uuid JOIN public.unidades u0 ON u0.id=r0.unidad_id LEFT JOIN public.unidades u1 ON u1.id=(pl.value->>'unidad_destino')::uuid WHERE NOT public.puede_ver_edificio(u0.edificio_id) OR u1.id IS NULL OR NOT public.puede_ver_edificio(u1.edificio_id)) THEN RAISE EXCEPTION 'No tienes acceso a una reacomodación del grupo'; END IF;
    IF COALESCE((v_reserva->>'usa_estacionamiento')::boolean,false)
       AND (NULLIF(v_reserva->>'modelo_vehiculo','') IS NULL OR NULLIF(v_reserva->>'patente_vehiculo','') IS NULL) THEN
      RAISE EXCEPTION 'Falta modelo o patente del vehículo en una reserva con estacionamiento';
    END IF;
    IF COALESCE(jsonb_array_length(COALESCE(v_item->'plan','[]'::jsonb)),0)=0 AND EXISTS (
      SELECT 1 FROM public.reservas r WHERE r.unidad_id=(v_reserva->>'unidad_id')::uuid
        AND r.estado NOT IN ('cancelada','no_show')
        AND r.fecha_entrada < (v_reserva->>'fecha_salida')::date
        AND r.fecha_salida > (v_reserva->>'fecha_entrada')::date
    ) THEN RAISE EXCEPTION 'Una unidad seleccionada está ocupada. No se guardó ninguna reserva del grupo.'; END IF;
  END LOOP;

  IF EXISTS (
    SELECT 1
    FROM jsonb_array_elements(p_reservas) WITH ORDINALITY a(value,ord)
    JOIN jsonb_array_elements(p_reservas) WITH ORDINALITY b(value,ord) ON b.ord>a.ord
    WHERE a.value->'reserva'->>'unidad_id'=b.value->'reserva'->>'unidad_id'
      AND (a.value->'reserva'->>'fecha_entrada')::date < (b.value->'reserva'->>'fecha_salida')::date
      AND (a.value->'reserva'->>'fecha_salida')::date > (b.value->'reserva'->>'fecha_entrada')::date
  ) THEN RAISE EXCEPTION 'Dos reservas del grupo se superponen en la misma unidad. No se guardó el grupo.'; END IF;

  IF p_pago IS NOT NULL AND COALESCE((p_pago->>'monto_clp')::integer,0)>0 THEN
    v_total_pago := (p_pago->>'monto_clp')::integer;
    SELECT COALESCE(sum((value->>'pago_asignado_clp')::integer),0) INTO v_total_asignado FROM jsonb_array_elements(p_reservas);
    IF v_total_asignado <> v_total_pago THEN RAISE EXCEPTION 'La distribución del pago suma % CLP, pero el pago total es % CLP',v_total_asignado,v_total_pago; END IF;
    v_metodo := (p_pago->>'metodo')::metodo_pago;
    v_moneda := COALESCE(NULLIF(p_pago->>'moneda',''),'CLP')::char(3);
    v_tipo_cambio := NULLIF(p_pago->>'tipo_cambio','')::numeric;
    v_monto_original := (p_pago->>'monto_original')::numeric;
    IF v_moneda='USD' AND (v_tipo_cambio IS NULL OR v_tipo_cambio<=0) THEN RAISE EXCEPTION 'Indica un tipo de cambio válido para pagos en USD'; END IF;
    IF v_monto_original<=0 THEN RAISE EXCEPTION 'El monto del pago debe ser mayor que cero'; END IF;
  END IF;

  INSERT INTO public.reserva_grupos(nombre,observaciones,creado_por)
  VALUES(COALESCE(NULLIF(p_nombre_grupo,''),'Reserva grupal'),NULLIF(p_observaciones_grupo,''),auth.uid()) RETURNING id INTO v_grupo;
  IF v_total_pago>0 THEN
    INSERT INTO public.pagos_compartidos(grupo_id,metodo,moneda,monto_original,tipo_cambio,monto_clp,id_transaccion,referencia,creado_por)
    VALUES(v_grupo,v_metodo::text,v_moneda,v_monto_original,v_tipo_cambio,v_total_pago,NULLIF(p_pago->>'id_transaccion',''),NULLIF(p_pago->>'referencia',''),auth.uid())
    RETURNING id INTO v_pago_id;
  END IF;

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_reservas) LOOP
    v_idx:=v_idx+1; v_guest:=v_item->'huesped'; v_huesped:=NULLIF(v_item->>'huesped_id','')::uuid;
    IF COALESCE((v_item->>'huesped_compartido')::boolean,false) THEN
      IF v_shared_huesped IS NULL THEN
        v_shared_huesped:=v_huesped;
        IF v_shared_huesped IS NULL THEN
          INSERT INTO public.huespedes(nombre_completo,tipo_documento,numero_documento,telefono,correo,nacionalidad,ciudad_origen)
          VALUES(v_guest->>'nombre_completo',NULLIF(v_guest->>'tipo_documento',''),NULLIF(v_guest->>'numero_documento',''),NULLIF(v_guest->>'telefono',''),NULLIF(v_guest->>'correo',''),NULLIF(v_guest->>'nacionalidad',''),NULLIF(v_guest->>'ciudad_origen',''))
          RETURNING id INTO v_shared_huesped;
        END IF;
      END IF;
      v_huesped:=v_shared_huesped;
    ELSE
      IF v_huesped IS NULL THEN
        INSERT INTO public.huespedes(nombre_completo,tipo_documento,numero_documento,telefono,correo,nacionalidad,ciudad_origen)
        VALUES(v_guest->>'nombre_completo',NULLIF(v_guest->>'tipo_documento',''),NULLIF(v_guest->>'numero_documento',''),NULLIF(v_guest->>'telefono',''),NULLIF(v_guest->>'correo',''),NULLIF(v_guest->>'nacionalidad',''),NULLIF(v_guest->>'ciudad_origen',''))
        RETURNING id INTO v_huesped;
      ELSE
        UPDATE public.huespedes SET nombre_completo=v_guest->>'nombre_completo',tipo_documento=NULLIF(v_guest->>'tipo_documento',''),
          numero_documento=NULLIF(v_guest->>'numero_documento',''),telefono=NULLIF(v_guest->>'telefono',''),correo=NULLIF(v_guest->>'correo',''),
          nacionalidad=NULLIF(v_guest->>'nacionalidad',''),ciudad_origen=NULLIF(v_guest->>'ciudad_origen','') WHERE id=v_huesped;
        -- El huésped puede existir en un edificio que esta persona no ve: se usa sin tocar su ficha.
        IF NOT FOUND AND NOT public.pms_huesped_existe(v_huesped) THEN RAISE EXCEPTION 'No se encontró el huésped seleccionado en la reserva %',v_idx; END IF;
      END IF;
    END IF;
    v_reserva:=(v_item->'reserva')||jsonb_build_object('huesped_id',v_huesped);
    v_reserva_id:=public.crear_reserva_con_reacomodacion(v_reserva,COALESCE(v_item->'plan','[]'::jsonb),0,COALESCE((v_reserva->>'otro_total')::integer,0));
    UPDATE public.reservas SET observaciones=NULLIF(v_reserva->>'observaciones',''),
      huesped_nombre_copia=v_guest->>'nombre_completo',huesped_documento_copia=NULLIF(v_guest->>'numero_documento',''),
      huesped_telefono_copia=NULLIF(v_guest->>'telefono',''),
      hora_llegada_aprox=NULLIF(v_reserva->>'hora_llegada_aprox','')::time,
      hora_salida_aprox=NULLIF(v_reserva->>'hora_salida_aprox','')::time
      WHERE id=v_reserva_id;
    IF COALESCE((v_reserva->>'usa_estacionamiento')::boolean,false) THEN
      SELECT array_agg(x::date) INTO v_fechas FROM jsonb_array_elements_text(COALESCE(v_item->'parking_fechas','[]'::jsonb)) x;
      IF COALESCE(cardinality(v_fechas),0)<1 THEN RAISE EXCEPTION 'Selecciona las fechas de estacionamiento de la reserva %',v_idx; END IF;
      v_perm_sobrecupo:=COALESCE((v_item->>'permitir_sobrecupo')::boolean,false);
      PERFORM * FROM public.guardar_fechas_estacionamiento(v_fechas,v_reserva_id,v_perm_sobrecupo);
    END IF;
    INSERT INTO public.reserva_grupo_miembros(grupo_id,reserva_id,orden) VALUES(v_grupo,v_reserva_id,v_idx);
    v_ids:=v_ids||jsonb_build_array(jsonb_build_object('reserva_id',v_reserva_id,'orden',v_idx));
    v_alloc:=COALESCE((v_item->>'pago_asignado_clp')::integer,0);
    IF v_pago_id IS NOT NULL AND v_alloc>0 THEN
      INSERT INTO public.pagos(reserva_id,metodo,moneda,monto_original,tipo_cambio,monto_clp,referencia,anticipado,motivo,id_transaccion,creado_por)
      VALUES(v_reserva_id,v_metodo,v_moneda,CASE WHEN v_moneda='USD' THEN round(v_alloc/v_tipo_cambio,2) ELSE v_alloc END,
        v_tipo_cambio,v_alloc,NULLIF(p_pago->>'referencia',''),false,'estadia',NULLIF(p_pago->>'id_transaccion',''),auth.uid()) RETURNING id INTO v_pago_fila;
      INSERT INTO public.pagos_compartidos_distribucion(pago_compartido_id,reserva_id,pago_id,motivo,monto_clp)
      VALUES(v_pago_id,v_reserva_id,v_pago_fila,'estadia',v_alloc);
    END IF;
  END LOOP;
  RETURN jsonb_build_object('grupo_id',v_grupo,'reservas',v_ids,'pago_compartido_id',v_pago_id);
END;
$function$;

revoke all on function public.pms_clave_nombre(text), public.pms_clave_telefono(text) from public, anon;
grant execute on function public.pms_clave_nombre(text), public.pms_clave_telefono(text) to authenticated;
revoke all on function public.buscar_huespedes_parecidos(text, text, text), public.pms_huesped_existe(uuid),
  public.reservas_cruzadas_huesped(uuid, date, date),
  public.registrar_huesped_distinto(uuid, uuid[], text), public.buscar_huespedes_reserva(text, text, integer) from public, anon;
grant execute on function public.buscar_huespedes_parecidos(text, text, text), public.pms_huesped_existe(uuid),
  public.reservas_cruzadas_huesped(uuid, date, date),
  public.registrar_huesped_distinto(uuid, uuid[], text), public.buscar_huespedes_reserva(text, text, integer) to authenticated, service_role;

commit;
notify pgrst, 'reload schema';
