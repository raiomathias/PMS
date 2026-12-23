-- v3.17.0 · Etapa 3: control diario.
-- Idempotente. No modifica reservas ni pagos existentes.
begin;

-- 1) Nadie puede dejar "en casa" una reserva antes de su fecha de entrada.
--    Va como trigger para cubrir todos los caminos: ficha, grupos y cambio manual.
create or replace function public.pms_bloquear_checkin_anticipado()
returns trigger language plpgsql set search_path to 'pg_catalog','public','pg_temp' as $$
begin
  if new.estado = 'en_casa'::public.estado_reserva
     and (tg_op = 'INSERT' or old.estado is distinct from new.estado)
     and new.fecha_entrada > (now() at time zone 'America/Santiago')::date then
    raise exception 'No se puede hacer check-in antes de la fecha de entrada (%). Si el huésped llegó antes, cambia primero las fechas de la reserva.',
      to_char(new.fecha_entrada,'DD/MM/YYYY');
  end if;
  return new;
end $$;
drop trigger if exists trg_pms_bloquear_checkin_anticipado on public.reservas;
create trigger trg_pms_bloquear_checkin_anticipado before insert or update of estado on public.reservas
  for each row execute function public.pms_bloquear_checkin_anticipado();

-- 2) Pagos que superan el saldo o se repiten: el motivo queda guardado en el pago.
alter table public.pagos add column if not exists motivo_aviso text;

create or replace function public.pms_aviso_pago(p_reserva_id uuid, p_metodo text, p_total integer, p_montos integer[])
returns text language plpgsql stable security invoker set search_path to 'pg_catalog','public','auth','pg_temp' as $$
declare v_falta bigint; v_exceso bigint; v_rep record; v_txt text := '';
begin
  select s.total_a_pagar - s.total_pagado into v_falta from public.saldo_reserva s where s.reserva_id = p_reserva_id;
  v_exceso := p_total - greatest(coalesce(v_falta,0),0);
  if v_exceso > 1 then
    v_txt := 'Este pago supera lo que falta pagar. Falta $' || replace(to_char(greatest(coalesce(v_falta,0),0),'FM999,999,999,990'),',','.')
          || ' y quedarían $' || replace(to_char(v_exceso,'FM999,999,999,990'),',','.') || ' de más.';
  end if;
  select p.monto_clp, to_char(p.pagado_en at time zone 'America/Santiago','HH24:MI') hora into v_rep
    from public.pagos p
   where p.reserva_id = p_reserva_id and p.metodo::text = p_metodo and p.monto_clp = any(p_montos)
     and (p.pagado_en at time zone 'America/Santiago')::date = (now() at time zone 'America/Santiago')::date
   order by p.pagado_en desc limit 1;
  if found then
    v_txt := trim(v_txt || ' Hoy a las ' || v_rep.hora || ' ya se registró un pago igual: $'
          || replace(to_char(v_rep.monto_clp,'FM999,999,999,990'),',','.') || ' con el mismo método.');
  end if;
  return nullif(v_txt,'');
end $$;
revoke all on function public.pms_aviso_pago(uuid,text,integer,integer[]) from public, anon;
grant execute on function public.pms_aviso_pago(uuid,text,integer,integer[]) to authenticated, service_role;

-- Se reemplazan (mismo comportamiento + motivo). La app anterior sigue funcionando: el parámetro nuevo es opcional.
drop function if exists public.registrar_pago_completo(uuid,text,text,numeric,numeric,integer,boolean,text,text,jsonb);
CREATE OR REPLACE FUNCTION public.registrar_pago_completo(p_reserva_id uuid, p_metodo text, p_moneda text, p_monto_original numeric, p_tipo_cambio numeric, p_monto_clp integer, p_anticipado boolean, p_motivo_principal text, p_id_transaccion text, p_motivos jsonb, p_aviso_motivo text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
AS $function$
DECLARE
  v_pago_id uuid;

  v_sum_original numeric := 0;
  v_sum_clp integer := 0;

  v_item jsonb;
  v_motivo text;
  v_orig numeric;
  v_clp integer;

  v_metodo_type regtype;
  v_aviso text;
BEGIN

  -- ==========================================================
  -- VALIDACIÓN DE SESIÓN
  -- ==========================================================

  IF auth.uid() IS NULL OR COALESCE(public.pms_rol(), '') NOT IN ('recepcion','administracion','gerencia','sysadmin') THEN
    RAISE EXCEPTION 'Sesión o rol no autorizado';
  END IF;


  -- ==========================================================
  -- VALIDACIÓN DE RESERVA
  -- ==========================================================

  IF NOT EXISTS (
    SELECT 1 FROM public.reservas r JOIN public.unidades u ON u.id = r.unidad_id
    WHERE r.id = p_reserva_id AND public.puede_ver_edificio(u.edificio_id)
  ) THEN
    RAISE EXCEPTION 'Reserva no disponible para este usuario';
  END IF;


  -- ==========================================================
  -- VALIDACIÓN DEL MONTO
  -- ==========================================================

  IF p_monto_original IS NULL
     OR p_monto_original <= 0
     OR p_monto_clp IS NULL
     OR p_monto_clp <= 0
  THEN
    RAISE EXCEPTION 'El monto del pago debe ser mayor que cero';
  END IF;


  -- ==========================================================
  -- VALIDACIÓN DEL MOTIVO PRINCIPAL
  -- ==========================================================

  IF p_motivo_principal NOT IN (
    'estadia',
    'estacionamiento',
    'horario_extra',
    'penalizacion',
    'consumos',
    'garantia',
    'otro'
  ) THEN
    RAISE EXCEPTION 'Motivo de pago no válido';
  END IF;


  -- ==========================================================
  -- VALIDACIÓN DEL ARRAY DE MOTIVOS
  -- ==========================================================

  IF p_motivos IS NULL
     OR jsonb_typeof(p_motivos) <> 'array'
     OR jsonb_array_length(p_motivos) = 0
  THEN
    RAISE EXCEPTION 'El pago debe tener al menos un motivo';
  END IF;


  -- ==========================================================
  -- VALIDAR Y SUMAR MOTIVOS
  -- ==========================================================

  FOR v_item IN
    SELECT value
    FROM jsonb_array_elements(p_motivos)
  LOOP

    v_motivo := v_item->>'motivo';

    v_orig :=
      (v_item->>'monto_original')::numeric;

    v_clp :=
      (v_item->>'monto_clp')::integer;


    IF v_motivo NOT IN (
      'estadia',
      'estacionamiento',
      'horario_extra',
      'penalizacion',
      'consumos',
      'garantia',
      'otro'
    ) THEN
      RAISE EXCEPTION
        'Motivo de pago no válido: %',
        v_motivo;
    END IF;


    IF v_orig IS NULL
       OR v_orig <= 0
       OR v_clp IS NULL
       OR v_clp <= 0
    THEN
      RAISE EXCEPTION
        'Todos los motivos deben tener un monto mayor que cero';
    END IF;


    v_sum_original :=
      v_sum_original + v_orig;

    v_sum_clp :=
      v_sum_clp + v_clp;

  END LOOP;


  -- ==========================================================
  -- LOS MOTIVOS DEBEN SUMAR EL PAGO
  -- ==========================================================

  IF abs(
    v_sum_original - p_monto_original
  ) > 0.005
  THEN
    RAISE EXCEPTION
      'Los motivos no coinciden con el monto total del pago';
  END IF;


  IF abs(
    v_sum_clp - p_monto_clp
  ) > 1
  THEN
    RAISE EXCEPTION
      'Los motivos en CLP no coinciden con el monto total del pago';
  END IF;


  -- ==========================================================
  -- PAGO QUE SUPERA EL SALDO O SE REPITE: EXIGE MOTIVO
  -- El bloqueo evita que un doble clic pase la revisión dos veces.
  -- ==========================================================

  PERFORM 1 FROM public.reservas WHERE id = p_reserva_id FOR UPDATE;
  v_aviso := public.pms_aviso_pago(p_reserva_id, p_metodo, p_monto_clp, ARRAY[p_monto_clp]);
  IF v_aviso IS NOT NULL AND length(trim(COALESCE(p_aviso_motivo,''))) < 3 THEN
    RAISE EXCEPTION '%', v_aviso USING HINT = 'AVISO_PAGO';
  END IF;


  -- ==========================================================
  -- OBTENER TIPO REAL DE LA COLUMNA metodo
  --
  -- No asumimos el nombre del ENUM existente.
  -- ==========================================================

  SELECT a.atttypid::regtype
  INTO v_metodo_type
  FROM pg_attribute a
  WHERE a.attrelid = 'public.pagos'::regclass
    AND a.attname = 'metodo'
    AND NOT a.attisdropped;


  IF v_metodo_type IS NULL THEN
    RAISE EXCEPTION
      'No se pudo determinar el tipo de método de pago';
  END IF;


  -- ==========================================================
  -- CREAR PAGO
  --
  -- SECURITY DEFINER permite que esta operación se realice
  -- de forma controlada sin exponer INSERT directo sobre
  -- pagos_motivos al cliente.
  -- ==========================================================

  EXECUTE format(
    '
    INSERT INTO public.pagos(
      reserva_id,
      metodo,
      moneda,
      monto_original,
      tipo_cambio,
      monto_clp,
      anticipado,
      motivo,
      id_transaccion,
      creado_por,
      motivo_aviso
    )
    VALUES (
      $1,
      $2::%s,
      $3::bpchar,
      $4,
      $5,
      $6,
      $7,
      $8,
      $9,
      $10,
      $11
    )
    RETURNING id
    ',
    v_metodo_type
  )
  USING
    p_reserva_id,
    p_metodo,
    p_moneda,
    p_monto_original,
    p_tipo_cambio,
    p_monto_clp,
    COALESCE(p_anticipado, false),
    p_motivo_principal,
    NULLIF(
      trim(p_id_transaccion),
      ''
    ),
    auth.uid(),
    CASE WHEN v_aviso IS NOT NULL THEN trim(p_aviso_motivo) END
  INTO v_pago_id;


  -- ==========================================================
  -- CREAR TODOS LOS MOTIVOS DEL PAGO
  -- ==========================================================

  FOR v_item IN
    SELECT value
    FROM jsonb_array_elements(p_motivos)
  LOOP

    INSERT INTO public.pagos_motivos(
      pago_id,
      motivo,
      monto_original,
      monto_clp
    )
    VALUES (
      v_pago_id,
      v_item->>'motivo',
      (v_item->>'monto_original')::numeric,
      (v_item->>'monto_clp')::integer
    );

  END LOOP;


  -- ==========================================================
  -- DEVOLVER ID DEL PAGO
  -- ==========================================================

  RETURN v_pago_id;

END;
$function$;
revoke all on function public.registrar_pago_completo from public, anon;
grant execute on function public.registrar_pago_completo to authenticated, service_role;

drop function if exists public.registrar_pago_compartido_grupo(uuid,text,character,numeric,numeric,text,text,jsonb);
CREATE OR REPLACE FUNCTION public.registrar_pago_compartido_grupo(p_grupo_id uuid, p_metodo text, p_moneda character, p_monto_original numeric, p_tipo_cambio numeric DEFAULT NULL::numeric, p_id_transaccion text DEFAULT NULL::text, p_referencia text DEFAULT NULL::text, p_distribucion jsonb DEFAULT '[]'::jsonb, p_aviso_motivo text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
DECLARE
  v_pago_id uuid; v_pago_fila uuid; v_metodo metodo_pago; v_moneda char(3);
  v_total integer; v_asignado integer; v_item jsonb; v_reserva uuid;
  v_monto integer; v_motivo text; v_cambio numeric; v_count integer := 0;
  v_aviso text; v_avisos text := ''; v_marcadas uuid[] := '{}'; v_grp record;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Debes iniciar sesión para registrar pagos grupales'; END IF;
  IF NOT EXISTS (SELECT 1 FROM public.reserva_grupos WHERE id = p_grupo_id) THEN RAISE EXCEPTION 'Grupo no encontrado'; END IF;
  IF jsonb_typeof(p_distribucion) <> 'array' OR jsonb_array_length(p_distribucion) < 1 THEN RAISE EXCEPTION 'Selecciona al menos un concepto para distribuir el pago'; END IF;
  IF p_monto_original IS NULL OR p_monto_original <= 0 THEN RAISE EXCEPTION 'El monto del pago debe ser mayor que cero'; END IF;
  v_moneda := COALESCE(NULLIF(trim(p_moneda::text), ''), 'CLP')::char(3);
  v_cambio := p_tipo_cambio;
  IF v_moneda NOT IN ('CLP','USD') THEN RAISE EXCEPTION 'Moneda no admitida'; END IF;
  IF v_moneda = 'USD' AND (v_cambio IS NULL OR v_cambio <= 0) THEN RAISE EXCEPTION 'Indica un tipo de cambio válido para pagos en USD'; END IF;
  v_total := CASE WHEN v_moneda = 'USD' THEN round(p_monto_original * v_cambio)::integer ELSE round(p_monto_original)::integer END;
  IF v_total <= 0 THEN RAISE EXCEPTION 'El monto convertido debe ser mayor que cero'; END IF;
  SELECT COALESCE(sum((value->>'monto_clp')::integer),0) INTO v_asignado FROM jsonb_array_elements(p_distribucion);
  IF v_asignado <> v_total THEN RAISE EXCEPTION 'La distribución suma % CLP, pero el pago equivale a % CLP', v_asignado, v_total; END IF;
  v_metodo := p_metodo::metodo_pago;
  -- Se revisa el total que recibe cada reserva; si alguna queda con exceso o pago repetido, exige motivo.
  FOR v_grp IN
    SELECT (value->>'reserva_id')::uuid AS rid, sum((value->>'monto_clp')::integer)::integer AS total,
           array_agg((value->>'monto_clp')::integer) AS montos
      FROM jsonb_array_elements(p_distribucion) WHERE NULLIF(value->>'reserva_id','') IS NOT NULL GROUP BY 1
  LOOP
    v_aviso := public.pms_aviso_pago(v_grp.rid, p_metodo, v_grp.total, v_grp.montos);
    IF v_aviso IS NOT NULL THEN
      v_marcadas := v_marcadas || v_grp.rid;
      v_avisos := v_avisos || COALESCE((SELECT uid_reserva || ': ' FROM public.reservas WHERE id = v_grp.rid),'') || v_aviso || E'\n';
    END IF;
  END LOOP;
  IF v_avisos <> '' AND length(trim(COALESCE(p_aviso_motivo,''))) < 3 THEN
    RAISE EXCEPTION '%', trim(v_avisos, E'\n') USING HINT = 'AVISO_PAGO';
  END IF;
  INSERT INTO public.pagos_compartidos(grupo_id,metodo,moneda,monto_original,tipo_cambio,monto_clp,id_transaccion,referencia,creado_por)
  VALUES(p_grupo_id,v_metodo::text,v_moneda,p_monto_original,CASE WHEN v_moneda='USD' THEN v_cambio ELSE NULL END,v_total,NULLIF(p_id_transaccion,''),NULLIF(p_referencia,''),auth.uid())
  RETURNING id INTO v_pago_id;
  FOR v_item IN SELECT value FROM jsonb_array_elements(p_distribucion) LOOP
    v_reserva := NULLIF(v_item->>'reserva_id','')::uuid;
    v_monto := COALESCE((v_item->>'monto_clp')::integer,0);
    v_motivo := COALESCE(NULLIF(v_item->>'motivo',''),'estadia');
    IF v_reserva IS NULL OR v_monto <= 0 THEN RAISE EXCEPTION 'Cada concepto debe incluir una reserva y un monto positivo'; END IF;
    IF v_motivo NOT IN ('estadia','estacionamiento','horario_extra','penalizacion','consumos','garantia','otro') THEN RAISE EXCEPTION 'Motivo de pago no válido: %', v_motivo; END IF;
    IF NOT EXISTS (SELECT 1 FROM public.reserva_grupo_miembros WHERE grupo_id=p_grupo_id AND reserva_id=v_reserva) THEN RAISE EXCEPTION 'La reserva % no pertenece al grupo seleccionado', v_reserva; END IF;
    INSERT INTO public.pagos(reserva_id,metodo,moneda,monto_original,tipo_cambio,monto_clp,referencia,anticipado,motivo,id_transaccion,creado_por,motivo_aviso)
    VALUES(v_reserva,v_metodo,v_moneda,CASE WHEN v_moneda='USD' THEN round(v_monto/v_cambio,2) ELSE v_monto END,CASE WHEN v_moneda='USD' THEN v_cambio ELSE NULL END,v_monto,NULLIF(p_referencia,''),false,v_motivo,NULLIF(p_id_transaccion,''),auth.uid(),CASE WHEN v_reserva = ANY(v_marcadas) THEN trim(p_aviso_motivo) END)
    RETURNING id INTO v_pago_fila;
    INSERT INTO public.pagos_compartidos_distribucion(pago_compartido_id,reserva_id,pago_id,motivo,monto_clp)
    VALUES(v_pago_id,v_reserva,v_pago_fila,v_motivo,v_monto);
    v_count := v_count + 1;
  END LOOP;
  RETURN jsonb_build_object('pago_compartido_id',v_pago_id,'monto_clp',v_total,'conceptos_distribuidos',v_count);
END;
$function$;
revoke all on function public.registrar_pago_compartido_grupo from public, anon;
grant execute on function public.registrar_pago_compartido_grupo to authenticated, service_role;

-- 3) Revisión de pagos excedidos.
create table if not exists public.pagos_excedidos_revision(
  id uuid primary key default gen_random_uuid(),
  reserva_id uuid not null references public.reservas(id) on delete cascade,
  exceso integer not null,
  motivo text not null,
  revisado_por uuid references public.perfiles(id) on delete set null,
  revisado_en timestamptz not null default now()
);
create index if not exists pagos_excedidos_revision_reserva_idx on public.pagos_excedidos_revision(reserva_id);
alter table public.pagos_excedidos_revision enable row level security;
revoke all on public.pagos_excedidos_revision from anon, authenticated;
drop trigger if exists auditar_pagos_excedidos_revision on public.pagos_excedidos_revision;
create trigger auditar_pagos_excedidos_revision after insert or update or delete on public.pagos_excedidos_revision
  for each row execute function public.registrar_auditoria();

create or replace function public.control_diario()
returns jsonb language plpgsql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $$
declare v_rol text := lower(trim(coalesce(public.pms_rol(),''))); v_ahora timestamp := now() at time zone 'America/Santiago'; v_sal jsonb; v_pag jsonb;
begin
  if auth.uid() is null or v_rol not in ('recepcion','administracion','gerencia','sysadmin','system_admin','systemadmin') then
    raise exception 'Tu perfil no puede ver el control diario';
  end if;
  -- Salida vencida: pasó la "Salida aprox." de la reserva o, si no tiene, las 13:00.
  select coalesce(jsonb_agg(to_jsonb(x) order by x.fecha_salida, x.edificio, x.unidad),'[]'::jsonb) into v_sal
    from (select r.id reserva_id, r.uid_reserva, coalesce(nullif(r.huesped_nombre_copia,''),h.nombre_completo) huesped,
                 coalesce(nullif(r.huesped_telefono_copia,''),h.telefono) telefono, r.canal::text canal,
                 r.fecha_entrada, r.fecha_salida, to_char(coalesce(r.hora_salida_aprox,time '13:00'),'HH24:MI') limite,
                 v_ahora::date - r.fecha_salida dias, u.edificio_id, e.nombre edificio, u.codigo unidad,
                 greatest(s.total_a_pagar - s.total_pagado,0) saldo
            from public.reservas r
            join public.unidades u on u.id=r.unidad_id join public.edificios e on e.id=u.edificio_id
            join public.saldo_reserva s on s.reserva_id=r.id
            left join public.huespedes h on h.id=r.huesped_id
           where r.estado='en_casa' and v_ahora >= r.fecha_salida + coalesce(r.hora_salida_aprox,time '13:00')
             and public.puede_ver_edificio(u.edificio_id)) x;
  -- Pagos por revisar: $20.000 o más sobre el total. Solo Administración o superior.
  if v_rol <> 'recepcion' then
    select coalesce(jsonb_agg(to_jsonb(x) order by x.exceso desc, x.fecha_entrada desc),'[]'::jsonb) into v_pag
      from (select r.id reserva_id, r.uid_reserva, coalesce(nullif(r.huesped_nombre_copia,''),h.nombre_completo) huesped,
                   r.canal::text canal, r.estado::text estado, r.fecha_entrada, r.fecha_salida, u.edificio_id, e.nombre edificio, u.codigo unidad,
                   s.total_a_pagar total, s.total_pagado pagado, s.total_pagado - s.total_a_pagar exceso,
                   exists(select 1 from public.pagos a join public.pagos b on b.reserva_id=a.reserva_id and b.id>a.id
                           and b.monto_clp=a.monto_clp and b.metodo=a.metodo and b.motivo is not distinct from a.motivo
                           and (b.pagado_en at time zone 'America/Santiago')::date=(a.pagado_en at time zone 'America/Santiago')::date
                          where a.reserva_id=r.id) repetido,
                   (select string_agg(distinct p.motivo_aviso,' · ') from public.pagos p where p.reserva_id=r.id and p.motivo_aviso is not null) motivo
              from public.reservas r
              join public.unidades u on u.id=r.unidad_id join public.edificios e on e.id=u.edificio_id
              join public.saldo_reserva s on s.reserva_id=r.id
              left join public.huespedes h on h.id=r.huesped_id
             where r.estado in ('tentativa','confirmada','en_casa','check_out')
               and s.total_pagado - s.total_a_pagar >= 20000
               and public.puede_ver_edificio(u.edificio_id)
               and not exists(select 1 from public.pagos_excedidos_revision v where v.reserva_id=r.id and v.exceso=s.total_pagado-s.total_a_pagar)) x;
  end if;
  return jsonb_build_object('salidas',v_sal,'pagos',v_pag);
end $$;
revoke all on function public.control_diario() from public, anon;
grant execute on function public.control_diario() to authenticated, service_role;

-- Marca revisado el exceso actual. Si el exceso cambia, la reserva vuelve a la lista.
create or replace function public.revisar_pago_excedido(p_reserva_id uuid, p_motivo text)
returns void language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $$
declare v_exceso integer;
begin
  if auth.uid() is null or lower(trim(coalesce(public.pms_rol(),''))) not in ('administracion','gerencia','sysadmin','system_admin','systemadmin') then
    raise exception 'Solo Administración, Gerencia y SysAdmin pueden revisar pagos';
  end if;
  if length(trim(coalesce(p_motivo,''))) < 3 then raise exception 'Escribe qué encontraste al revisar el pago'; end if;
  select s.total_pagado - s.total_a_pagar into v_exceso
    from public.reservas r join public.unidades u on u.id=r.unidad_id join public.saldo_reserva s on s.reserva_id=r.id
   where r.id=p_reserva_id and public.puede_ver_edificio(u.edificio_id);
  if not found then raise exception 'Reserva no encontrada o sin acceso al edificio'; end if;
  if v_exceso < 20000 then raise exception 'La reserva ya no tiene un exceso por revisar'; end if;
  insert into public.pagos_excedidos_revision(reserva_id,exceso,motivo,revisado_por) values(p_reserva_id,v_exceso,trim(p_motivo),auth.uid());
end $$;
revoke all on function public.revisar_pago_excedido(uuid,text) from public, anon;
grant execute on function public.revisar_pago_excedido(uuid,text) to authenticated, service_role;

notify pgrst, 'reload schema';
commit;
