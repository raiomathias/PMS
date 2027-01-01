-- PMS v3.18.0 · No perder datos ni dinero.
-- 1) editar_reserva_completa: un campo que no se envía (null) se conserva. Antes borraba observaciones,
--    cupo, IVA y «otro precio». Protege también a las pestañas abiertas con la versión anterior.
-- 2) crear_reserva_con_reacomodacion: acepta el id del formulario; un reintento no crea otra reserva.
-- 3) tipos_unidad: no se aceptan tarifas nuevas en cero o negativas.
-- 4) reserva_ultimo_cambio: dice quién más modificó la reserva, para avisar antes de reemplazar.
begin;

do $mig$
declare v_def text; v_antes text;

begin
  v_def := pg_get_functiondef('public.editar_reserva_completa'::regproc);

  v_antes := v_def;
  v_def := replace(v_def,
    'update reservas set observaciones=p_observaciones where id=r.id;',
    'update reservas set observaciones=nullif(trim(p_observaciones),'''') where id=r.id and p_observaciones is not null;');
  if v_def = v_antes then raise exception 'No se encontró el bloque de observaciones'; end if;

  v_antes := v_def;
  v_def := replace(v_def,
    'cupo_estacionamiento=p_cupo_estacionamiento,',
    'cupo_estacionamiento=case when coalesce(p_usa_estacionamiento,usa_estacionamiento) then coalesce(p_cupo_estacionamiento,cupo_estacionamiento) end,');
  if v_def = v_antes then raise exception 'No se encontró el bloque de cupo'; end if;

  -- Acortar una estadía con estacionamiento todas las noches fallaba: las noches se ajustaban después de las fechas.
  v_antes := v_def;
  v_def := replace(v_def,
    'update reservas set unidad_id=v_unit,fecha_entrada=v_ent,fecha_salida=v_sal where id=r.id;',
    'update reservas set unidad_id=v_unit,fecha_entrada=v_ent,fecha_salida=v_sal,noches_estacionamiento=least(noches_estacionamiento,v_sal-v_ent) where id=r.id;');
  if v_def = v_antes then raise exception 'No se encontró el bloque de fechas'; end if;

  v_antes := v_def;
  v_def := replace(v_def,
    'if public.tiene_permiso_edicion(v_user,''price_iva'') then',
    'if p_iva_total is not null and public.tiene_permiso_edicion(v_user,''price_iva'') then');
  if v_def = v_antes then raise exception 'No se encontró el bloque de IVA'; end if;

  v_antes := v_def;
  v_def := replace(v_def,
    'if public.tiene_permiso_edicion(v_user,''price_other'') then',
    'if p_otro_precio is not null and public.tiene_permiso_edicion(v_user,''price_other'') then');
  if v_def = v_antes then raise exception 'No se encontró el bloque de otro precio'; end if;
  execute v_def;

  v_def := pg_get_functiondef('public.crear_reserva_con_reacomodacion'::regproc);
  v_antes := v_def;
  v_def := replace(v_def,
    ' IF p_plan IS NOT NULL AND jsonb_typeof(p_plan)=''array'' THEN',
    ' -- Reintento del mismo formulario: la reserva ya quedó guardada, se devuelve la misma.
 IF NULLIF(p_reserva->>''id'','''') IS NOT NULL THEN
  SELECT q.id INTO v_id FROM public.reservas q WHERE q.id=(p_reserva->>''id'')::uuid AND q.creado_por=auth.uid();
  IF FOUND THEN RETURN v_id; END IF;
 END IF;
 IF p_plan IS NOT NULL AND jsonb_typeof(p_plan)=''array'' THEN');
  if v_def = v_antes then raise exception 'No se encontró el inicio del plan'; end if;
  v_antes := v_def;
  v_def := replace(v_def, 'INSERT INTO reservas(
  huesped_id,', 'INSERT INTO reservas(
  id,huesped_id,');
  if v_def = v_antes then raise exception 'No se encontró el INSERT'; end if;
  v_antes := v_def;
  v_def := replace(v_def, 'VALUES(
  (p_reserva->>''huesped_id'')::uuid,', 'VALUES(
  COALESCE(NULLIF(p_reserva->>''id'','''')::uuid,gen_random_uuid()),(p_reserva->>''huesped_id'')::uuid,');
  if v_def = v_antes then raise exception 'No se encontraron los valores del INSERT'; end if;
  execute v_def;
end $mig$;

create or replace function public.pms_validar_tarifa_base() returns trigger
language plpgsql set search_path to 'pg_catalog','public','pg_temp' as $f$
begin
  -- Una categoría antigua con tarifa en cero puede seguir editándose mientras no se toque la tarifa.
  if coalesce(new.tarifa_base,0) <= 0 and (tg_op='INSERT' or new.tarifa_base is distinct from old.tarifa_base) then
    raise exception 'La tarifa por noche debe ser mayor que cero';
  end if;
  return new;
end $f$;
drop trigger if exists trg_pms_validar_tarifa_base on public.tipos_unidad;
create trigger trg_pms_validar_tarifa_base before insert or update of tarifa_base on public.tipos_unidad
  for each row execute function public.pms_validar_tarifa_base();

create or replace function public.reserva_ultimo_cambio(p_reserva_id uuid)
returns table(nombre text, fecha timestamptz)
language sql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
  select p.nombre_completo::text, a.fecha
  from public.reservas r
  join public.unidades u on u.id=r.unidad_id
  join public.auditoria a on a.registro_id in (r.id,r.huesped_id) and a.tabla in ('reservas','huespedes')
  join public.perfiles p on p.id=a.usuario_id
  where r.id=p_reserva_id and a.usuario_id is distinct from auth.uid()
    and public.pms_rol() in ('recepcion','administracion','gerencia','sysadmin') and public.puede_ver_edificio(u.edificio_id)
  order by a.fecha desc limit 1
$f$;
revoke all on function public.reserva_ultimo_cambio(uuid) from public, anon;
grant execute on function public.reserva_ultimo_cambio(uuid) to authenticated;

commit;
