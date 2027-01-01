-- PMS v3.19.0 · Recepción sin trabas.
-- 1) Dos reservas no pueden quedar «en casa» en la misma unidad.
-- 2) Recepción puede crear grupos (quien crea el grupo puede verlo) y el pago inicial queda ligado al grupo.
-- 3) Tabla de cargos de grupo, que el PMS usaba y nunca se creó.
-- 4) Limpieza ve también las llegadas tentativas, marcadas «por confirmar».
-- 5) Al borrar un pago o cargo se guarda el motivo en auditoría.
begin;

create or replace function public.pms_bloquear_unidad_en_casa() returns trigger
language plpgsql security definer set search_path to 'pg_catalog','public','pg_temp' as $f$
declare v_nombre text; v_codigo text;
begin
  if new.estado='en_casa' and (tg_op='INSERT' or old.estado is distinct from 'en_casa' or old.unidad_id is distinct from new.unidad_id) then
    perform 1 from public.unidades where id=new.unidad_id for update;
    select coalesce(r.huesped_nombre_copia,'otro huésped'),u.codigo into v_nombre,v_codigo
      from public.reservas r join public.unidades u on u.id=r.unidad_id
     where r.unidad_id=new.unidad_id and r.id<>new.id and r.estado='en_casa' limit 1;
    if found then
      raise exception 'La unidad % sigue ocupada por %. Haz primero su check-out.',v_codigo,v_nombre using hint='UNIDAD_OCUPADA';
    end if;
  end if;
  return new;
end $f$;
drop trigger if exists trg_pms_bloquear_unidad_en_casa on public.reservas;
create trigger trg_pms_bloquear_unidad_en_casa before insert or update of estado,unidad_id on public.reservas
  for each row execute function public.pms_bloquear_unidad_en_casa();

drop policy if exists "PMS ver grupos propios" on public.reserva_grupos;
create policy "PMS ver grupos propios" on public.reserva_grupos for select to authenticated
  using (creado_por=auth.uid() and public.pms_rol() in ('recepcion','administracion','gerencia','sysadmin'));

do $mig$
declare v_def text; v_antes text;
begin
  -- El pago se inserta con su grupo y con id propio: así no depende de poder releerlo antes de tener reservas.
  v_def := pg_get_functiondef('public.crear_reserva_grupal_completa'::regproc);
  v_antes := v_def;
  v_def := replace(v_def,'INSERT INTO public.pagos_compartidos(metodo,','INSERT INTO public.pagos_compartidos(grupo_id,metodo,');
  v_def := replace(v_def,'VALUES(v_metodo::text,v_moneda,v_monto_original','VALUES(v_grupo,v_metodo::text,v_moneda,v_monto_original');
  if v_def = v_antes then raise exception 'No se encontró el pago del grupo'; end if;
  execute v_def;
end $mig$;

create table if not exists public.cargos_grupales(
  id uuid primary key default gen_random_uuid(),
  grupo_id uuid not null references public.reserva_grupos(id) on delete cascade,
  tipo public.tipo_cargo not null,
  descripcion text,
  cantidad_por_reserva numeric not null check (cantidad_por_reserva>0),
  monto_unitario integer not null check (monto_unitario<>0),
  cantidad_reservas integer not null check (cantidad_reservas>0),
  total integer not null,
  reservas_ids uuid[] not null,
  creado_por uuid default auth.uid(),
  creado_en timestamptz not null default now()
);
create index if not exists cargos_grupales_grupo on public.cargos_grupales(grupo_id);
alter table public.cargos add column if not exists cargo_grupal_id uuid references public.cargos_grupales(id) on delete cascade;
create index if not exists cargos_cargo_grupal on public.cargos(cargo_grupal_id) where cargo_grupal_id is not null;
alter table public.cargos_grupales enable row level security;
revoke all on public.cargos_grupales from anon;
grant select,insert,delete on public.cargos_grupales to authenticated;
drop policy if exists "PMS ver cargos de grupo" on public.cargos_grupales;
create policy "PMS ver cargos de grupo" on public.cargos_grupales for select to authenticated using (public.pms_puede_ver_grupo(grupo_id));
drop policy if exists "PMS crear cargos de grupo" on public.cargos_grupales;
create policy "PMS crear cargos de grupo" on public.cargos_grupales for insert to authenticated
  with check (public.pms_rol() in ('administracion','gerencia','sysadmin') and public.pms_puede_ver_grupo(grupo_id));
drop policy if exists "PMS borrar cargos de grupo" on public.cargos_grupales;
create policy "PMS borrar cargos de grupo" on public.cargos_grupales for delete to authenticated
  using (public.pms_rol() in ('administracion','gerencia','sysadmin') and public.pms_puede_ver_grupo(grupo_id));
drop trigger if exists auditar_cargos_grupales on public.cargos_grupales;
create trigger auditar_cargos_grupales after insert or update or delete on public.cargos_grupales
  for each row execute function public.registrar_auditoria();

do $mig$
declare v_def text; v_antes text;
begin
  v_def := pg_get_functiondef('public.tablero_limpieza(uuid)'::regprocedure);
  v_antes := v_def;
  v_def := replace(v_def,'adultos integer, menores integer)','adultos integer, menores integer, llegada_por_confirmar boolean)');
  if v_def = v_antes then raise exception 'No se encontró la firma del tablero'; end if;
  v_antes := v_def;
  v_def := replace(v_def,E'    s.adultos,\n    s.menores\n',E'    s.adultos,\n    s.menores,\n    coalesce(i.estado=''tentativa'',false)\n');
  if v_def = v_antes then raise exception 'No se encontraron las columnas del tablero'; end if;
  v_antes := v_def;
  v_def := replace(v_def,'SELECT r.unidad_id, r.hora_llegada_aprox','SELECT r.unidad_id, r.hora_llegada_aprox, r.estado');
  v_def := replace(v_def,'r.estado IN (''confirmada'', ''en_casa'')','r.estado IN (''tentativa'', ''confirmada'', ''en_casa'')');
  if v_def = v_antes then raise exception 'No se encontró la llegada del tablero'; end if;
  drop function public.tablero_limpieza(uuid);
  execute v_def;
  revoke all on function public.tablero_limpieza(uuid) from public, anon;
  grant execute on function public.tablero_limpieza(uuid) to authenticated, service_role;

  v_def := pg_get_functiondef('public.eliminar_dato_financiero(text,uuid,uuid)'::regprocedure);
  v_antes := v_def;
  v_def := replace(v_def,'p_reserva_id uuid)','p_reserva_id uuid, p_motivo text DEFAULT NULL::text)');
  if v_def = v_antes then raise exception 'No se encontró la firma de eliminar_dato_financiero'; end if;
  v_antes := v_def;
  v_def := replace(v_def,'interno protegido''; END IF;','interno protegido''; END IF;
  IF NULLIF(trim(COALESCE(p_motivo,'''')),'''') IS NOT NULL THEN
    UPDATE public.auditoria SET datos_nuevos=jsonb_build_object(''motivo_eliminacion'',trim(p_motivo))
     WHERE registro_id=p_id AND accion=''DELETE'' AND usuario_id=v_actor AND fecha=now();
  END IF;');
  if v_def = v_antes then raise exception 'No se encontró el final de eliminar_dato_financiero'; end if;
  drop function public.eliminar_dato_financiero(text,uuid,uuid);
  execute v_def;
  revoke all on function public.eliminar_dato_financiero(text,uuid,uuid,text) from public, anon;
  grant execute on function public.eliminar_dato_financiero(text,uuid,uuid,text) to authenticated, service_role;
end $mig$;
notify pgrst,'reload schema';

commit;
