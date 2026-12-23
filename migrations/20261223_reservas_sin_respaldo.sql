-- v3.16.0 · Etapa 2: garantías y reservas sin respaldo.
-- Idempotente. No modifica reservas ni pagos.
begin;

-- 1) La garantía se cumple con cualquier pago que cubra la primera noche,
--    no solo con los registrados con motivo "garantia".
create or replace view public.garantia_reserva with (security_invoker=true) as
select r.id as reserva_id, r.unidad_id, r.fecha_entrada, r.fecha_salida, r.estado,
       exists (select 1 from public.garantia_fechas g
                where g.unidad_id=r.unidad_id and g.fecha>=r.fecha_entrada and g.fecha<r.fecha_salida) as requiere,
       r.tarifa_noche as monto,
       coalesce((select sum(p.monto_clp) from public.pagos p where p.reserva_id=r.id),0::bigint)::integer as pagado,
       r.garantia_omitida as omitida,
       r.garantia_omitida_motivo as omitida_motivo,
       r.garantia_omitida_por_nombre as omitida_por_nombre,
       r.garantia_omitida_en as omitida_en
  from public.reservas r;

-- 2) Lista de reservas futuras sin respaldo. SECURITY INVOKER: se aplican las
--    políticas de cada usuario, así que cada uno ve solo sus edificios.
create or replace function public.reservas_sin_respaldo()
returns table(reserva_id uuid, uid_reserva text, huesped text, telefono text, canal text, estado text,
              fecha_entrada date, noches integer, edificio_id uuid, edificio text, unidad text,
              exigida boolean, monto integer, pagado integer, falta integer)
language plpgsql stable security invoker
set search_path to 'pg_catalog','public','auth','pg_temp'
as $$
begin
  if coalesce(lower(trim(public.pms_rol())),'') not in
     ('recepcion','administracion','gerencia','sysadmin','system_admin','systemadmin') then
    raise exception 'Tu perfil no puede ver las reservas sin respaldo';
  end if;
  return query
  select r.id, r.uid_reserva::text, coalesce(nullif(r.huesped_nombre_copia,''),h.nombre_completo)::text,
         coalesce(nullif(r.huesped_telefono_copia,''),h.telefono)::text, r.canal::text, r.estado::text,
         r.fecha_entrada, (r.fecha_salida-r.fecha_entrada)::integer, e.id, e.nombre::text, u.codigo::text,
         g.requiere, g.monto, g.pagado, greatest(g.monto-g.pagado,0)
    from public.reservas r
    join public.garantia_reserva g on g.reserva_id=r.id
    join public.unidades u on u.id=r.unidad_id
    join public.edificios e on e.id=u.edificio_id
    left join public.huespedes h on h.id=r.huesped_id
   where r.estado in ('tentativa','confirmada')
     and r.fecha_entrada >= (now() at time zone 'America/Santiago')::date
     and public.puede_ver_edificio(u.edificio_id)
     and not coalesce(g.omitida,false)
     and g.monto > 0
     and ((g.requiere and g.pagado < g.monto) or (r.canal='directo' and g.pagado <= 0))
   order by r.fecha_entrada, greatest(g.monto-g.pagado,0) desc, e.nombre, u.codigo;
end $$;
revoke all on function public.reservas_sin_respaldo() from public, anon;
grant execute on function public.reservas_sin_respaldo() to authenticated, service_role;

commit;
