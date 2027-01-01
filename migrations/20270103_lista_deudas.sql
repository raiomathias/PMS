-- PMS v3.20.0 · Lista de deudas: quién debe, cuánto y cómo ubicarlo. Solo lectura.
-- Incluye estadías en curso o terminadas y cargos por cancelación o no-show. Las futuras no son deuda.
begin;
create or replace function public.lista_deudas() returns jsonb
language plpgsql stable security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $f$
declare v jsonb;
begin
  if auth.uid() is null or coalesce(public.pms_rol(),'') not in ('recepcion','administracion','gerencia','sysadmin','system_admin','systemadmin') then
    raise exception 'Tu perfil no puede ver las deudas';
  end if;
  select coalesce(jsonb_agg(to_jsonb(x) order by x.fecha_salida desc,x.edificio,x.unidad),'[]'::jsonb) into v from (
    select r.id reserva_id,r.uid_reserva,coalesce(nullif(r.huesped_nombre_copia,''),h.nombre_completo) huesped,
           coalesce(nullif(r.huesped_telefono_copia,''),h.telefono) telefono,r.estado::text estado,r.fecha_entrada,r.fecha_salida,
           u.edificio_id,e.nombre edificio,u.codigo unidad,s.total_a_pagar total,s.total_pagado pagado,s.total_a_pagar-s.total_pagado falta
      from public.reservas r
      join public.unidades u on u.id=r.unidad_id join public.edificios e on e.id=u.edificio_id
      join public.saldo_reserva s on s.reserva_id=r.id
      left join public.huespedes h on h.id=r.huesped_id
     where r.estado in ('en_casa','check_out','cancelada','no_show') and s.total_a_pagar>s.total_pagado
       and public.puede_ver_edificio(u.edificio_id)) x;
  return v;
end $f$;
revoke all on function public.lista_deudas() from public,anon;
grant execute on function public.lista_deudas() to authenticated,service_role;
notify pgrst,'reload schema';
commit;
