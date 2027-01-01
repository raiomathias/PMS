-- Contacto y celular: teléfono exigido al hacer check-in y textos de los mensajes de WhatsApp.
begin;

-- Texto que recibe el huésped. instrucciones_acceso sigue siendo una nota interna y nunca se envía.
alter table public.edificios add column if not exists mensaje_llegada text;
comment on column public.edificios.mensaje_llegada is 'Instrucciones de llegada que se envían al huésped por WhatsApp';

insert into public.configuracion(clave, valor, descripcion) values
  ('wa_pago', '', 'Datos para pagar que se agregan al mensaje de garantía o saldo'),
  ('wa_resena', '', 'Enlace para dejar una reseña')
on conflict (clave) do nothing;

-- Rige para todos los caminos del check-in: reserva, grupo y «Cambiar estado».
create or replace function public.pms_exigir_telefono_check_in() returns trigger
language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'pg_temp'
as $f$
declare v_tel text;
begin
  if new.estado = 'en_casa' and old.estado in ('tentativa', 'confirmada') then
    select telefono into v_tel from public.huespedes where id = new.huesped_id;
    if length(regexp_replace(coalesce(v_tel, ''), '\D', '', 'g')) < 8
       and length(regexp_replace(coalesce(new.huesped_telefono_copia, ''), '\D', '', 'g')) < 8 then
      raise exception 'Falta el teléfono de %. Anótalo en la ficha del huésped para hacer el check-in.',
        coalesce(nullif(new.huesped_nombre_copia, ''), 'este huésped') using hint = 'FALTA_TELEFONO';
    end if;
  end if;
  return new;
end $f$;
revoke all on function public.pms_exigir_telefono_check_in() from public, anon, authenticated;

drop trigger if exists trg_pms_exigir_telefono_check_in on public.reservas;
create trigger trg_pms_exigir_telefono_check_in before update of estado on public.reservas
  for each row execute function public.pms_exigir_telefono_check_in();

commit;
notify pgrst, 'reload schema';
