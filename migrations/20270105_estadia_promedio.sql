-- La estadía promedio usa las noches completas de cada reserva, no solo las que caen dentro del período.
do $$
declare f text; v text := 'coalesce(avg(GREATEST(o_sal-o_ent,0)),0)'; n text := 'coalesce(avg(fecha_salida-fecha_entrada),0)';
 o oid := (select p.oid from pg_proc p where p.pronamespace='public'::regnamespace and p.proname='estadisticas_gerencia');
begin
  f := pg_get_functiondef(o);
  if position(n in f) > 0 then return; end if;
  if position(v in f) = 0 then raise exception 'estadisticas_gerencia cambió: revisar antes de aplicar'; end if;
  execute replace(f, v, n);
end $$;
