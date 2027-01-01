-- El tablero de limpieza incluye todo lo terminado hoy, aunque la unidad no tenga salida hoy.
do $$
declare f text; v text := $a$(s.unidad_id IS NOT NULL OR l.estado IN ('sucia', 'en_proceso', 'defectuosa'))$a$;
 n text := $a$(s.unidad_id IS NOT NULL OR l.estado IN ('sucia', 'en_proceso', 'defectuosa')
      OR (l.estado = 'limpia' AND (l.terminado_en AT TIME ZONE 'America/Santiago')::date = hoy.d))$a$;
begin
  f := pg_get_functiondef('public.tablero_limpieza(uuid)'::regprocedure);
  if position(n in f) > 0 then return; end if;
  if position(v in f) = 0 then raise exception 'tablero_limpieza cambió: revisar antes de aplicar'; end if;
  execute replace(f, v, n);
end $$;
