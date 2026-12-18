-- ============================================================
-- PMS v3.15.0 · Confirmación de llegada (estado tentativa)
--
-- 1. A las 05:00 (America/Santiago) del día del check-in, las reservas
--    "confirmada" con llegada ese día pasan a "tentativa".
--    No cambian las creadas ese mismo día o el día anterior, ni las que
--    se confirmaron por anticipado el día anterior.
-- 2. Recepción, Administración, Gerencia y SysAdmin confirman con
--    confirmar_llegada_reserva(): tentativa -> confirmada, o confirmación
--    anticipada el día anterior al check-in (la reserva sigue confirmada).
--    Quién confirmó y cuándo queda en reservas y, vía trigger, en auditoría.
-- 3. reservas_confirmacion_llegada guarda el historial para el panel de
--    Gerencia/SysAdmin (estadisticas_confirmacion_llegada()).
--
-- Idempotente. Ejecutar una vez en Supabase SQL Editor.
-- Requiere la extensión pg_cron (se habilita abajo).
-- ============================================================

ALTER TABLE public.reservas
  ADD COLUMN IF NOT EXISTS llegada_confirmada_en timestamptz,
  ADD COLUMN IF NOT EXISTS llegada_confirmada_por uuid REFERENCES public.perfiles(id);

CREATE TABLE IF NOT EXISTS public.reservas_confirmacion_llegada (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  reserva_id uuid NOT NULL REFERENCES public.reservas(id) ON DELETE CASCADE,
  fecha_checkin date NOT NULL,
  unidad_id uuid REFERENCES public.unidades(id),
  edificio_id uuid REFERENCES public.edificios(id),
  anticipada boolean NOT NULL DEFAULT false,
  paso_a_tentativa_en timestamptz,
  confirmada_en timestamptz,
  confirmada_por uuid REFERENCES public.perfiles(id),
  creado_en timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT reservas_confirmacion_llegada_uk UNIQUE (reserva_id, fecha_checkin)
);
CREATE INDEX IF NOT EXISTS reservas_confirmacion_llegada_fecha_idx
  ON public.reservas_confirmacion_llegada (fecha_checkin, edificio_id);

ALTER TABLE public.reservas_confirmacion_llegada ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.reservas_confirmacion_llegada FROM PUBLIC, anon, authenticated;
-- Sin políticas: solo se accede mediante las funciones SECURITY DEFINER.

-- ------------------------------------------------------------
-- Tarea diaria: confirmada -> tentativa el día del check-in.
-- pg_cron corre en UTC; se programa cada 10 min entre 08 y 10 UTC
-- y la función solo actúa entre 05:00 y 07:59 hora de Santiago, así
-- funciona con horario de verano (UTC-3) y de invierno (UTC-4).
-- Es idempotente: cada reserva cambia como máximo una vez por día.
-- ------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.pms_pasar_reservas_a_tentativa(p_forzar boolean DEFAULT false)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
  v_ahora timestamp := (now() AT TIME ZONE 'America/Santiago');
  v_hoy date := v_ahora::date;
  v_n integer := 0;
  r record;
BEGIN
  IF NOT p_forzar AND (v_ahora::time < time '05:00' OR v_ahora::time >= time '08:00') THEN
    RETURN 0;
  END IF;

  FOR r IN
    SELECT x.id, x.unidad_id, u.edificio_id
      FROM public.reservas x
      JOIN public.unidades u ON u.id = x.unidad_id
     WHERE x.estado = 'confirmada'::public.estado_reserva
       AND x.fecha_entrada = v_hoy
       -- Creadas el mismo día o el día anterior al check-in: quedan confirmadas.
       AND (x.creado_en IS NULL OR (x.creado_en AT TIME ZONE 'America/Santiago')::date < v_hoy - 1)
       -- Ya procesada hoy o confirmada por anticipado: no se toca.
       AND NOT EXISTS (
         SELECT 1 FROM public.reservas_confirmacion_llegada c
          WHERE c.reserva_id = x.id AND c.fecha_checkin = v_hoy
       )
     FOR UPDATE OF x SKIP LOCKED
  LOOP
    INSERT INTO public.reservas_confirmacion_llegada
      (reserva_id, fecha_checkin, unidad_id, edificio_id, paso_a_tentativa_en)
    VALUES (r.id, v_hoy, r.unidad_id, r.edificio_id, now())
    ON CONFLICT (reserva_id, fecha_checkin) DO NOTHING;

    UPDATE public.reservas
       SET estado = 'tentativa'::public.estado_reserva
     WHERE id = r.id AND estado = 'confirmada'::public.estado_reserva;
    v_n := v_n + 1;
  END LOOP;

  RETURN v_n;
END;
$function$;

REVOKE ALL ON FUNCTION public.pms_pasar_reservas_a_tentativa(boolean) FROM PUBLIC, anon, authenticated;

-- ------------------------------------------------------------
-- Confirmar llegada (botón en el detalle de la reserva).
-- ------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.confirmar_llegada_reserva(p_reserva_id uuid)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
AS $function$
DECLARE
  v_reserva public.reservas%rowtype;
  v_edificio uuid;
  v_rol text;
  v_hoy date := (now() AT TIME ZONE 'America/Santiago')::date;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sesión no válida'; END IF;
  v_rol := lower(trim(COALESCE(public.pms_rol(), '')));
  IF v_rol NOT IN ('recepcion','administracion','gerencia','sysadmin','system_admin','systemadmin') THEN
    RAISE EXCEPTION 'Solo Recepción, Administración, Gerencia y SysAdmin pueden confirmar reservas';
  END IF;

  SELECT u.edificio_id INTO v_edificio
    FROM public.reservas r JOIN public.unidades u ON u.id = r.unidad_id
   WHERE r.id = p_reserva_id AND public.puede_ver_edificio(u.edificio_id);
  IF NOT FOUND THEN RAISE EXCEPTION 'Reserva no encontrada o sin acceso al edificio'; END IF;
  SELECT * INTO v_reserva FROM public.reservas WHERE id = p_reserva_id FOR UPDATE;

  -- Tentativa -> confirmada.
  IF v_reserva.estado = 'tentativa'::public.estado_reserva THEN
    UPDATE public.reservas
       SET estado = 'confirmada'::public.estado_reserva,
           llegada_confirmada_en = now(),
           llegada_confirmada_por = auth.uid()
     WHERE id = p_reserva_id;

    UPDATE public.reservas_confirmacion_llegada
       SET confirmada_en = now(), confirmada_por = auth.uid()
     WHERE reserva_id = p_reserva_id
       AND fecha_checkin = v_reserva.fecha_entrada
       AND confirmada_en IS NULL;
    RETURN 'confirmada';
  END IF;

  -- Confirmación anticipada: solo el día anterior al check-in.
  IF v_reserva.estado = 'confirmada'::public.estado_reserva AND v_reserva.fecha_entrada = v_hoy + 1 THEN
    IF EXISTS (SELECT 1 FROM public.reservas_confirmacion_llegada
                WHERE reserva_id = p_reserva_id AND fecha_checkin = v_reserva.fecha_entrada) THEN
      RAISE EXCEPTION 'La llegada de esta reserva ya fue confirmada';
    END IF;
    INSERT INTO public.reservas_confirmacion_llegada
      (reserva_id, fecha_checkin, unidad_id, edificio_id, anticipada, confirmada_en, confirmada_por)
    VALUES (p_reserva_id, v_reserva.fecha_entrada, v_reserva.unidad_id, v_edificio, true, now(), auth.uid());

    UPDATE public.reservas
       SET llegada_confirmada_en = now(), llegada_confirmada_por = auth.uid()
     WHERE id = p_reserva_id;
    RETURN 'anticipada';
  END IF;

  IF v_reserva.estado = 'confirmada'::public.estado_reserva THEN
    RAISE EXCEPTION 'La reserva ya está confirmada. La confirmación anticipada solo se puede hacer el día anterior al check-in.';
  END IF;
  RAISE EXCEPTION 'Esta reserva no se puede confirmar en su estado actual (%)', v_reserva.estado;
END;
$function$;

REVOKE ALL ON FUNCTION public.confirmar_llegada_reserva(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.confirmar_llegada_reserva(uuid) TO authenticated;

-- ------------------------------------------------------------
-- Panel de Gerencia/SysAdmin: estadísticas de confirmación.
-- Una reserva "a tiempo" se confirmó por anticipado o antes de las
-- 15:00 del día de check-in. "Tarde" = confirmada después de las 15:00.
-- "Sin confirmar" = nunca se confirmó y ya pasaron las 15:00.
-- ------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.estadisticas_confirmacion_llegada(
  p_desde date,
  p_hasta date,
  p_edificio_id uuid DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
AS $function$
DECLARE
  v_rol text := lower(trim(COALESCE(public.pms_rol(), '')));
  v_ahora timestamp := (now() AT TIME ZONE 'America/Santiago');
  v_res jsonb;
BEGIN
  IF auth.uid() IS NULL OR v_rol NOT IN ('gerencia','sysadmin','system_admin','systemadmin') THEN
    RAISE EXCEPTION 'Solo Gerencia o SysAdmin pueden ver las estadísticas de confirmación';
  END IF;
  IF p_desde IS NULL OR p_hasta IS NULL OR p_hasta < p_desde THEN
    RAISE EXCEPTION 'Rango de fechas no válido';
  END IF;

  WITH base AS (
    SELECT c.*,
           r.uid_reserva, r.huesped_nombre_copia, r.canal::text AS canal, r.estado::text AS estado_actual,
           u.codigo AS unidad, e.nombre AS edificio,
           (c.confirmada_en AT TIME ZONE 'America/Santiago') AS conf_local,
           (c.fecha_checkin + time '15:00') AS limite
      FROM public.reservas_confirmacion_llegada c
      JOIN public.reservas r ON r.id = c.reserva_id
      LEFT JOIN public.unidades u ON u.id = c.unidad_id
      LEFT JOIN public.edificios e ON e.id = c.edificio_id
     WHERE c.fecha_checkin BETWEEN p_desde AND p_hasta
       AND (p_edificio_id IS NULL OR c.edificio_id = p_edificio_id)
       AND public.puede_ver_edificio(c.edificio_id)
  ), cls AS (
    SELECT b.*,
      CASE
        WHEN b.anticipada THEN 'anticipada'
        WHEN b.confirmada_en IS NOT NULL AND b.conf_local < b.limite THEN 'a_tiempo'
        WHEN b.confirmada_en IS NOT NULL THEN 'tarde'
        WHEN v_ahora < b.limite THEN 'pendiente'
        ELSE 'sin_confirmar'
      END AS resultado
    FROM base b
  )
  SELECT jsonb_build_object(
    'total', (SELECT count(*) FROM cls),
    'anticipadas', (SELECT count(*) FROM cls WHERE resultado = 'anticipada'),
    'pasaron_a_tentativa', (SELECT count(*) FROM cls WHERE paso_a_tentativa_en IS NOT NULL),
    'a_tiempo', (SELECT count(*) FROM cls WHERE resultado = 'a_tiempo'),
    'antes_13', (SELECT count(*) FROM cls WHERE resultado = 'a_tiempo' AND conf_local < fecha_checkin + time '13:00'),
    'entre_13_15', (SELECT count(*) FROM cls WHERE resultado = 'a_tiempo' AND conf_local >= fecha_checkin + time '13:00'),
    'tarde', (SELECT count(*) FROM cls WHERE resultado = 'tarde'),
    'sin_confirmar', (SELECT count(*) FROM cls WHERE resultado = 'sin_confirmar'),
    'pendientes', (SELECT count(*) FROM cls WHERE resultado = 'pendiente'),
    'hora_promedio', (
      SELECT to_char(make_interval(secs => avg(extract(epoch FROM conf_local::time))), 'HH24:MI')
        FROM cls WHERE resultado IN ('a_tiempo','tarde')
    ),
    'hora_mediana', (
      SELECT to_char(make_interval(secs => percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM conf_local::time))), 'HH24:MI')
        FROM cls WHERE resultado IN ('a_tiempo','tarde')
    ),
    'por_hora', (
      SELECT COALESCE(jsonb_agg(jsonb_build_object('hora', h, 'cantidad', n) ORDER BY h), '[]'::jsonb)
        FROM (SELECT extract(hour FROM conf_local)::int AS h, count(*) AS n
                FROM cls WHERE resultado IN ('a_tiempo','tarde') GROUP BY 1) x
    ),
    'por_edificio', (
      SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.edificio), '[]'::jsonb)
        FROM (SELECT COALESCE(edificio, '—') AS edificio, count(*) AS total,
                     count(*) FILTER (WHERE resultado IN ('anticipada','a_tiempo')) AS a_tiempo,
                     count(*) FILTER (WHERE resultado = 'tarde') AS tarde,
                     count(*) FILTER (WHERE resultado = 'sin_confirmar') AS sin_confirmar,
                     round(100.0 * count(*) FILTER (WHERE resultado IN ('anticipada','a_tiempo'))
                           / NULLIF(count(*) FILTER (WHERE resultado <> 'pendiente'), 0), 1) AS pct_a_tiempo
                FROM cls GROUP BY 1) x
    ),
    'por_dia', (
      SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.fecha DESC), '[]'::jsonb)
        FROM (SELECT fecha_checkin AS fecha, count(*) AS total,
                     count(*) FILTER (WHERE resultado IN ('anticipada','a_tiempo')) AS a_tiempo,
                     count(*) FILTER (WHERE resultado = 'tarde') AS tarde,
                     count(*) FILTER (WHERE resultado = 'sin_confirmar') AS sin_confirmar
                FROM cls GROUP BY 1) x
    ),
    'no_confirmadas_15', (
      SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.fecha DESC, x.edificio, x.unidad), '[]'::jsonb)
        FROM (SELECT reserva_id, fecha_checkin AS fecha, COALESCE(edificio, '—') AS edificio,
                     COALESCE(unidad, '—') AS unidad, uid_reserva, huesped_nombre_copia AS huesped,
                     canal, estado_actual, resultado,
                     to_char(conf_local, 'HH24:MI') AS hora_confirmacion
                FROM cls WHERE resultado IN ('tarde','sin_confirmar')) x
    )
  ) INTO v_res;
  RETURN v_res;
END;
$function$;

REVOKE ALL ON FUNCTION public.estadisticas_confirmacion_llegada(date, date, uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.estadisticas_confirmacion_llegada(date, date, uuid) TO authenticated;

-- ------------------------------------------------------------
-- Programación con pg_cron.
-- ------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pg_cron;

DO $$
BEGIN
  PERFORM cron.unschedule(jobid) FROM cron.job WHERE jobname = 'pms_reservas_a_tentativa';
  PERFORM cron.schedule(
    'pms_reservas_a_tentativa',
    '*/10 8-10 * * *',
    'SELECT public.pms_pasar_reservas_a_tentativa();'
  );
END
$$;

NOTIFY pgrst, 'reload schema';
