-- Permite a Administración y superiores corregir el estado de una reserva
-- ejecutando los mismos procesos de check-in/check-out que la operación normal.
CREATE OR REPLACE FUNCTION public.administracion_cambiar_estado_reserva(
  p_reserva_id uuid,
  p_estado estado_reserva,
  p_nota text DEFAULT NULL,
  p_obs_limpieza text DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
AS $function$
DECLARE
  v_reserva public.reservas%rowtype;
  v_rol text;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sesión no válida'; END IF;
  v_rol := public.pms_rol();
  IF COALESCE(v_rol, '') NOT IN ('administracion','gerencia','sysadmin','system_admin','systemadmin') THEN
    RAISE EXCEPTION 'Solo Administración, Gerencia y SysAdmin pueden cambiar manualmente el estado';
  END IF;
  IF p_estado::text NOT IN ('tentativa','confirmada','en_casa','check_out') THEN
    RAISE EXCEPTION 'Estado de destino no permitido. No se pueden cambiar reservas a cancelada, no-show ni bloqueo desde esta acción.';
  END IF;
  SELECT r.* INTO v_reserva
    FROM public.reservas r JOIN public.unidades u ON u.id = r.unidad_id
   WHERE r.id = p_reserva_id AND public.puede_ver_edificio(u.edificio_id)
   FOR UPDATE OF r;
  IF NOT FOUND THEN RAISE EXCEPTION 'Reserva no encontrada o sin acceso al edificio'; END IF;
  IF v_reserva.estado::text NOT IN ('tentativa','confirmada','en_casa','check_out') THEN
    RAISE EXCEPTION 'Esta reserva no admite cambios manuales de estado';
  END IF;
  IF v_reserva.estado = p_estado THEN RAISE EXCEPTION 'La reserva ya se encuentra en ese estado'; END IF;

  IF p_estado::text = 'en_casa' THEN
    UPDATE public.reservas SET estado='confirmada'::public.estado_reserva, entrada_real=NULL, salida_real=NULL WHERE id=p_reserva_id;
    PERFORM public.hacer_check_in(p_reserva_id);
    RETURN;
  END IF;

  IF p_estado::text = 'check_out' THEN
    IF v_reserva.estado::text <> 'en_casa' THEN
      UPDATE public.reservas SET estado='confirmada'::public.estado_reserva, entrada_real=NULL, salida_real=NULL WHERE id=p_reserva_id;
      PERFORM public.hacer_check_in(p_reserva_id);
    END IF;
    PERFORM public.hacer_check_out(
      p_reserva_id,
      NULLIF(trim(COALESCE(p_nota, '')), ''),
      NULLIF(trim(COALESCE(p_obs_limpieza, '')), '')
    );
    RETURN;
  END IF;

  UPDATE public.reservas SET estado=p_estado, entrada_real=NULL, salida_real=NULL WHERE id=p_reserva_id;
END;
$function$;

REVOKE ALL ON FUNCTION public.administracion_cambiar_estado_reserva(uuid, estado_reserva, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.administracion_cambiar_estado_reserva(uuid, estado_reserva, text, text) TO authenticated;
