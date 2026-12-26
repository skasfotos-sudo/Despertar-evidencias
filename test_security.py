"""
Suite de pruebas de seguridad para el Sistema Educativo Despertar.

Ejecución local (sin dependencias externas, usando solo librería estándar):
    python Backend/test_security.py

Ejecución completa con FastAPI TestClient (cuando las dependencias de requirements.txt estén instaladas):
    pytest -v Backend/test_security.py
"""
import ast
import os
import re
import sys
import unittest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)
MAIN_PY = os.path.join(BASE_DIR, "main.py")
FRONTEND_DIR = os.path.join(PROJECT_DIR, "Frontend")

PUBLIC_ENDPOINTS = {
    "/",
    "/health",
    "/iniciar_sesion",
    "/solicitar_recuperacion",
    "/inscripcion_skasnu",
}

FORBIDDEN_ENDPOINTS = {
    "/reparar_admin",
    "/reset-db",
    "/diagnostico_usuario/{cedula}",
    "/actualizar_tabla_usuarios",
    "/actualizar_tabla_solicitudes",
    "/migrar_seguridad",
    "/cors-debug",
}

ADMIN_ONLY_ENDPOINTS = {
    "/establecer_foto_perfil",
    "/registrar_usuario",
    "/cambiar_estado_usuario",
    "/editar_usuario",
    "/eliminar_usuario/{cedula}",
    "/subir_evidencia_ia",
    "/subir_manual",
    "/crear_backup",
    "/descargar_multimedia_zip",
    "/optimizar_sistema",
    "/estadisticas_almacenamiento",
    "/datos_graficos_dashboard",
    "/obtener_solicitudes",
    "/gestionar_solicitud",
    "/obtener_logs",
    "/listar_usuarios",
    "/resumen_estudiantes_con_evidencias",
    "/todas_evidencias",
    "/eliminar_evidencia/{id}",
    "/cambiar_contrasena",
    "/reasignar_evidencias",
    "/agregar_foto_referencia",
}

USER_AUTH_ENDPOINTS = {
    "/verificar_sesion",
    "/actualizar_tema",
    "/buscar_estudiante",
    "/solicitar_subida",
    "/reportar_evidencia",
    "/obtener_solicitudes_por_cedula",
    "/descargar_evidencias_zip",
    "/confirmar_lectura_solicitud/{id_solicitud}",
    "/limpiar_notificaciones_resueltas",
}


def parse_backend_endpoints():
    with open(MAIN_PY, encoding="utf-8") as f:
        src = f.read()
    tree = ast.parse(src)
    endpoints = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    if (
                        isinstance(dec.func.value, ast.Name)
                        and dec.func.value.id == "app"
                        and dec.func.attr in ("get", "post", "put", "delete", "patch")
                    ):
                        path = dec.args[0].value
                        deps = []
                        for default in node.args.defaults:
                            if (
                                isinstance(default, ast.Call)
                                and isinstance(default.func, ast.Name)
                                and default.func.id == "Depends"
                                and default.args
                                and isinstance(default.args[0], ast.Name)
                            ):
                                deps.append(default.args[0].id)
                        endpoints[path] = {
                            "method": dec.func.attr.upper(),
                            "func": node.name,
                            "deps": deps,
                            "source": ast.get_source_segment(src, node) or "",
                        }
    return src, endpoints


class TestStaticSecurityAudit(unittest.TestCase):
    """Pruebas estáticas y estructurales de seguridad (ejecutables sin BD ni dependencias externas)."""

    @classmethod
    def setUpClass(cls):
        cls.src, cls.endpoints = parse_backend_endpoints()

    def test_no_weak_default_admin_password(self):
        self.assertNotIn(
            "admin123",
            self.src,
            "Se detectó la contraseña débil por defecto 'admin123' en Backend/main.py.",
        )

    def test_dangerous_debug_endpoints_removed(self):
        for path in FORBIDDEN_ENDPOINTS:
            self.assertNotIn(
                path,
                self.endpoints,
                f"El endpoint peligroso {path} sigue expuesto en Backend/main.py",
            )

    def test_docs_disabled_by_default(self):
        self.assertIn('docs_url="/docs" if ENABLE_DOCS else None', self.src)
        self.assertIn('openapi_url="/openapi.json" if ENABLE_DOCS else None', self.src)

    def test_every_non_public_endpoint_requires_authentication(self):
        for path, info in self.endpoints.items():
            if path in PUBLIC_ENDPOINTS:
                continue
            has_auth = any(d in ("get_current_user", "require_admin") for d in info["deps"])
            self.assertTrue(
                has_auth,
                f"El endpoint {info['method']} {path} ({info['func']}) NO exige autenticación JWT.",
            )

    def test_admin_endpoints_require_admin_role(self):
        for path in ADMIN_ONLY_ENDPOINTS:
            self.assertIn(path, self.endpoints, f"Falta el endpoint esperado: {path}")
            self.assertIn(
                "require_admin",
                self.endpoints[path]["deps"],
                f"El endpoint administrativo {path} no tiene Depends(require_admin).",
            )

    def test_user_endpoints_require_valid_session(self):
        for path in USER_AUTH_ENDPOINTS:
            self.assertIn(path, self.endpoints, f"Falta el endpoint esperado: {path}")
            self.assertIn(
                "get_current_user",
                self.endpoints[path]["deps"],
                f"El endpoint de usuario {path} no tiene Depends(get_current_user).",
            )

    def test_all_upload_endpoints_use_safe_upload_helper(self):
        for path, info in self.endpoints.items():
            if "UploadFile" in info["source"]:
                self.assertIn(
                    "guardar_upload_seguro",
                    info["source"],
                    f"El endpoint de subida {path} no usa guardar_upload_seguro().",
                )
                self.assertNotIn(
                    "os.path.join(temp_dir, archivo.filename)",
                    info["source"],
                    f"Posible Path Traversal en {path}.",
                )

    def test_security_headers_and_rate_limiting_present(self):
        for required in [
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "hmac.compare_digest",
            "rate_limiter.check",
            "html.escape",
        ]:
            self.assertIn(required, self.src, f"Falta control de seguridad: {required}")

    def test_no_public_read_forced_by_default(self):
        self.assertIn('B2_PUBLIC_ACL = os.environ.get("B2_PUBLIC_ACL", "false")', self.src)
        self.assertNotIn("ExtraArgs={'ACL': 'public-read'}", self.src)

    def test_skasnu_endpoint_is_rate_limited_and_escaped(self):
        self.assertIn("/inscripcion_skasnu", self.endpoints)
        src_fn = self.endpoints["/inscripcion_skasnu"]["source"]
        self.assertIn("rate_limiter.check", src_fn)
        self.assertIn("html.escape", src_fn)

    def test_frontend_auth_and_xss_protection_wired(self):
        for fname in ("biblioteca.html", "perfil.html", "perfiladmin.html"):
            with open(os.path.join(FRONTEND_DIR, fname), encoding="utf-8") as f:
                content = f.read()
            self.assertIn("auth_token", content, f"{fname} no gestiona auth_token")
            if fname in ("perfil.html", "perfiladmin.html"):
                self.assertIn("Bearer ${token}", content, f"{fname} no envía Authorization Bearer")
                self.assertIn("/verificar_sesion", content, f"{fname} no valida sesión en servidor")
                self.assertIn("function escapeHTML", content, f"{fname} no incluye escapeHTML anti-XSS")


# =========================================================================
# PRUEBAS DINÁMICAS HTTP CON FASTAPI TESTCLIENT (si FastAPI está instalado)
# =========================================================================
try:
    from fastapi.testclient import TestClient  # type: ignore

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


@unittest.skipUnless(HAS_FASTAPI, "FastAPI/TestClient no instalados en este intérprete local")
class TestLiveAPISecurity(unittest.TestCase):
    """Pruebas HTTP reales contra la app FastAPI con BD simulada."""

    @classmethod
    def setUpClass(cls):
        os.environ["JWT_SECRET_KEY"] = "test-secret-key-at-least-32-bytes-long-12345"
        os.environ["CLAVE_SUPREMA"] = "TestClaveSuprema#2026"
        os.environ["ENABLE_DOCS"] = "false"
        if BASE_DIR not in sys.path:
            sys.path.insert(0, BASE_DIR)
        import main  # type: ignore

        cls.main = main
        cls.client = TestClient(main.app)

    def test_docs_and_debug_endpoints_return_404(self):
        for path in ("/docs", "/openapi.json", "/reparar_admin", "/reset-db", "/cors-debug", "/migrar_seguridad"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 404, f"{path} debería devolver 404")

    def test_admin_endpoints_reject_unauthenticated_with_401(self):
        protected = [
            ("GET", "/listar_usuarios"),
            ("GET", "/crear_backup"),
            ("GET", "/descargar_multimedia_zip"),
            ("GET", "/obtener_logs"),
            ("GET", "/obtener_solicitudes"),
            ("GET", "/estadisticas_almacenamiento"),
            ("POST", "/optimizar_sistema"),
            ("GET", "/verificar_sesion"),
        ]
        for method, path in protected:
            resp = self.client.request(method, path)
            self.assertEqual(resp.status_code, 401, f"{method} {path} permitió acceso sin token")

    def test_security_headers_present_on_responses(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
        self.assertIn("strict-origin", resp.headers.get("referrer-policy", ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
