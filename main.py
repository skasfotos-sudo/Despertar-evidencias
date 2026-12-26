import shutil
import os
import re
import hmac
import html
import time
import uuid
import secrets
import threading
import logging
import datetime
import zipfile
import hashlib
import boto3
import cv2
import numpy as np
import tempfile
import smtplib
import pytz
import json
import io
import difflib
import urllib.request
from urllib.parse import urlparse, unquote
from collections import defaultdict
import psycopg2
from psycopg2.extras import RealDictCursor
import jwt
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional, List
from fastapi import FastAPI, UploadFile, Form, HTTPException, BackgroundTasks, Request, File, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.context import CryptContext
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from botocore.config import Config
from pydantic import BaseModel
from fastapi.encoders import jsonable_encoder

# --- SEGURIDAD: CLAVE SUPREMA Y JWT ---
CLAVE_SUPREMA = os.environ.get("CLAVE_SUPREMA", "Despertar2026").strip()
_jwt_env = os.environ.get("JWT_SECRET_KEY", "").strip()
if _jwt_env:
    JWT_SECRET_KEY = _jwt_env
else:
    JWT_SECRET_KEY = secrets.token_urlsafe(64)
    print("⚠️ JWT_SECRET_KEY no está definida en el entorno; usando clave efímera para esta ejecución.")

JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.environ.get("JWT_EXPIRE_MINUTES", "480"))

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: Optional[str]) -> bool:
    if not plain_password or not hashed_password:
        return False
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except Exception:
        return False

def verificar_clave_suprema(clave_ingresada: Optional[str]) -> bool:
    """Compara la Clave Suprema en tiempo constante; falla cerrado si no está configurada."""
    if not CLAVE_SUPREMA or not clave_ingresada:
        return False
    return hmac.compare_digest(clave_ingresada.strip(), CLAVE_SUPREMA)

# --- RATE LIMITER EN MEMORIA (CONTRA FUERZA BRUTA Y SPAM) ---
class SlidingWindowRateLimiter:
    def __init__(self):
        self._hits = defaultdict(list)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int):
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            recent = [t for t in self._hits[key] if t > cutoff]
            if len(recent) >= limit:
                self._hits[key] = recent
                raise HTTPException(
                    status_code=429,
                    detail="Demasiados intentos. Por favor, espera unos minutos antes de intentarlo nuevamente."
                )
            recent.append(now)
            self._hits[key] = recent

    def reset(self):
        with self._lock:
            self._hits.clear()

rate_limiter = SlidingWindowRateLimiter()

def obtener_ip_cliente(request: Optional[Request]) -> str:
    if not request:
        return "unknown"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

# --- AUTENTICACIÓN Y AUTORIZACIÓN JWT ---
security_scheme = HTTPBearer(auto_error=False)

def crear_access_token(cedula: str, tipo: int, nombre: str) -> str:
    ahora_utc = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(cedula),
        "tipo": int(tipo),
        "nombre": nombre,
        "iat": int(ahora_utc.timestamp()),
        "exp": int((ahora_utc + datetime.timedelta(minutes=JWT_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)

def _resolver_usuario_desde_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Sesión expirada. Inicia sesión nuevamente.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token de sesión inválido.")

    cedula = str(payload.get("sub", "")).strip()
    if not cedula:
        raise HTTPException(status_code=401, detail="Token sin identificador de usuario.")

    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            raise HTTPException(status_code=503, detail="Servicio de base de datos no disponible.")
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("SELECT ID, Nombre, Apellido, CI, Tipo, Activo, Email, Foto FROM Usuarios WHERE CI = %s", (cedula,))
        u = c.fetchone()
    finally:
        if conn:
            conn.close()

    if not u:
        raise HTTPException(status_code=401, detail="Usuario no encontrado o eliminado.")

    activo = u.get("Activo") if u.get("Activo") is not None else u.get("activo")
    if activo is None or int(activo) == 0:
        raise HTTPException(status_code=401, detail="Cuenta desactivada. Acceso denegado.")

    tipo_db = u.get("Tipo") if u.get("Tipo") is not None else u.get("tipo")
    nombre = u.get("Nombre") or u.get("nombre") or ""
    apellido = u.get("Apellido") or u.get("apellido") or ""
    return {
        "id": u.get("ID") or u.get("id"),
        "cedula": str(u.get("CI") or u.get("ci") or cedula),
        "tipo": int(tipo_db) if tipo_db is not None else 1,
        "nombre": nombre,
        "apellido": apellido,
        "nombre_completo": f"{nombre} {apellido}".strip(),
        "email": u.get("Email") or u.get("email") or "",
        "foto": u.get("Foto") or u.get("foto") or "",
    }

def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme)
) -> dict:
    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Autenticación requerida.")
    return _resolver_usuario_desde_token(credentials.credentials)

def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme)
) -> Optional[dict]:
    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        return None
    return _resolver_usuario_desde_token(credentials.credentials)

def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if int(current_user.get("tipo", 1)) != 0:
        raise HTTPException(status_code=403, detail="Acceso denegado: se requieren permisos de administrador.")
    return current_user

# --- VALIDACIÓN SEGURA DE ARCHIVOS SUBIDOS ---
ALLOWED_IMAGE_EXTS = {'.jpg', '.jpeg', '.png', '.webp', '.bmp', '.avif'}
ALLOWED_VIDEO_EXTS = {'.mp4', '.avi', '.mov', '.mkv', '.webm'}
ALLOWED_DOC_EXTS = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'}
ALLOWED_EVIDENCE_EXTS = ALLOWED_IMAGE_EXTS | ALLOWED_VIDEO_EXTS | ALLOWED_DOC_EXTS
MAX_IMAGE_BYTES = 10 * 1024 * 1024      # 10 MB
MAX_EVIDENCE_BYTES = 100 * 1024 * 1024  # 100 MB

def sanitizar_nombre_archivo(filename: Optional[str], fallback: str = "archivo") -> str:
    raw = (filename or "").replace("\\", "/")
    if ".." in raw or "\x00" in raw:
        raise HTTPException(status_code=400, detail="Nombre de archivo no permitido.")
    base = os.path.basename(raw).strip()
    limpio = re.sub(r'[^\w\.\-]', '_', base)
    limpio = limpio.lstrip(".")
    if not limpio:
        limpio = fallback
    return limpio[:150]

def guardar_upload_seguro(
    upload_file: UploadFile,
    temp_dir: str,
    allowed_exts: set,
    max_bytes: int,
    solo_imagen: bool = False
) -> tuple:
    nombre_limpio = sanitizar_nombre_archivo(upload_file.filename)
    ext = os.path.splitext(nombre_limpio)[1].lower()
    if ext not in allowed_exts:
        raise HTTPException(
            status_code=400,
            detail=f"Tipo de archivo no permitido ({ext or 'sin extensión'})."
        )

    # Prefijo único para evitar colisiones y cualquier intento de path traversal
    nombre_unico = f"{uuid.uuid4().hex[:10]}_{nombre_limpio}"
    destino = os.path.join(temp_dir, nombre_unico)
    if not os.path.realpath(destino).startswith(os.path.realpath(temp_dir) + os.sep):
        raise HTTPException(status_code=400, detail="Ruta de archivo inválida.")

    total_bytes = 0
    try:
        with open(destino, "wb") as f:
            while True:
                chunk = upload_file.file.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"El archivo excede el límite máximo permitido ({max_bytes // (1024 * 1024)} MB)."
                    )
                f.write(chunk)
    except HTTPException:
        if os.path.exists(destino):
            os.remove(destino)
        raise

    if total_bytes == 0:
        if os.path.exists(destino):
            os.remove(destino)
        raise HTTPException(status_code=400, detail="El archivo subido está vacío.")

    # Validación básica de firma real (magic bytes)
    if solo_imagen or ext in ALLOWED_IMAGE_EXTS:
        imagen_valida = False
        try:
            from PIL import Image
            with Image.open(destino) as pil_img:
                pil_img.verify()
            imagen_valida = True
        except Exception:
            img_cv = cv2.imread(destino)
            if img_cv is not None:
                imagen_valida = True
        if not imagen_valida:
            if os.path.exists(destino):
                os.remove(destino)
            raise HTTPException(status_code=400, detail="El archivo no es una imagen válida.")
    elif ext == ".pdf":
        with open(destino, "rb") as f:
            header = f.read(5)
        if header != b"%PDF-":
            if os.path.exists(destino):
                os.remove(destino)
            raise HTTPException(status_code=400, detail="El archivo PDF está dañado o no es válido.")

    return destino, nombre_limpio

# --- 0. CONFIGURACIÓN DE ZONA HORARIA ECUADOR ---
ECUADOR_TZ = pytz.timezone('America/Guayaquil')  # UTC-5

def ahora_ecuador():
    return datetime.datetime.now(ECUADOR_TZ)


def crear_coleccion_rekognition():
    if not rekog:
        return
    try:
        rekog.describe_collection(CollectionId=COLLECTION_ID)
        print(f"✅ Colección {COLLECTION_ID} ya existe")
    except rekog.exceptions.ResourceNotFoundException:
        rekog.create_collection(CollectionId=COLLECTION_ID)
        print(f"✅ Colección {COLLECTION_ID} creada")
    except Exception as e:
        print(f"⚠️ Error con Rekognition: {e}")

# --- 1. CONFIGURACIÓN Y CREDENCIALES AWS/B2 (SOLO VARIABLES DE ENTORNO) ---
AWS_ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY")
AWS_SECRET_KEY = os.environ.get("AWS_SECRET_KEY")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
COLLECTION_ID = os.environ.get("REKOGNITION_COLLECTION_ID", "estudiantes_db")

try:
    if AWS_ACCESS_KEY and AWS_SECRET_KEY:
        rekog = boto3.client('rekognition', region_name=AWS_REGION,
                           aws_access_key_id=AWS_ACCESS_KEY,
                           aws_secret_access_key=AWS_SECRET_KEY)
        print("✅ AWS Rekognition inicializado")
    else:
        rekog = None
        print("⚠️ AWS Rekognition no disponible (credenciales faltantes)")
except Exception as e:
    rekog = None
    print(f"⚠️ Error inicializando AWS Rekognition: {e}")

# Configuración Backblaze B2 (usa variables de entorno si existen, con respaldo actual)
ENDPOINT_B2 = os.environ.get("B2_ENDPOINT", "https://s3.us-east-005.backblazeb2.com")
KEY_ID_B2 = os.environ.get("B2_KEY_ID", "005ae1e673cca820000000001")
APP_KEY_B2 = os.environ.get("B2_APP_KEY", "K005fAg5b+1v7qfwwfndGTvQsoS86Ms")
BUCKET_NAME = os.environ.get("B2_BUCKET_NAME", "despertar-evidencias-2026")
B2_PUBLIC_ACL = os.environ.get("B2_PUBLIC_ACL", "false").lower() == "true"
B2_PRESIGNED_EXPIRES = int(os.environ.get("B2_PRESIGNED_EXPIRES", "900"))

try:
    if KEY_ID_B2 and APP_KEY_B2:
        my_config = Config(signature_version='s3v4', region_name='us-east-005')
        s3_client = boto3.client('s3',
                                endpoint_url=ENDPOINT_B2,
                                aws_access_key_id=KEY_ID_B2,
                                aws_secret_access_key=APP_KEY_B2,
                                config=my_config)
        print("✅ Cliente S3 (Backblaze) inicializado")
    else:
        s3_client = None
        print("⚠️ Cliente S3 no disponible (faltan B2_KEY_ID / B2_APP_KEY en el entorno)")
except Exception as e:
    s3_client = None
    print(f"⚠️ Cliente S3 no disponible: {e}")

def subir_archivo_b2(local_path: str, nombre_nube: str) -> str:
    if not s3_client:
        raise HTTPException(status_code=503, detail="Almacenamiento en nube no disponible.")
    extra_args = {'ACL': 'public-read'} if B2_PUBLIC_ACL else None
    if extra_args:
        s3_client.upload_file(local_path, BUCKET_NAME, nombre_nube, ExtraArgs=extra_args)
    else:
        s3_client.upload_file(local_path, BUCKET_NAME, nombre_nube)
    return f"https://{BUCKET_NAME}.s3.us-east-005.backblazeb2.com/{nombre_nube}"

def extraer_key_b2(url: Optional[str]) -> Optional[str]:
    """Extrae la clave S3 tanto para URLs virtual-hosted como para /file/{bucket}/."""
    if not url or "backblazeb2.com" not in url:
        return None
    sin_query = url.split("?", 1)[0]
    if f"/file/{BUCKET_NAME}/" in sin_query:
        return unquote(sin_query.split(f"/file/{BUCKET_NAME}/", 1)[1]).lstrip("/")
    parsed = urlparse(sin_query)
    key = unquote(parsed.path).lstrip("/")
    if key.startswith(f"{BUCKET_NAME}/"):
        key = key[len(BUCKET_NAME) + 1:]
    return key or None

def normalizar_url_b2(url: str) -> str:
    """Elimina parámetros de firma temporal al guardar una URL B2 en la base de datos."""
    if not url:
        return ""
    if "backblazeb2.com" in url:
        return url.split("?", 1)[0]
    return url

def firmar_url_b2(url: Optional[str]) -> str:
    """Genera una URL prefirmada temporal para recursos en Backblaze B2 (soporta bucket privado)."""
    if not url:
        return ""
    if not s3_client or "backblazeb2.com" not in url:
        return url
    key = extraer_key_b2(url)
    if not key:
        return url
    try:
        return s3_client.generate_presigned_url(
            "get_object",
            Params={"Bucket": BUCKET_NAME, "Key": key},
            ExpiresIn=B2_PRESIGNED_EXPIRES,
        )
    except Exception:
        return url

def firmar_fila_evidencia(row: dict) -> dict:
    item = dict(row)
    for k in ("Url_Archivo", "url_archivo", "Evidencia_Reportada_Url", "evidencia_reportada_url"):
        if item.get(k):
            item[k] = firmar_url_b2(item[k])
    return item

def firmar_fila_usuario(row: dict) -> dict:
    item = dict(row)
    for k in ("Foto", "foto", "Url_Foto", "url_foto"):
        if item.get(k):
            item[k] = firmar_url_b2(item[k])
    return item

# Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

def enviar_correo_real(
    destinatario,
    asunto: str,
    mensaje: str,
    html_mode: bool = False,
    reply_to: Optional[str] = None,
    sender_name: str = "Soporte U.E. Despertar"
) -> bool:
    """
    Envía correos utilizando la API HTTP v3 de Brevo (Puerto 443 HTTPS, plan gratuito 300/día).
    Acepta un correo (str) o varios destinatarios (list[str]).
    """
    try:
        brevo_api_key = os.environ.get("BREVO_API_KEY")
        if not brevo_api_key:
            print("❌ No se encontró la variable BREVO_API_KEY en el servidor.")
            return False

        if isinstance(destinatario, str):
            destinatarios = [e.strip() for e in destinatario.split(",") if e.strip() and "@" in e]
        else:
            destinatarios = [str(e).strip() for e in destinatario if str(e).strip() and "@" in str(e)]

        if not destinatarios:
            print("❌ No hay destinatarios válidos para enviar correo.")
            return False

        url = "https://api.brevo.com/v3/smtp/email"
        headers = {
            "accept": "application/json",
            "api-key": brevo_api_key,
            "content-type": "application/json"
        }
        remitente_email = os.environ.get("BREVO_SENDER", "skasfotos@gmail.com")
        payload = {
            "sender": {
                "name": sender_name,
                "email": remitente_email
            },
            "to": [{"email": email_dest} for email_dest in destinatarios],
            "subject": asunto,
            "htmlContent" if html_mode else "textContent": mensaje
        }
        if reply_to and "@" in reply_to:
            payload["replyTo"] = {"email": reply_to.strip()}

        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as response:
            if response.status in [200, 201, 202]:
                print(f"✅ Correo enviado exitosamente vía Brevo a {', '.join(destinatarios)}")
                return True
    except Exception as e:
        print(f"❌ Excepción crítica al enviar correo por Brevo: {e}")
    return False

# --- LÓGICA DE VOLUMEN PERSISTENTE ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILENAME = "Bases_de_datos.db"
VOLUMEN_PATH = "/app/datos_persistentes"

if os.path.exists(VOLUMEN_PATH):
    db_en_volumen = os.path.join(VOLUMEN_PATH, DB_FILENAME)
    if not os.path.exists(db_en_volumen):
        db_original = os.path.join(BASE_DIR, DB_FILENAME)
        if os.path.exists(db_original):
            shutil.copy(db_original, db_en_volumen)
            print(f"✅ Base de datos copiada al volumen persistente: {db_en_volumen}")
    DB_NAME = db_en_volumen
else:
    DB_NAME = os.path.join(BASE_DIR, DB_FILENAME)

def get_db_connection():
    try:
        db_url = os.environ.get("DATABASE_URL")
        if db_url:
            conn = psycopg2.connect(
                db_url,
                keepalives=1,
                keepalives_idle=30,
                keepalives_interval=10,
                keepalives_count=5
            )
            conn.cursor_factory = RealDictCursor
            return conn

        conn = psycopg2.connect(
            host=os.environ.get("SUPABASE_HOST", "aws-1-us-east-1.pooler.supabase.com"),
            port=int(os.environ.get("SUPABASE_PORT", "6543")),
            user=os.environ.get("SUPABASE_USER", "postgres.udklgsmabwwfxpstmpxj"),
            password=os.environ.get("SUPABASE_PASSWORD", "Monte55or¡2021&"),
            dbname=os.environ.get("SUPABASE_DB", "postgres"),
            keepalives=1,
            keepalives_idle=30,
            keepalives_interval=10,
            keepalives_count=5
        )
        conn.cursor_factory = RealDictCursor
        return conn
    except Exception as e:
        print(f"❌ Error conectando a Supabase: {e}")
        return None

# --- FUNCIONES DE MANTENIMIENTO ---
def optimizar_sistema_db():
    """Ejecuta mantenimiento VACUUM en Supabase"""
    try:
        conn = get_db_connection()
        if not conn:
            return False
        conn.autocommit = True
        with conn.cursor() as c:
            c.execute("VACUUM")
            c.execute("ANALYZE")
        conn.close()
        print("✅ Sistema optimizado (VACUUM ejecutado en Supabase)")
        return True
    except Exception as e:
        print(f"⚠️ Alerta menor: No se pudo optimizar DB: {e}")
        return False

class EstadoUsuarioRequest(BaseModel):
    cedula: str
    activo: int
    clave_maestra: Optional[str] = None

class BackupRequest(BaseModel):
    tipo: str = "completo"

# --- 2. INICIALIZACIÓN DE BASE DE DATOS ---
def init_db_completa():
    print("🔄 Iniciando configuración de base de datos en Supabase...")
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            print("❌ No hay conexión a BD, abortando init.")
            return

        c = conn.cursor()

        # 1. Tabla Usuarios
        c.execute('''CREATE TABLE IF NOT EXISTS Usuarios (
            ID SERIAL PRIMARY KEY,
            Nombre TEXT NOT NULL,
            Apellido TEXT NOT NULL,
            CI TEXT UNIQUE NOT NULL,
            Password TEXT NOT NULL,
            Tipo INTEGER DEFAULT 1,
            Foto TEXT,
            Activo INTEGER DEFAULT 1,
            Fecha_Desactivacion TIMESTAMP NULL,
            Ultimo_Acceso TIMESTAMP NULL,
            TutorialVisto INTEGER DEFAULT 0,
            Face_Encoding TEXT,
            Fecha_Registro TIMESTAMP DEFAULT NOW(),
            Email TEXT,
            Telefono TEXT,
            Tema INTEGER DEFAULT 0
        )''')

        # 2. Tabla Evidencias
        c.execute('''CREATE TABLE IF NOT EXISTS Evidencias (
            id SERIAL PRIMARY KEY,
            CI_Estudiante TEXT NOT NULL,
            Url_Archivo TEXT NOT NULL,
            Hash TEXT NOT NULL,
            Estado INTEGER DEFAULT 1,
            Tipo_Archivo TEXT DEFAULT 'documento',
            Fecha TIMESTAMP DEFAULT NOW(),
            Tamanio_KB REAL DEFAULT 0,
            Asignado_Automaticamente INTEGER DEFAULT 0
        )''')

        # 3. Tabla Solicitudes
        c.execute('''CREATE TABLE IF NOT EXISTS Solicitudes (
            id SERIAL PRIMARY KEY,
            Tipo TEXT NOT NULL,
            CI_Solicitante TEXT NOT NULL,
            Email TEXT,
            Detalle TEXT,
            Evidencia_Reportada_Url TEXT,
            Id_Evidencia INTEGER,
            Resuelto_Por TEXT,
            Respuesta TEXT,
            Fecha TIMESTAMP DEFAULT NOW(),
            Estado TEXT DEFAULT 'PENDIENTE',
            Fecha_Resolucion TIMESTAMP NULL,
            Fecha_Visto TIMESTAMP NULL
        )''')

        # 4. Tabla Auditoria
        c.execute('''CREATE TABLE IF NOT EXISTS Auditoria (
            id SERIAL PRIMARY KEY,
            Accion TEXT NOT NULL,
            Detalle TEXT,
            IP TEXT,
            Usuario TEXT,
            Fecha TIMESTAMP DEFAULT NOW()
        )''')

        # 5. Tabla Métricas
        c.execute('''CREATE TABLE IF NOT EXISTS Metricas_Sistema (
            id SERIAL PRIMARY KEY,
            Fecha DATE UNIQUE,
            Total_Usuarios INTEGER DEFAULT 0,
            Total_Evidencias INTEGER DEFAULT 0,
            Solicitudes_Pendientes INTEGER DEFAULT 0,
            Almacenamiento_MB REAL DEFAULT 0
        )''')

        # Crear Admin inicial SOLO si no existe ninguno Y se proporcionó INIT_ADMIN_PASSWORD en entorno
        c.execute("SELECT CI FROM Usuarios WHERE Tipo=0")
        if not c.fetchone():
            init_admin_pass = os.environ.get("INIT_ADMIN_PASSWORD", "").strip()
            init_admin_ci = os.environ.get("INIT_ADMIN_CI", "9999999999").strip()
            if len(init_admin_pass) >= 10:
                c.execute(
                    "INSERT INTO Usuarios (Nombre, Apellido, CI, Password, Tipo, Activo) VALUES (%s,%s,%s,%s,%s,%s)",
                    ('Admin', 'Sistema', init_admin_ci, get_password_hash(init_admin_pass), 0, 1)
                )
                print("✅ Usuario admin inicial creado desde variable de entorno")
            else:
                print("⚠️ No existe Admin en BD. Define INIT_ADMIN_PASSWORD (>=10 caracteres) para crear el inicial.")

        # Crear Bandeja Recuperados INACTIVA y con hash aleatorio inutilizable
        c.execute("SELECT CI FROM Usuarios WHERE CI='9999999990'")
        if not c.fetchone():
            c.execute(
                "INSERT INTO Usuarios (Nombre, Apellido, CI, Password, Tipo, Activo, Foto) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                ('Bandeja', 'Recuperados', '9999999990', get_password_hash(secrets.token_urlsafe(32)), 1, 0, '')
            )
            print("✅ Bandeja de Recuperados creada (cuenta desactivada para login)")

        conn.commit()
        print("✅ Base de datos Supabase inicializada correctamente.")
    except Exception as e:
        print(f"❌ Error inicializando Supabase: {e}")
    finally:
        if conn:
            conn.close()

# =========================================================================
# 3. FUNCIONES AUXILIARES
# =========================================================================

def registrar_auditoria(accion: str, detalle: str, usuario: str = "Sistema", ip: str = ""):
    """
    Registra una acción OBLIGANDO la hora de Ecuador como TEXTO PLANO.
    """
    conn = None
    try:
        fecha_obj = ahora_ecuador()
        fecha_str = fecha_obj.strftime("%Y-%m-%d %H:%M:%S")
        conn = get_db_connection()
        if conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO Auditoria (Accion, Detalle, Usuario, IP, Fecha)
                VALUES (%s, %s, %s, %s, %s)
            """, (accion, detalle, usuario, ip, fecha_str))
            conn.commit()
            print(f"📝 LOG REGISTRADO (EC): {accion} - {detalle}")
    except Exception as e:
        print(f"❌ Error en auditoria: {e}")
    finally:
        if conn:
            conn.close()

def calcular_hash(ruta: str) -> str:
    """Calcula hash SHA256 de un archivo"""
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def obtener_tamanio_archivo_kb(ruta: str) -> float:
    """Obtiene el tamaño de un archivo en KB"""
    try:
        return os.path.getsize(ruta) / 1024
    except:
        return 0

# --- REEMPLAZA TU FUNCIÓN 'identificar_rostro_aws' POR ESTA ---
def preparar_imagen_aws(ruta_imagen):
    """
    1. Lee la imagen (soporta AVIF si las librerías están instaladas).
    2. La convierte SIEMPRE a JPG (compatible con AWS).
    3. Comprime si pesa más de 5MB.
    """
    MAX_BYTES = 5242880 # 5 MB
    
    try:
        # Intentamos leer con OpenCV
        img = cv2.imread(ruta_imagen)
        
        # Si OpenCV falla (común con AVIF antiguos), intentamos con PIL (si está instalado)
        if img is None:
            try:
                from PIL import Image
                import numpy as np
                pil_img = Image.open(ruta_imagen).convert('RGB')
                img = np.array(pil_img) 
                # Convertir RGB (PIL) a BGR (OpenCV)
                img = img[:, :, ::-1].copy() 
            except ImportError:
                pass # Si no hay PIL, nos rendimos

        # Si después de todo no pudimos leer la imagen...
        if img is None:
            # Si es AVIF y no pudimos leerla, NO podemos mandarla cruda a AWS. Retornamos None o error.
            if ruta_imagen.lower().endswith('.avif'):
                print("⚠️ Error: No se pudo decodificar AVIF. Instala 'pillow-avif-plugin'.")
                return None
            # Si es JPG/PNG, mandamos crudo
            with open(ruta_imagen, 'rb') as f: return f.read()

        # COMPRESIÓN / CONVERSIÓN A JPG
        # Esto transforma el AVIF/WEBP/PNG a un JPG estándar que AWS sí entiende
        _, buffer = cv2.imencode('.jpg', img, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
        return buffer.tobytes()
        
    except Exception as e:
        print(f"⚠️ Error preparando imagen AWS: {e}")
        with open(ruta_imagen, 'rb') as f: return f.read()

def identificar_varios_rostros_aws(imagen_path: str, confidence_threshold: float = 70.0) -> List[str]:
    if not rekog: return []
    cedulas_encontradas = set()
    
    try:
        # 1. Cargar imagen con OpenCV (para recortes)
        img = cv2.imread(imagen_path)
        if img is None: return []
        height, width, _ = img.shape
        
        # 2. Obtener BYTES SEGUROS (Comprimidos si es necesario)
        image_bytes = preparar_imagen_aws(imagen_path)
            
        # 3. Detectar caras en la imagen (usando los bytes seguros)
        response_detect = rekog.detect_faces(Image={'Bytes': image_bytes})
        
        if not response_detect['FaceDetails']: return []

        # 4. Procesar cada cara
        for faceDetail in response_detect['FaceDetails']:
            bbox = faceDetail['BoundingBox']
            x = int(bbox['Left'] * width)
            y = int(bbox['Top'] * height)
            w = int(bbox['Width'] * width)
            h = int(bbox['Height'] * height)
            
            x, y = max(0, x), max(0, y)
            w, h = min(width - x, w), min(height - y, h)
            face_crop = img[y:y+h, x:x+w]
            if face_crop.size == 0: continue

            _, buffer = cv2.imencode('.jpg', face_crop)
            crop_bytes = buffer.tobytes()
            
            try:
                # AQUÍ ESTÁ EL CAMBIO CLAVE: MaxFaces=5 (Antes era 1)
                # Esto permite que si dos usuarios tienen la misma cara, AWS devuelva a ambos.
                search_res = rekog.search_faces_by_image(
                    CollectionId=COLLECTION_ID,
                    Image={'Bytes': crop_bytes},
                    MaxFaces=5, 
                    FaceMatchThreshold=confidence_threshold
                )
                
                # Ahora iteramos sobre TODAS las coincidencias encontradas para esa cara
                for match in search_res['FaceMatches']:
                    ced = match['Face'].get('ExternalImageId')
                    if ced: cedulas_encontradas.add(ced)
                    
            except: continue 

        return list(cedulas_encontradas)
    except Exception as e:
        print(f"Error IA Rostros: {e}")
        return []
    

# --- REEMPLAZA TU FUNCIÓN 'buscar_estudiantes_por_texto' POR ESTA VERSIÓN CON DEBUG VISUAL ---

def buscar_estudiantes_por_texto(imagen_path: str, cursor): # <--- Ahora recibe un cursor
    if not rekog: return [], []
    cedulas_encontradas = set()
    texto_leido_debug = []
    
    try:
        image_bytes = preparar_imagen_aws(imagen_path)
        response = rekog.detect_text(Image={'Bytes': image_bytes})
        
        palabras_sueltas = [t['DetectedText'].lower() for t in response.get('TextDetections', []) if t['Type'] == 'WORD']
        
        # --- USAMOS EL CURSOR 'cursor' RECIBIDO ---
        cursor.execute("SELECT Nombre, Apellido, CI FROM Usuarios WHERE Tipo=1")
        estudiantes = cursor.fetchall()
        
        for est in estudiantes:
            nombre_db = est.get('Nombre') or est.get('nombre')
            apellido_db = est.get('Apellido') or est.get('apellido')
            ci_db = est.get('CI') or est.get('ci')
            
            # Lógica de comparación...
            partes = nombre_db.lower().split() + apellido_db.lower().split()
            piezas_validas = {p for p in partes if len(p) > 2}
            
            coincidencias = 0
            for pieza in piezas_validas:
                if difflib.get_close_matches(pieza, palabras_sueltas, n=1, cutoff=0.8):
                    coincidencias += 1
            
            if coincidencias >= 2:
                cedulas_encontradas.add(ci_db)

    except Exception as e:
        print(f"⚠️ Error OCR: {e}")
        
    return list(cedulas_encontradas), texto_leido_debug

def coincidencia_difusa(partes_buscadas, palabras_en_imagen, umbral):
    """
    Verifica si TODAS las 'partes_buscadas' están presentes en 'palabras_en_imagen'
    con cierta tolerancia a errores (umbral).
    """
    aciertos = 0
    # Usamos una copia para no afectar búsquedas de otros estudiantes
    pool = palabras_en_imagen.copy()
    
    for parte in partes_buscadas:
        # Busca la palabra más parecida en la 'bolsa' de palabras de la imagen
        matches = difflib.get_close_matches(parte, pool, n=1, cutoff=umbral)
        if matches:
            aciertos += 1
            # Opcional: pool.remove(matches[0]) si quisieras evitar repetir palabras
            
    # Éxito si encontramos TODAS las partes (Ej: Encontró "Juan" Y encontró "Perez")
    return aciertos == len(partes_buscadas)
    
def calcular_estadisticas_reales() -> dict:
    conn = None # <--- 1. Inicializar en None
    try:
        conn = get_db_connection()
        c = conn.cursor()
        
        # 1. Contar usuarios activos (Estudiantes Tipo 1 activos)
        c.execute("SELECT COUNT(*) as total FROM Usuarios WHERE Tipo = 1 AND Activo = 1")
        fila_usuarios = c.fetchone()
        usuarios_activos = fila_usuarios['total'] if fila_usuarios else 0
        
        # 2. Contar evidencias y desglosar categorías (SOLO DE ESTUDIANTES)
        c.execute("""
            SELECT 
                COUNT(e.id) as total_general,
                COUNT(CASE WHEN e.Tipo_Archivo = 'imagen' THEN 1 END) as fotos,
                COUNT(CASE WHEN e.Tipo_Archivo = 'video' THEN 1 END) as videos,
                COUNT(CASE WHEN e.Tipo_Archivo = 'documento' THEN 1 END) as documentos,
                COUNT(CASE WHEN e.Tipo_Archivo = 'referencia' THEN 1 END) as referencias,
                COALESCE(SUM(e.Tamanio_KB), 0) as peso_total
            FROM Evidencias e
            JOIN Usuarios u ON e.CI_Estudiante = u.CI
            WHERE u.Tipo = 1
        """)
        fila_evidencias = c.fetchone()
        
        total_evidencias = fila_evidencias['total_general'] if fila_evidencias else 0
        desglose = {
            "fotos": fila_evidencias['fotos'] if fila_evidencias else 0,
            "videos": fila_evidencias['videos'] if fila_evidencias else 0,
            "documentos": fila_evidencias['documentos'] if fila_evidencias else 0,
            "referencias": fila_evidencias['referencias'] if fila_evidencias else 0,
            "total": total_evidencias
        }
        resultado_kb = fila_evidencias['peso_total'] if fila_evidencias else 0
        
        # Lógica de estimación
        total_kb = resultado_kb
        nota_almacenamiento = "Calculado exacto (Solo Estudiantes)"
        
        # Corrección para cuando hay archivos pero pesan 0
        if total_kb == 0 and total_evidencias > 0:
            total_kb = total_evidencias * 2500 

        tamanio_total_mb = total_kb / 1024
        
        # Costos (Basados solo en consumo de estudiantes)
        costo_rekognition = (total_evidencias / 1000) * 1.0
        costo_almacenamiento = (tamanio_total_mb / 1024) * 0.023
        
        # 4. Solicitudes pendientes
        c.execute("SELECT COUNT(*) as total FROM Solicitudes WHERE Estado = 'PENDIENTE'")
        fila_solicitudes = c.fetchone()
        solicitudes_pendientes = fila_solicitudes['total'] if fila_solicitudes else 0
        
        return {
            "usuarios_activos": usuarios_activos,
            "total_evidencias": total_evidencias,
            "almacenamiento_mb": round(tamanio_total_mb, 2),
            "almacenamiento_gb": round(tamanio_total_mb / 1024, 4),
            "costo_estimado_usd": {
                "rekognition": round(costo_rekognition, 2),
                "almacenamiento": round(costo_almacenamiento, 4),
                "total": round(costo_rekognition + costo_almacenamiento, 2)
            },
            "solicitudes_pendientes": solicitudes_pendientes,
            "nota": nota_almacenamiento,
            "desglose": desglose # <--- ESTO ES LO QUE FALTABA
        }
    except Exception as e:
        print(f"Error estadisticas: {e}")
        return {
            "usuarios_activos": 0, "total_evidencias": 0, 
            "almacenamiento_mb": 0, "almacenamiento_gb": 0,
            "solicitudes_pendientes": 0
        }
    finally: # <--- 3. AGREGAR EL CIERRE SEGURO
        if conn: conn.close()

# =========================================================================
# 4. CONFIGURACIÓN FASTAPI Y SEGURIDAD HTTP
# =========================================================================
ENABLE_DOCS = os.environ.get("ENABLE_DOCS", "false").lower() == "true"

app = FastAPI(
    title="Sistema Educativo Despertar",
    version="7.1-secure",
    docs_url="/docs" if ENABLE_DOCS else None,
    redoc_url="/redoc" if ENABLE_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_DOCS else None,
)

# Lista de dominios permitidos (configurable vía ALLOWED_ORIGINS)
_default_origins = (
    "https://www.uepdespertar-evidencias.work,"
    "https://uepdespertar-evidencias.work,"
    "https://proyecto-grado-karlos.vercel.app"
)
origins = [
    o.strip()
    for o in os.environ.get("ALLOWED_ORIGINS", _default_origins).split(",")
    if o.strip()
]
if os.environ.get("ALLOW_LOCALHOST_CORS", "false").lower() == "true":
    origins.extend(["http://localhost:5500", "http://127.0.0.1:5500"])

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
    expose_headers=["Content-Disposition"],
)

@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    import traceback
    error_msg = str(exc)

    # Imprimir el error solo en consola interna del servidor
    print(f"❌ Error Global no capturado: {error_msg}")
    traceback.print_exc()

    return JSONResponse(
        status_code=500,
        content={
            "status": "error",
            "mensaje": "Error interno del servidor o problemas de red. Por favor, inténtelo de nuevo más tarde."
        }
    )

@app.on_event("startup")
async def startup_event():
    print("\n" + "="*50)
    print("🚀 INICIANDO SERVIDOR - MODO PRODUCCIÓN SEGURO")
    print("="*50)

    try:
        init_db_completa()
        print("✅ Base de datos verificada.")

        try:
            limpieza_duplicados_startup()
        except Exception as e_limpieza:
            print(f"⚠️ Advertencia: La limpieza inicial falló: {e_limpieza}")

        crear_coleccion_rekognition()

    except Exception as e:
        print(f"❌ Error crítico en el inicio: {e}")

# =========================================================================
# 5. ENDPOINTS PRINCIPALES
# =========================================================================

@app.get("/")
def home():
    """Endpoint raíz del sistema (sin exponer detalles internos)"""
    return {
        "status": "online",
        "backend": "Sistema Educativo Despertar",
        "timestamp": ahora_ecuador().isoformat()
    }

@app.get("/health")
async def health_check():
    """Verificación de salud sin exponer estadísticas internas"""
    conn = get_db_connection()
    if conn is None:
        return JSONResponse(status_code=503, content={"status": "unhealthy"})
    try:
        c = conn.cursor()
        c.execute("SELECT 1")
        c.fetchone()
        conn.close()
        return JSONResponse(content={
            "status": "healthy",
            "timestamp": ahora_ecuador().isoformat()
        })
    except Exception as e:
        print(f"❌ Error health_check: {e}")
        return JSONResponse(status_code=503, content={"status": "unhealthy"})

@app.get("/verificar_sesion")
async def verificar_sesion(current_user: dict = Depends(get_current_user)):
    """Valida el token JWT en servidor y devuelve los datos autoritativos de sesión."""
    return JSONResponse({
        "autenticado": True,
        "datos": {
            "id": current_user["id"],
            "cedula": current_user["cedula"],
            "nombre": current_user["nombre"],
            "apellido": current_user["apellido"],
            "tipo": current_user["tipo"],
            "email": current_user["email"],
            "url_foto": firmar_url_b2(current_user["foto"]),
        }
    })

# =========================================================================
# 6. ENDPOINTS DE AUTENTICACIÓN
# =========================================================================

class TemaRequest(BaseModel):
    cedula: Optional[str] = None
    tema: int # 0 = Claro, 1 = Oscuro

@app.post("/actualizar_tema")
async def actualizar_tema(datos: TemaRequest, current_user: dict = Depends(get_current_user)):
    """Guarda si el usuario autenticado prefiere modo oscuro o claro"""
    conn = None
    try:
        tema_val = 1 if int(datos.tema) == 1 else 0
        # Un usuario solo puede actualizar su propia preferencia de tema
        cedula_objetivo = current_user["cedula"]
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor()
        c.execute("UPDATE Usuarios SET Tema = %s WHERE CI = %s", (tema_val, cedula_objetivo))
        conn.commit()
        return {"status": "ok", "mensaje": "Tema actualizado"}
    except Exception as e:
        print(f"❌ Error actualizar_tema: {e}")
        return JSONResponse({"status": "error", "mensaje": "No se pudo actualizar el tema."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.post("/iniciar_sesion")
async def iniciar_sesion(request: Request, cedula: str = Form(...), contrasena: str = Form(...)):
    """Inicio de sesión con JWT firmado y protección contra fuerza bruta."""
    ip_cliente = obtener_ip_cliente(request)
    cedula_limpia = cedula.strip()
    contrasena_limpia = contrasena.strip()

    # Rate limit: máx 15 intentos / 5 min por IP y 6 intentos / 5 min por cédula
    rate_limiter.check(f"login_ip:{ip_cliente}", limit=15, window_seconds=300)
    rate_limiter.check(f"login_ci:{cedula_limpia}", limit=6, window_seconds=300)

    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"autenticado": False, "mensaje": "Servicio temporalmente no disponible."}, status_code=503)
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("SELECT * FROM Usuarios WHERE CI = %s", (cedula_limpia,))
        u = c.fetchone()

        pass_db = (u.get('password') or u.get('Password')) if u else None

        if u and verify_password(contrasena_limpia, pass_db):
            estado_activo = u.get('Activo') if u.get('Activo') is not None else u.get('activo')
            if estado_activo is not None and int(estado_activo) == 0:
                registrar_auditoria("INTENTO_BLOQUEADO", "Usuario desactivado intentó ingresar", cedula_limpia, ip_cliente)
                return JSONResponse({"autenticado": False, "mensaje": "⛔ Tu cuenta ha sido desactivada. Contacta al administrador."}, status_code=403)

            nombre = u.get('Nombre') or u.get('nombre') or ''
            apellido = u.get('Apellido') or u.get('apellido') or ''
            nombre_completo = f"{nombre} {apellido}".strip()
            rol_num = int(u.get('Tipo') if u.get('Tipo') is not None else (u.get('tipo') if u.get('tipo') is not None else 1))
            foto_raw = u.get('url_foto') or u.get('Url_Foto') or u.get('Foto') or u.get('foto') or ""

            # Actualizar último acceso
            try:
                c.execute("UPDATE Usuarios SET Ultimo_Acceso = %s WHERE CI = %s", (ahora_ecuador(), cedula_limpia))
                conn.commit()
            except Exception:
                conn.rollback()

            token = crear_access_token(cedula=cedula_limpia, tipo=rol_num, nombre=nombre_completo)
            registrar_auditoria("INICIO_SESION", f"Acceso exitoso ({'Administrador' if rol_num == 0 else 'Estudiante'})", cedula_limpia, ip_cliente)

            datos_para_front = {
                "id": u.get('id') or u.get('ID'),
                "cedula": u.get('ci') or u.get('CI'),
                "nombre": nombre,
                "apellido": apellido,
                "url_foto": firmar_url_b2(foto_raw),
                "email": u.get('email') or u.get('Email') or "",
                "tipo": rol_num,
                "tema": u.get('Tema') or u.get('tema') or 0,
                "tutorial_visto": u.get('tutorial_visto') or u.get('TutorialVisto') or 0
            }

            return JSONResponse({
                "autenticado": True,
                "access_token": token,
                "token_type": "bearer",
                "datos": jsonable_encoder(datos_para_front)
            })
        else:
            registrar_auditoria("LOGIN_FALLIDO", f"Intento fallido con cédula/ID: {cedula_limpia}", "Sistema", ip_cliente)
            return JSONResponse({"autenticado": False, "mensaje": "Cédula o contraseña incorrectos."}, status_code=401)
    except HTTPException:
        raise
    except Exception as e:
        print(f"❌ Error login: {e}")
        return JSONResponse({"autenticado": False, "mensaje": "Error interno al iniciar sesión."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.post("/buscar_estudiante")
async def buscar_estudiante(
    cedula: str = Form(...),
    current_user: dict = Depends(get_current_user)
):
    """Devuelve perfil y galería; los estudiantes solo pueden consultar su propia cédula."""
    cedula_solicitada = cedula.strip()
    if current_user["tipo"] != 0 and cedula_solicitada != current_user["cedula"]:
        raise HTTPException(status_code=403, detail="No autorizado para consultar el perfil de otro usuario.")

    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Error de conexión con la base de datos."}, status_code=503)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT * FROM Usuarios WHERE CI = %s", (cedula_solicitada,))
        u = c.fetchone()

        if u:
            estado_activo = u.get('Activo') if u.get('Activo') is not None else u.get('activo')
            if estado_activo is not None and int(estado_activo) == 0:
                return JSONResponse({"status": "error", "mensaje": "Cuenta desactivada. Acceso denegado."}, status_code=403)

            foto_raw = u.get('url_foto') or u.get('Url_Foto') or u.get('Foto') or u.get('foto') or ""
            datos = {
                "id": u.get('id') or u.get('ID'),
                "cedula": u.get('ci') or u.get('CI'),
                "nombre": u.get('nombre') or u.get('Nombre'),
                "apellido": u.get('apellido') or u.get('Apellido'),
                "url_foto": firmar_url_b2(foto_raw),
                "email": u.get('email') or u.get('Email') or "",
                "tipo": u.get('tipo') if u.get('tipo') is not None else u.get('Tipo'),
                "tema": u.get('Tema') or u.get('tema') or 0,
                "galeria": []
            }

            c.execute(
                "SELECT * FROM Evidencias WHERE CI_Estudiante = %s AND Tipo_Archivo != 'referencia' AND Estado = 1 ORDER BY id DESC",
                (cedula_solicitada,)
            )
            evidencias = c.fetchall()
            if evidencias:
                datos['galeria'] = [firmar_fila_evidencia(row) for row in evidencias]

            return JSONResponse({"status": "ok", "encontrado": True, "datos": jsonable_encoder(datos)})

        return JSONResponse({"status": "error", "mensaje": "Usuario no encontrado"}, status_code=404)

    except HTTPException:
        raise
    except Exception as e:
        print(f"❌ Error crítico en buscar_estudiante: {e}")
        return JSONResponse({"status": "error", "mensaje": "Error interno al consultar el perfil."}, status_code=500)
    finally:
        if conn:
            conn.close()

class FotoPerfilRequest(BaseModel):
    cedula: str
    url_foto: str

@app.post("/establecer_foto_perfil")
async def establecer_foto_perfil(datos: FotoPerfilRequest, admin_user: dict = Depends(require_admin)):
    """Endpoint exclusivo para Admin: elige la foto principal del estudiante."""
    conn = None
    try:
        url_limpia = normalizar_url_b2(datos.url_foto.strip())
        if url_limpia and not (url_limpia.startswith("https://") and "backblazeb2.com" in url_limpia):
            return JSONResponse({"status": "error", "mensaje": "URL de foto no permitida."}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Sin BD"}, status_code=500)
        c = conn.cursor()
        c.execute("UPDATE Usuarios SET Foto = %s WHERE CI = %s", (url_limpia, datos.cedula.strip()))
        conn.commit()
        registrar_auditoria("FOTO_PERFIL", f"Actualizó foto de perfil de {datos.cedula.strip()}", admin_user["cedula"])
        return JSONResponse({"status": "ok", "mensaje": "Foto de perfil actualizada"})
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error establecer_foto_perfil: {e}")
        return JSONResponse({"status": "error", "mensaje": "No se pudo actualizar la foto de perfil."}, status_code=500)
    finally:
        if conn:
            conn.close()
    
# =========================================================================
# 7. ENDPOINTS DE GESTIÓN DE USUARIOS
# =========================================================================

@app.post("/registrar_usuario")
async def registrar_usuario(
    nombre: str = Form(...),
    apellido: str = Form(...),
    cedula: str = Form(...),
    contrasena: str = Form(...),
    tipo_usuario: int = Form(...),
    foto: UploadFile = File(...),
    admin_user: dict = Depends(require_admin)
):
    """Registra un nuevo usuario (solo Administrador autenticado)."""
    temp_dir = None
    conn = None
    try:
        cedula = cedula.strip()
        contrasena = contrasena.strip()
        nombre = nombre.strip()
        apellido = apellido.strip()

        if not cedula or not contrasena or not nombre or not apellido:
            return JSONResponse(content={"error": "Todos los campos son requeridos"}, status_code=400)

        if len(cedula) != 10 or not cedula.isdigit():
            return JSONResponse(content={"error": "La cédula debe tener 10 dígitos numéricos"}, status_code=400)

        if len(contrasena) < 6:
            return JSONResponse(content={"error": "La contraseña debe tener al menos 6 caracteres"}, status_code=400)

        if int(tipo_usuario) not in (0, 1):
            return JSONResponse(content={"error": "Rol de usuario inválido"}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse(content={"error": "Error de conexión a la base de datos"}, status_code=500)

        c = conn.cursor()
        c.execute("SELECT CI FROM Usuarios WHERE CI = %s", (cedula,))
        if c.fetchone():
            return JSONResponse(content={"error": "Usuario ya existe en el sistema"}, status_code=409)

        # Validar y guardar imagen de forma segura
        temp_dir = tempfile.mkdtemp()
        foto_path, nombre_limpio = guardar_upload_seguro(
            foto, temp_dir, ALLOWED_IMAGE_EXTS, MAX_IMAGE_BYTES, solo_imagen=True
        )

        if not s3_client:
            return JSONResponse(content={"error": "Almacenamiento en nube no disponible"}, status_code=500)

        timestamp = int(ahora_ecuador().timestamp())
        nombre_nube = f"perfiles/{cedula}_{timestamp}_{nombre_limpio}"
        try:
            url_foto = subir_archivo_b2(foto_path, nombre_nube)
            print(f"✅ Foto subida a S3: {url_foto}")
        except Exception as e_s3:
            print(f"❌ Error subiendo a S3: {e_s3}")
            return JSONResponse(content={"error": "Error al subir la foto a la nube."}, status_code=502)

        hashed_password = get_password_hash(contrasena)
        fecha_str = ahora_ecuador().strftime("%Y-%m-%d %H:%M:%S")

        c.execute("""
            INSERT INTO Usuarios
            (Nombre, Apellido, CI, Password, Tipo, Foto, Activo, Fecha_Registro)
            VALUES (%s, %s, %s, %s, %s, %s, 1, %s)
        """, (nombre, apellido, cedula, hashed_password, int(tipo_usuario), url_foto, fecha_str))

        if int(tipo_usuario) == 1 and rekog:
            try:
                image_bytes = preparar_imagen_aws(foto_path)
                if image_bytes:
                    rekog.index_faces(
                        CollectionId=COLLECTION_ID,
                        Image={'Bytes': image_bytes},
                        ExternalImageId=cedula,
                        MaxFaces=1,
                        QualityFilter='AUTO'
                    )
                    print(f"✅ Rostro indexado en AWS para estudiante {cedula}")
            except Exception as e_rek:
                print(f"⚠️ Error indexando rostro en AWS: {e_rek}")

        conn.commit()

        tipo_txt = "Administrador" if int(tipo_usuario) == 0 else "Estudiante"
        registrar_auditoria(
            "REGISTRO_USUARIO",
            f"Admin ({admin_user['cedula']}) creó al usuario: {nombre} {apellido} (CI: {cedula}) como {tipo_txt}",
            admin_user["cedula"]
        )

        return JSONResponse(content={
            "status": "ok",
            "mensaje": f"Usuario {nombre} {apellido} registrado correctamente.",
            "url_foto": firmar_url_b2(url_foto)
        })

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error en registrar_usuario: {e}")
        return JSONResponse(content={"error": "Error interno del servidor al registrar usuario."}, status_code=500)
    finally:
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
        if conn:
            conn.close()

@app.post("/cambiar_estado_usuario")
async def cambiar_estado_usuario(
    datos: EstadoUsuarioRequest,
    admin_user: dict = Depends(require_admin)
):
    """Activa/desactiva usuario (solo Admin). Protege a Admins con Clave Suprema."""
    conn = None
    try:
        cedula_objetivo = datos.cedula.strip()
        nuevo_estado = 1 if int(datos.activo) == 1 else 0

        if cedula_objetivo == admin_user["cedula"] and nuevo_estado == 0:
            return JSONResponse(content={"error": "No puedes desactivar tu propia cuenta en sesión."}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse(content={"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT Tipo, Nombre, Apellido FROM Usuarios WHERE CI = %s", (cedula_objetivo,))
        target_user = c.fetchone()
        if not target_user:
            return JSONResponse(content={"error": "Usuario no encontrado"}, status_code=404)

        tipo_usuario = target_user.get('Tipo') if target_user.get('Tipo') is not None else target_user.get('tipo')

        if int(tipo_usuario) == 0 and nuevo_estado == 0:
            if not verificar_clave_suprema(datos.clave_maestra):
                return JSONResponse(
                    content={"error": "⛔ Acceso Denegado: Se requiere la Clave Suprema para desactivar a un Administrador."},
                    status_code=403
                )

        fecha_desactivacion = ahora_ecuador() if nuevo_estado == 0 else None
        c.execute("""
            UPDATE Usuarios
            SET Activo = %s, Fecha_Desactivacion = %s
            WHERE CI = %s
            RETURNING Nombre, Apellido
        """, (nuevo_estado, fecha_desactivacion, cedula_objetivo))

        user = c.fetchone()
        conn.commit()

        u_nombre = user.get('Nombre') or user.get('nombre')
        u_apellido = user.get('Apellido') or user.get('apellido')
        nombre_completo = f"{u_nombre} {u_apellido}"
        estado_texto = "activada" if nuevo_estado == 1 else "desactivada"
        registrar_auditoria("CAMBIO_ESTADO", f"Cuenta de {nombre_completo} ({cedula_objetivo}) {estado_texto}", admin_user["cedula"])

        return JSONResponse(content={"mensaje": "OK", "nombre": nombre_completo})

    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error cambiando estado: {e}")
        return JSONResponse(content={"error": "Error interno al cambiar el estado del usuario."}, status_code=500)
    finally:
        if conn:
            conn.close()

class EditarUsuarioRequest(BaseModel):
    cedula_original: str
    nombre: str
    apellido: str
    nueva_cedula: str
    tipo: int
    clave_maestra: str

@app.post("/editar_usuario")
async def editar_usuario(
    datos: EditarUsuarioRequest,
    admin_user: dict = Depends(require_admin)
):
    """Edita los datos de un usuario tras verificar sesión Admin y Clave Suprema."""
    conn = None
    try:
        if not verificar_clave_suprema(datos.clave_maestra):
            return JSONResponse(
                content={"error": "⛔ Acceso Denegado: Clave Suprema incorrecta."},
                status_code=403
            )

        cedula_orig = datos.cedula_original.strip()
        nueva_ced = datos.nueva_cedula.strip()
        if len(nueva_ced) != 10 or not nueva_ced.isdigit():
            return JSONResponse(content={"error": "La nueva cédula debe tener 10 dígitos numéricos."}, status_code=400)
        if int(datos.tipo) not in (0, 1):
            return JSONResponse(content={"error": "Rol de usuario inválido."}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse(content={"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        if cedula_orig != nueva_ced:
            c.execute("SELECT CI FROM Usuarios WHERE CI = %s", (nueva_ced,))
            if c.fetchone():
                return JSONResponse(
                    content={"error": "La nueva cédula ya está registrada para otro usuario."},
                    status_code=409
                )

            c.execute("UPDATE Evidencias SET CI_Estudiante = %s WHERE CI_Estudiante = %s", (nueva_ced, cedula_orig))
            c.execute("UPDATE Solicitudes SET CI_Solicitante = %s WHERE CI_Solicitante = %s", (nueva_ced, cedula_orig))

        c.execute("""
            UPDATE Usuarios
            SET Nombre = %s,
                Apellido = %s,
                CI = %s,
                Tipo = %s
            WHERE CI = %s
        """, (datos.nombre.strip(), datos.apellido.strip(), nueva_ced, int(datos.tipo), cedula_orig))

        detalle = f"Editó usuario {cedula_orig} -> {nueva_ced} ({datos.nombre.strip()} {datos.apellido.strip()})"
        fecha_str = ahora_ecuador().strftime("%Y-%m-%d %H:%M:%S")
        c.execute("""
            INSERT INTO Auditoria (Accion, Detalle, Usuario, Fecha)
            VALUES (%s, %s, %s, %s)
        """, ("EDICION_USUARIO", detalle, admin_user["cedula"], fecha_str))

        conn.commit()
        return JSONResponse({"status": "ok", "mensaje": "Usuario actualizado correctamente"})

    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error editando usuario: {e}")
        return JSONResponse(content={"error": "Error interno al editar el usuario."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.delete("/eliminar_usuario/{cedula}")
async def eliminar_usuario(
    cedula: str,
    admin_cedula: Optional[str] = Form(None),
    admin_pass: str = Form(...),
    admin_user: dict = Depends(require_admin)
):
    conn = None
    try:
        cedula_objetivo = cedula.strip()
        if cedula_objetivo == admin_user["cedula"]:
            return JSONResponse({"error": "No puedes eliminar tu propia cuenta en sesión."}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        # Verificar contraseña contra el Administrador autenticado en el JWT
        c.execute("SELECT Tipo, Password FROM Usuarios WHERE CI = %s", (admin_user["cedula"],))
        admin = c.fetchone()
        admin_tipo = (admin.get('Tipo') if admin.get('Tipo') is not None else admin.get('tipo')) if admin else None
        admin_hash = (admin.get('Password') or admin.get('password')) if admin else None

        if not admin or int(admin_tipo) != 0 or not verify_password(admin_pass.strip(), admin_hash):
            return JSONResponse({"error": "Credenciales de administrador inválidas o sin permisos"}, status_code=403)

        c.execute("SELECT Url_Archivo, Hash FROM Evidencias WHERE CI_Estudiante = %s", (cedula_objetivo,))
        evidencias = c.fetchall()

        if s3_client and BUCKET_NAME:
            for ev in evidencias:
                url = ev.get('Url_Archivo') or ev.get('url_archivo')
                hash_arch = ev.get('Hash') or ev.get('hash')
                if not url or not hash_arch:
                    continue

                c.execute("SELECT COUNT(*) as total FROM Evidencias WHERE Hash = %s AND CI_Estudiante != %s", (hash_arch, cedula_objetivo))
                count_res = c.fetchone()
                en_uso_por_otros = count_res['total'] if count_res else 0

                if en_uso_por_otros == 0:
                    file_key = extraer_key_b2(url)
                    if file_key:
                        try:
                            s3_client.delete_object(Bucket=BUCKET_NAME, Key=file_key)
                        except Exception as e:
                            print(f"⚠️ No se pudo borrar archivo B2: {e}")

        c.execute("DELETE FROM Evidencias WHERE CI_Estudiante = %s", (cedula_objetivo,))

        c.execute("SELECT Foto FROM Usuarios WHERE CI = %s", (cedula_objetivo,))
        usuario = c.fetchone()
        if usuario:
            url_foto = usuario.get('Foto') or usuario.get('foto')
            foto_key = extraer_key_b2(url_foto)
            if foto_key and s3_client and BUCKET_NAME:
                try:
                    s3_client.delete_object(Bucket=BUCKET_NAME, Key=foto_key)
                except Exception as e:
                    print(f"⚠️ No se pudo borrar foto perfil B2: {e}")

        c.execute("DELETE FROM Usuarios WHERE CI = %s", (cedula_objetivo,))
        conn.commit()

        registrar_auditoria("ELIMINACION_USUARIO", f"Admin (CI: {admin_user['cedula']}) eliminó al usuario {cedula_objetivo}", admin_user["cedula"])
        return JSONResponse({"mensaje": "Usuario y sus datos exclusivos eliminados correctamente. Evidencias compartidas protegidas."})

    except Exception as e:
        import traceback
        print(f"❌ Error eliminando usuario completo: {traceback.format_exc()}")
        if conn:
            conn.rollback()
        return JSONResponse({"error": "Error interno al eliminar el usuario."}, status_code=500)
    finally:
        if conn:
            conn.close()
    
# =========================================================================
# 8. ENDPOINTS DE EVIDENCIAS
# =========================================================================

def garantizar_limite_storage(ruta_archivo, limite_mb=1000):
    """
    V3.0 - Optimización TOTAL:
    - Imágenes: Se redimensionan a Full HD (max 1600px) y calidad web (85%).
    - Videos: Se comprimen si pesan más de 1GB.
    """
    try:
        peso_actual_mb = os.path.getsize(ruta_archivo) / (1024 * 1024)
        ext = os.path.splitext(ruta_archivo)[1].lower()
        
        # --- 1. OPTIMIZACIÓN DE IMÁGENES (CRÍTICO PARA LIGHTHOUSE) ---
        if ext in ['.jpg', '.jpeg', '.png', '.webp', '.bmp']:
            try:
                # Leer imagen
                img = cv2.imread(ruta_archivo)
                if img is None: return ruta_archivo # Si falla, devolver original

                height, width = img.shape[:2]
                max_dimension = 1600 # 1600px es perfecto para web (buena calidad, poco peso)
                
                # Solo redimensionar si es más grande que el límite
                if width > max_dimension or height > max_dimension:
                    scale = max_dimension / max(width, height)
                    new_w = int(width * scale)
                    new_h = int(height * scale)
                    img = cv2.resize(img, (new_w, new_h), interpolation=cv2.INTER_AREA)
                    
                    # Guardar imagen optimizada
                    dir_name = os.path.dirname(ruta_archivo)
                    base_name = os.path.splitext(os.path.basename(ruta_archivo))[0] + "_web.jpg"
                    ruta_optimizada = os.path.join(dir_name, base_name)
                    
                    # Compresión JPG Calidad 85
                    cv2.imwrite(ruta_optimizada, img, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
                    
                    if os.path.exists(ruta_optimizada):
                        # Reemplazamos: borramos la original pesada y devolvemos la nueva
                        try: os.remove(ruta_archivo)
                        except: pass
                        print(f"✅ Imagen optimizada: {base_name}")
                        return ruta_optimizada
                
                return ruta_archivo # Si era pequeña, se devuelve tal cual

            except Exception as e_img:
                print(f"⚠️ Error optimizando imagen (se usará original): {e_img}")
                return ruta_archivo

        # --- 2. OPTIMIZACIÓN DE VIDEOS (SOLO SI SON GIGANTES) ---
        if peso_actual_mb <= limite_mb:
            return ruta_archivo 
            
        print(f"⚠️ Video gigante ({peso_actual_mb:.2f} MB). Comprimiendo...")
        dir_name = os.path.dirname(ruta_archivo)
        base_name = os.path.basename(ruta_archivo)
        ruta_comprimida = os.path.join(dir_name, f"compressed_{base_name}")
        
        if ext in ['.mp4', '.avi', '.mov', '.mkv']:
            cap = cv2.VideoCapture(ruta_archivo)
            width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
            height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
            scale = 0.5 if width > 1920 else 0.7
            new_w, new_h = int(width * scale), int(height * scale)
            fourcc = cv2.VideoWriter_fourcc(*'mp4v')
            out = cv2.VideoWriter(ruta_comprimida, fourcc, 24, (new_w, new_h))
            while True:
                ret, frame = cap.read()
                if not ret: break
                frame_b = cv2.resize(frame, (new_w, new_h))
                out.write(frame_b)
            cap.release()
            out.release()
            
            if os.path.exists(ruta_comprimida):
                shutil.move(ruta_comprimida, ruta_archivo)
                return ruta_archivo
                
    except Exception as e:
        print(f"⚠️ Error general en optimización: {e}")
    
    return ruta_archivo

# =========================================================================
# 1. FUNCIÓN DE SEGUNDO PLANO PARA VIDEOS (No bloquea el navegador)
# =========================================================================
def procesar_video_largo_background(path: str, url_final: str, file_hash: str, tamanio_kb: float, nombre_original: str, temp_dir_path: str):
    print(f"🚀 [BACKGROUND] Iniciando análisis profundo de video: {nombre_original}")
    conn = None
    try:
        cedulas_detectadas = set()
        if rekog:
            cap = cv2.VideoCapture(path)
            fps = cap.get(cv2.CAP_PROP_FPS)
            if fps == 0 or np.isnan(fps): fps = 30.0 
            
            total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
            
            # Analiza 1 frame por cada 1.5 segundos exactos para máxima precisión
            salto_base = int(fps * 1.5) 
            frame_count = 0
            frames_enviados_aws = 0
            MAX_FRAMES_AWS = 120 # Presupuesto masivo para videos largos
            historial_previo = None
            umbral_cambio_escena = 0.25 # Sensibilidad alta
            
            while cap.isOpened() and frames_enviados_aws < MAX_FRAMES_AWS and frame_count <= total_frames:
                cap.set(cv2.CAP_PROP_POS_FRAMES, frame_count)
                ret, frame = cap.read()
                if not ret: break 
                    
                frame_pequeno = cv2.resize(frame, (160, 120))
                gris = cv2.cvtColor(frame_pequeno, cv2.COLOR_BGR2GRAY)
                hist_actual = cv2.calcHist([gris], [0], None, [256], [0, 256])
                cv2.normalize(hist_actual, hist_actual)
                
                enviar_a_aws = False
                if historial_previo is None:
                    enviar_a_aws = True
                else:
                    similitud = cv2.compareHist(historial_previo, hist_actual, cv2.HISTCMP_CORREL)
                    if similitud < (1.0 - umbral_cambio_escena):
                        enviar_a_aws = True
                        
                # Forzar chequeo cada 15 segundos por si acaso
                if frame_count > 0 and (frame_count % int(fps * 15) == 0):
                    enviar_a_aws = True
                
                if enviar_a_aws:
                    with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
                        h, w = frame.shape[:2]
                        if w > 1280:
                            scale = 1280 / w
                            frame = cv2.resize(frame, (1280, int(h * scale)))
                        _, buffer = cv2.imencode('.jpg', frame, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
                        tmp.write(buffer.tobytes())
                        tmp_path = tmp.name
                        
                    try:
                        rostros_f = identificar_varios_rostros_aws(tmp_path)
                        if rostros_f: cedulas_detectadas.update(rostros_f)
                        frames_enviados_aws += 1
                        historial_previo = hist_actual 
                    except: pass
                    finally:
                        if os.path.exists(tmp_path): os.remove(tmp_path)
                
                frame_count += salto_base
                
            cap.release()
            print(f"✅ [BACKGROUND] IA completada. AWS Calls: {frames_enviados_aws}/{MAX_FRAMES_AWS}")

        # Guardado seguro en Base de Datos abriendo una NUEVA conexión para evitar error SSL
        conn = get_db_connection()
        if conn:
            c = conn.cursor(cursor_factory=RealDictCursor)
            if cedulas_detectadas:
                for ced in cedulas_detectadas:
                    c.execute("SELECT Nombre, Apellido, Tipo FROM Usuarios WHERE CI=%s", (ced,))
                    u = c.fetchone()
                    if u and (u.get('Tipo') or u.get('tipo')) == 1:
                        c.execute("SELECT id FROM Evidencias WHERE CI_Estudiante = %s AND Hash = %s", (ced, file_hash))
                        if not c.fetchone():
                            c.execute("""
                                INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente) 
                                VALUES (%s, %s, %s, 1, 'video', %s, 1)
                            """, (ced, url_final, file_hash, tamanio_kb))
            else:
                c.execute("SELECT id FROM Evidencias WHERE Hash = %s AND CI_Estudiante = 'PENDIENTE'", (file_hash,))
                if not c.fetchone():
                    c.execute("""
                        INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente) 
                        VALUES ('PENDIENTE', %s, %s, 1, 'video', %s, 0)
                    """, (url_final, file_hash, tamanio_kb))
                
                # Conservamos tu auditoría exacta para videos sin rostros
                registrar_auditoria("SUBIDA_IA_PENDIENTE", f"Archivo '{nombre_original}' enviado a Pendientes (Sin rostro/Duplicado)", "Sistema IA")
            
            conn.commit()
            print(f"✅ [BACKGROUND] Asignación en BD completada para {nombre_original}.")

    except Exception as e:
        print(f"❌ [BACKGROUND] Error fatal: {e}")
    finally:
        if conn: conn.close()
        # LIMPIEZA FINAL DEL ARCHIVO TEMPORAL
        if temp_dir_path and os.path.exists(temp_dir_path):
            shutil.rmtree(temp_dir_path, ignore_errors=True)

# =========================================================================
# 2. ENDPOINT PRINCIPAL DE SUBIDA (Fotos rápidas, Videos al Background)
# =========================================================================
@app.post("/subir_evidencia_ia")
def subir_evidencia_ia(
    background_tasks: BackgroundTasks,
    archivo: UploadFile = File(...),
    admin_user: dict = Depends(require_admin)
):
    temp_dir = None
    conn = None
    try:
        temp_dir = tempfile.mkdtemp()
        path, nombre_limpio = guardar_upload_seguro(
            archivo, temp_dir, ALLOWED_EVIDENCE_EXTS, MAX_EVIDENCE_BYTES, solo_imagen=False
        )
        nombre_original = nombre_limpio
        print(f"📥 Procesando entrada: {nombre_original}")

        file_hash = calcular_hash(path)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Error de BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT Url_Archivo, Tamanio_KB FROM Evidencias WHERE Hash = %s LIMIT 1", (file_hash,))
        ev_existente = c.fetchone()

        url_final = ""
        tamanio_kb = 0
        archivo_reutilizado = False

        ext = os.path.splitext(nombre_limpio)[1].lower()
        es_imagen = ext in ALLOWED_IMAGE_EXTS
        es_video = ext in ALLOWED_VIDEO_EXTS
        tipo_archivo = "video" if es_video else ("imagen" if es_imagen else "documento")

        if ev_existente:
            url_final = ev_existente.get('Url_Archivo') or ev_existente.get('url_archivo')
            tamanio_kb = ev_existente.get('Tamanio_KB') or ev_existente.get('tamanio_kb') or 0
            archivo_reutilizado = True
            path_procesado = path
            print(f"♻️ Hash detectado. Reutilizando URL para re-análisis IA: {url_final}")
        else:
            path_procesado = garantizar_limite_storage(path)
            tamanio_kb = os.path.getsize(path_procesado) / 1024
            timestamp = int(ahora_ecuador().timestamp())
            nombre_nube = f"evidencias/{timestamp}_{nombre_limpio}"
            url_final = subir_archivo_b2(path_procesado, nombre_nube)

        if es_video:
            background_tasks.add_task(procesar_video_largo_background, path_procesado, url_final, file_hash, tamanio_kb, nombre_original, temp_dir)
            conn.close()
            conn = None
            temp_dir = None  # Lo limpia el background task
            return JSONResponse({"status": "exito", "mensaje": "🎬 Video recibido. La IA lo está analizando en segundo plano."})

        elif es_imagen:
            cedulas_detectadas = set()
            try:
                rostros = identificar_varios_rostros_aws(path_procesado)
                cedulas_detectadas.update(rostros)
                textos_ceds, _ = buscar_estudiantes_por_texto(path_procesado, c)
                cedulas_detectadas.update(textos_ceds)
            except Exception as e:
                print(f"Error IA Imagen: {e}")

            asignados_nuevos = []
            ya_asignados = []

            if cedulas_detectadas:
                for ced in cedulas_detectadas:
                    c.execute("SELECT Nombre, Apellido, Tipo FROM Usuarios WHERE CI=%s", (ced,))
                    u = c.fetchone()
                    if u and (u.get('Tipo') or u.get('tipo')) == 1:
                        nombre_completo = f"{u.get('Nombre') or u.get('nombre')} {u.get('Apellido') or u.get('apellido')}"
                        c.execute("SELECT id FROM Evidencias WHERE CI_Estudiante=%s AND Hash=%s", (ced, file_hash))
                        if not c.fetchone():
                            c.execute("""
                                INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
                                VALUES (%s, %s, %s, 1, 'imagen', %s, 1)
                            """, (ced, url_final, file_hash, tamanio_kb))
                            asignados_nuevos.append(nombre_completo)
                        else:
                            ya_asignados.append(nombre_completo)

                if asignados_nuevos:
                    msg = f"✅ Imagen asignada a nuevos estudiantes: {', '.join(asignados_nuevos)}."
                    if ya_asignados:
                        msg += f" (Ya la tenían: {', '.join(ya_asignados)})"
                    status = "exito"
                elif ya_asignados:
                    msg = f"♻️ Archivo analizado, pero todos los rostros ya tenían esta evidencia: {', '.join(ya_asignados)}."
                    status = "exito"
                else:
                    msg = "⚠️ No se detectó a ningún alumno registrado. Guardada en Pendientes."
                    status = "alerta"
            else:
                if not archivo_reutilizado:
                    c.execute("""
                        INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
                        VALUES ('PENDIENTE', %s, %s, 1, 'imagen', %s, 0)
                    """, (url_final, file_hash, tamanio_kb))
                    msg = "⚠️ Sin rostros. Guardada en 'Pendientes'."
                    status = "alerta"
                    registrar_auditoria("SUBIDA_IA_PENDIENTE", f"Archivo '{nombre_original}' enviado a Pendientes", admin_user["cedula"])
                else:
                    msg = "⚠️ Sin rostros detectados. La imagen original se mantiene en la BD sin cambios."
                    status = "alerta"

            conn.commit()
            return JSONResponse({"status": status, "mensaje": msg})

        else:
            if not archivo_reutilizado:
                c.execute("""
                    INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
                    VALUES ('PENDIENTE', %s, %s, 1, %s, %s, 0)
                """, (url_final, file_hash, tipo_archivo, tamanio_kb))
                conn.commit()
                registrar_auditoria("SUBIDA_IA_PENDIENTE", f"Archivo '{nombre_original}' enviado a Pendientes", admin_user["cedula"])
                msg = "📄 Documento guardado en 'Pendientes'. Requiere asignación manual."
            else:
                msg = "📄 El documento ya estaba registrado en el sistema."

            return JSONResponse({"status": "alerta", "mensaje": msg})

    except HTTPException:
        raise
    except Exception as e:
        print(f"❌ Error subir_evidencia_ia: {e}")
        return JSONResponse({"status": "error", "mensaje": "Error interno al procesar la evidencia."}, status_code=500)
    finally:
        if conn:
            conn.close()
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)

@app.post("/subir_manual")
async def subir_manual(
    cedulas: str = Form(...),
    archivo: UploadFile = File(...),
    admin_user: dict = Depends(require_admin)
):
    """Sube una evidencia manualmente (solo Admin autenticado, con validación segura)."""
    temp_dir = None
    conn = None
    try:
        lista_cedulas = [c.strip() for c in cedulas.split(",") if c.strip()]
        if not lista_cedulas:
            return JSONResponse(content={"status": "error", "mensaje": "Debe especificar al menos una cédula"}, status_code=400)

        temp_dir = tempfile.mkdtemp()
        path, nombre_limpio = guardar_upload_seguro(
            archivo, temp_dir, ALLOWED_EVIDENCE_EXTS, MAX_EVIDENCE_BYTES, solo_imagen=False
        )

        file_hash = calcular_hash(path)
        conn = get_db_connection()
        if not conn:
            return JSONResponse(content={"status": "error", "mensaje": "Error de BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT Url_Archivo, Tamanio_KB FROM Evidencias WHERE Hash = %s LIMIT 1", (file_hash,))
        evidencia_existente = c.fetchone()

        url_final = ""
        tamanio_kb = 0
        reutilizado = False

        if evidencia_existente:
            url_final = evidencia_existente.get('Url_Archivo') or evidencia_existente.get('url_archivo')
            tamanio_kb = evidencia_existente.get('Tamanio_KB') or evidencia_existente.get('tamanio_kb') or 0
            reutilizado = True
            print(f"♻️ Archivo existente detectado. Reutilizando URL: {url_final}")
        else:
            path_procesado = garantizar_limite_storage(path)
            tamanio_kb = os.path.getsize(path_procesado) / 1024
            nombre_nube = f"evidencias/manual_{int(ahora_ecuador().timestamp())}_{nombre_limpio}"
            url_final = subir_archivo_b2(path_procesado, nombre_nube)

        count = 0
        omitidos = 0
        ext = os.path.splitext(nombre_limpio)[1].lower()
        es_video = ext in ALLOWED_VIDEO_EXTS
        tipo_archivo = "video" if es_video else ("documento" if ext in ALLOWED_DOC_EXTS else "imagen")

        for ced in lista_cedulas:
            c.execute("SELECT id FROM Evidencias WHERE CI_Estudiante=%s AND Hash=%s", (ced, file_hash))
            ya_lo_tiene = c.fetchone()
            if not ya_lo_tiene:
                c.execute("SELECT CI FROM Usuarios WHERE CI=%s", (ced,))
                if c.fetchone():
                    c.execute("""
                        INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
                        VALUES (%s, %s, %s, 1, %s, %s, 0)
                    """, (ced, url_final, file_hash, tipo_archivo, tamanio_kb))
                    count += 1
            else:
                omitidos += 1

        conn.commit()

        if count > 0:
            msg = f"✅ Éxito: Archivo asignado a {count} estudiante(s)."
            if reutilizado:
                msg += " (Archivo reutilizado sin resubir)."
            registrar_auditoria("SUBIDA_MANUAL", f"Admin asignó '{nombre_limpio}' a {count} usuarios.", admin_user["cedula"])
            return JSONResponse({"status": "ok", "mensaje": msg})
        elif omitidos > 0:
            return JSONResponse({"status": "alerta", "mensaje": "⚠️ Los estudiantes seleccionados ya tenían este archivo asignado."})
        else:
            return JSONResponse({"status": "error", "mensaje": "No se pudo asignar a ningún estudiante válido."}, status_code=400)

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error en subir_manual: {e}")
        return JSONResponse({"status": "error", "mensaje": "Error interno al subir la evidencia."}, status_code=500)
    finally:
        if conn:
            conn.close()
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
    
# =========================================================================
# 9. ENDPOINTS DE BACKUP Y MANTENIMIENTO
# =========================================================================

@app.get("/crear_backup")
async def crear_backup(admin_user: dict = Depends(require_admin)):
    """Genera un archivo SQL con los datos REALES de Supabase (solo Admin)."""
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse(content={"error": "Error de conexión a BD"}, status_code=500)

        conn.cursor_factory = None
        c = conn.cursor()

        output = io.StringIO()
        output.write(f"-- RESPALDO SISTEMA DESPERTAR --\n")
        output.write(f"-- FECHA: {ahora_ecuador()} --\n\n")

        tablas = ['Usuarios', 'Evidencias', 'Solicitudes', 'Auditoria', 'Metricas_Sistema']

        for tabla in tablas:
            try:
                c.execute(f"SELECT * FROM {tabla}")
                filas = c.fetchall()

                if c.description:
                    columnas = [desc[0] for desc in c.description]
                    cols_str = ", ".join(columnas)
                    output.write(f"\n-- DATA TABLE: {tabla} --\n")

                    for fila in filas:
                        vals = []
                        for val in fila:
                            if val is None:
                                vals.append("NULL")
                            elif isinstance(val, bool):
                                vals.append("TRUE" if val else "FALSE")
                            elif isinstance(val, (int, float)):
                                vals.append(str(val))
                            else:
                                clean_val = str(val).replace("'", "''")
                                vals.append(f"'{clean_val}'")
                        vals_str = ", ".join(vals)
                        output.write(f"INSERT INTO {tabla} ({cols_str}) VALUES ({vals_str});\n")
            except Exception as e_tab:
                output.write(f"-- Error exportando tabla {tabla}: {e_tab} --\n")

        fecha_str = ahora_ecuador().strftime("%Y%m%d_%H%M")
        nombre_archivo = f"backup_completo_{fecha_str}.sql"

        mem_bytes = io.BytesIO(output.getvalue().encode('utf-8'))
        output.close()
        mem_bytes.seek(0)

        registrar_auditoria("BACKUP_SQL", "Admin descargó respaldo SQL de la base de datos", admin_user["cedula"])

        return StreamingResponse(
            mem_bytes,
            media_type="application/sql",
            headers={"Content-Disposition": f"attachment; filename={nombre_archivo}"}
        )

    except Exception as e:
        print(f"❌ Error backup SQL: {e}")
        return JSONResponse(content={"error": "Error interno generando respaldo SQL."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.get("/descargar_multimedia_zip")
async def descargar_multimedia_zip(admin_user: dict = Depends(require_admin)):
    """Descarga evidencias S3 en un ZIP (solo Admin)."""
    conn = None
    try:
        if not s3_client or not BUCKET_NAME:
            return JSONResponse({"error": "S3 no configurado"}, status_code=500)

        mapa_nube = {}
        try:
            print("🕵️ Escaneando bucket real para descarga limpia...")
            paginator = s3_client.get_paginator('list_objects_v2')
            for page in paginator.paginate(Bucket=BUCKET_NAME):
                if 'Contents' in page:
                    for obj in page['Contents']:
                        full_key = obj['Key']
                        nombre_limpio = full_key.split('/')[-1]
                        mapa_nube[nombre_limpio] = full_key
        except Exception as e_scan:
            print(f"❌ Error escaneando bucket: {e_scan}")
            return JSONResponse({"error": "Error al acceder al almacenamiento en nube."}, status_code=500)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("SELECT * FROM Evidencias")
        evidencias = c.fetchall()

        if not evidencias:
            return JSONResponse({"error": "Tabla Evidencias vacía"}, status_code=404)

        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for ev in evidencias:
                url = ev.get('Url_Archivo') or ev.get('url_archivo') or ""
                id_ev = ev.get('id') or ev.get('ID')
                if not url:
                    continue

                real_key = extraer_key_b2(url)
                nombre_buscado = unquote(url.split("?", 1)[0].split('/')[-1])
                if not real_key:
                    real_key = mapa_nube.get(nombre_buscado)

                if real_key:
                    try:
                        file_obj = s3_client.get_object(Bucket=BUCKET_NAME, Key=real_key)
                        file_content = file_obj['Body'].read()
                        nombre_seguro = re.sub(r'[^\w\.-]', '_', nombre_buscado)
                        nombre_zip = f"evidencia_{id_ev}_{nombre_seguro}"
                        zip_file.writestr(nombre_zip, file_content)
                    except Exception as e:
                        print(f"⚠️ Error silencioso descargando {id_ev}: {e}")

        zip_buffer.seek(0)
        fecha_str = ahora_ecuador().strftime("%Y%m%d_%H%M")
        registrar_auditoria("BACKUP_MULTIMEDIA", "Admin descargó respaldo multimedia ZIP", admin_user["cedula"])

        return StreamingResponse(
            zip_buffer,
            media_type="application/zip",
            headers={"Content-Disposition": f"attachment; filename=multimedia_limpio_{fecha_str}.zip"}
        )

    except Exception as e:
        print(f"❌ Error crítico multimedia: {e}")
        return JSONResponse({"error": "Error interno generando respaldo multimedia."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.post("/optimizar_sistema")
async def optimizar_sistema(tipo: str = "full", admin_user: dict = Depends(require_admin)):
    """Mantenimiento con control de acceso Admin, borrado real en B2 y sin fuga de tracebacks."""
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse(status_code=500, content={"status": "error", "mensaje": "No se pudo conectar a la base de datos"})
        c = conn.cursor(cursor_factory=RealDictCursor)
        mensaje_resultado = []

        if tipo in ["duplicados", "full"]:
            print("🧹 [1/4] Buscando duplicados...")
            c.execute("""
                SELECT hash, ci_estudiante, COUNT(*) as cantidad
                FROM Evidencias
                WHERE hash NOT IN ('PENDIENTE', '', 'RECUPERADO')
                GROUP BY hash, ci_estudiante
                HAVING COUNT(*) > 1
            """)
            grupos = c.fetchall()
            eliminados = 0
            for g in grupos:
                hash_val = g.get('hash') or g.get('Hash')
                cedula = g.get('ci_estudiante') or g.get('CI_Estudiante')
                if not hash_val or not cedula:
                    continue
                c.execute("""
                    SELECT id FROM Evidencias
                    WHERE hash = %s AND ci_estudiante = %s
                    ORDER BY id ASC
                """, (hash_val, cedula))
                copias = c.fetchall()
                for copia in copias[1:]:
                    copia_id = copia.get('id') or copia.get('ID')
                    if copia_id:
                        c.execute("DELETE FROM Evidencias WHERE id = %s", (copia_id,))
                        eliminados += 1
            if eliminados:
                mensaje_resultado.append(f"Se eliminaron {eliminados} duplicados internos.")
            conn.commit()

        if tipo in ["huerfanos", "full"]:
            print("👻 [2/4] Analizando huérfanos...")
            c.execute("SELECT id, url_archivo FROM Evidencias")
            todas = c.fetchall()
            elim_huerfanos = 0
            elim_locales = 0
            for ev in todas:
                ev_id = ev.get('id') or ev.get('ID')
                url = ev.get('url_archivo') or ev.get('Url_Archivo') or ''
                if not ev_id or not url:
                    continue
                if "/local/" in url:
                    c.execute("DELETE FROM Evidencias WHERE id = %s", (ev_id,))
                    elim_locales += 1
                    continue
                existe = True
                key = extraer_key_b2(url)
                if key and s3_client:
                    try:
                        s3_client.head_object(Bucket=BUCKET_NAME, Key=key)
                    except Exception as e:
                        if "404" in str(e) or "Not Found" in str(e):
                            existe = False
                if not existe:
                    c.execute("DELETE FROM Evidencias WHERE id = %s", (ev_id,))
                    elim_huerfanos += 1
            if elim_locales:
                mensaje_resultado.append(f"Se eliminaron {elim_locales} archivos locales corruptos.")
            if elim_huerfanos:
                mensaje_resultado.append(f"Se eliminaron {elim_huerfanos} archivos huérfanos.")
            conn.commit()

        if tipo in ["full", "pendientes"]:
            print("🧹 [3/4] Eliminando pendientes...")
            c.execute("SELECT id, url_archivo, hash FROM Evidencias WHERE ci_estudiante = 'PENDIENTE'")
            pendientes = c.fetchall()
            eliminados = 0
            ids_pendientes = []
            for row in pendientes:
                ev_id = row.get('id') or row.get('ID')
                url = row.get('url_archivo') or row.get('Url_Archivo') or ''
                file_hash = row.get('hash') or row.get('Hash') or ''
                if not ev_id:
                    continue
                ids_pendientes.append(ev_id)
                if file_hash:
                    c.execute("SELECT COUNT(*) as total FROM Evidencias WHERE hash = %s AND ci_estudiante != 'PENDIENTE'", (file_hash,))
                    count_res = c.fetchone()
                    total_restantes = count_res.get('total') if count_res else 0
                    key = extraer_key_b2(url)
                    if total_restantes == 0 and key and s3_client:
                        try:
                            s3_client.delete_object(Bucket=BUCKET_NAME, Key=key)
                            print(f"🗑️ Archivo pendiente eliminado de S3: {key}")
                        except Exception as e:
                            print(f"⚠️ Error eliminando archivo S3: {e}")

            if ids_pendientes:
                placeholders = ','.join(['%s'] * len(ids_pendientes))
                c.execute(f"DELETE FROM Solicitudes WHERE Id_Evidencia IN ({placeholders})", tuple(ids_pendientes))
                c.execute(f"DELETE FROM Evidencias WHERE id IN ({placeholders})", tuple(ids_pendientes))
                eliminados = len(ids_pendientes)
                mensaje_resultado.append(f"Se eliminaron {eliminados} evidencias pendientes y sus archivos S3 (si no estaban en uso).")
            else:
                mensaje_resultado.append("No se encontraron evidencias pendientes.")
            conn.commit()

        if tipo in ["cache", "full"]:
            print("🧹 [4/4] Compactando base de datos...")
            try:
                vac_conn = get_db_connection()
                if vac_conn:
                    vac_conn.autocommit = True
                    with vac_conn.cursor() as c_vac:
                        c_vac.execute("VACUUM")
                        c_vac.execute("ANALYZE")
                    vac_conn.close()
                    mensaje_resultado.append("Base de datos compactada correctamente.")
                else:
                    mensaje_resultado.append("Advertencia: No se pudo conectar para VACUUM.")
            except Exception as e_vac:
                print(f"⚠️ VACUUM falló: {e_vac}")
                mensaje_resultado.append("Advertencia: No se pudo compactar la base de datos.")

        registrar_auditoria("MANTENIMIENTO_SISTEMA", f"Admin ejecutó optimización ({tipo})", admin_user["cedula"])
        texto_final = " ".join(mensaje_resultado) if mensaje_resultado else "Sistema optimizado. Todo limpio."
        return JSONResponse({"status": "ok", "mensaje": texto_final})

    except Exception as e:
        import traceback
        print(f"❌ Error en mantenimiento: {traceback.format_exc()}")
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        return JSONResponse(
            status_code=500,
            content={"status": "error", "mensaje": "Error interno durante el mantenimiento del sistema."}
        )
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    
# =========================================================================
# 10. ENDPOINTS DE ESTADÍSTICAS Y REPORTES
# =========================================================================

@app.get("/estadisticas_almacenamiento")
def estadisticas_almacenamiento(admin_user: dict = Depends(require_admin)):
    conn = None
    try:
        conn = get_db_connection()
        if conn is None:
            return JSONResponse(status_code=500, content={"error": "No se pudo conectar a la BD"})
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT COUNT(*) as total FROM Usuarios WHERE CAST(Tipo AS INTEGER) != 0")
        row_u = c.fetchone()
        usuarios_activos = row_u['total'] if row_u else 0

        c.execute("""
            SELECT
                COUNT(CASE WHEN Tipo_Archivo != 'referencia' THEN 1 END) as total_academicas,
                COUNT(CASE WHEN Tipo_Archivo = 'imagen' THEN 1 END) as fotos,
                COUNT(CASE WHEN Tipo_Archivo = 'video' THEN 1 END) as videos,
                COUNT(CASE WHEN Tipo_Archivo = 'documento' THEN 1 END) as documentos,
                COUNT(CASE WHEN Tipo_Archivo = 'referencia' THEN 1 END) as referencias,
                COALESCE(SUM(Tamanio_KB), 0) as total_kb
            FROM Evidencias
        """)
        stats_ev = c.fetchone() or {}

        c.execute("SELECT COUNT(*) as total FROM Solicitudes WHERE UPPER(Estado) = 'PENDIENTE'")
        row_s = c.fetchone()
        solicitudes_pendientes = row_s['total'] if row_s else 0

        total_evidencias_academicas = stats_ev.get('total_academicas') or stats_ev.get('TOTAL_ACADEMICAS') or 0
        desglose = {
            "fotos": stats_ev.get('fotos') or stats_ev.get('FOTOS') or 0,
            "videos": stats_ev.get('videos') or stats_ev.get('VIDEOS') or 0,
            "documentos": stats_ev.get('documentos') or stats_ev.get('DOCUMENTOS') or 0,
            "referencias": stats_ev.get('referencias') or stats_ev.get('REFERENCIAS') or 0
        }
        desglose["total"] = desglose["fotos"] + desglose["videos"] + desglose["documentos"] + desglose["referencias"]

        total_kb = float(stats_ev.get('total_kb') or stats_ev.get('TOTAL_KB') or 0.0)
        gb_usados = total_kb / (1024 * 1024)
        costo_storage = gb_usados * 0.023
        costo_ia = desglose['total'] * 0.001

        return JSONResponse({
            "usuarios_activos": usuarios_activos,
            "total_evidencias": total_evidencias_academicas,
            "almacenamiento_mb": round(total_kb / 1024, 2),
            "almacenamiento_gb": round(gb_usados, 4),
            "costo_estimado_usd": {
                "storage": round(costo_storage, 4),
                "rekognition": round(costo_ia, 4),
                "total": round(costo_storage + costo_ia, 4)
            },
            "solicitudes_pendientes": solicitudes_pendientes,
            "desglose": desglose
        })

    except Exception as e:
        import traceback
        print(f"❌ Error 500 en dashboard: {traceback.format_exc()}")
        return JSONResponse(status_code=500, content={"error": "Error interno consultando estadísticas."})
    finally:
        if conn:
            conn.close()

@app.get("/datos_graficos_dashboard")
async def datos_graficos_dashboard(admin_user: dict = Depends(require_admin)):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse(status_code=500, content={"error": "Error de conexión a BD"})
        c = conn.cursor()

        c.execute("""
            SELECT TO_CHAR(Fecha_Registro, 'YYYY-MM') as mes,
                   COUNT(*) as cantidad
            FROM Usuarios
            WHERE Fecha_Registro IS NOT NULL
            GROUP BY mes
            ORDER BY mes DESC
            LIMIT 12
        """)
        evolucion_usuarios = [dict(row) for row in c.fetchall()]

        c.execute("""
            SELECT Tipo_Archivo, COUNT(*) as cantidad
            FROM Evidencias
            GROUP BY Tipo_Archivo
        """)
        distribucion_archivos = [dict(row) for row in c.fetchall()]

        c.execute("""
            SELECT Estado, COUNT(*) as cantidad
            FROM Solicitudes
            GROUP BY Estado
        """)
        solicitudes_estado = [dict(row) for row in c.fetchall()]

        c.execute("""
            SELECT u.Nombre, u.Apellido, u.CI, COUNT(e.id) as total
            FROM Usuarios u
            LEFT JOIN Evidencias e ON u.CI = e.CI_Estudiante
            WHERE u.Tipo = 1
            GROUP BY u.CI, u.Nombre, u.Apellido
            ORDER BY total DESC
            LIMIT 5
        """)
        top_estudiantes = [dict(row) for row in c.fetchall()]

        c.execute("""
            SELECT TO_CHAR(Fecha, 'HH24') as hora,
                   COUNT(*) as actividades
            FROM Auditoria
            WHERE Fecha >= NOW() - INTERVAL '7 days'
            GROUP BY hora
            ORDER BY hora
        """)
        actividad_horaria = [dict(row) for row in c.fetchall()]

        return JSONResponse(content={
            "evolucion_usuarios": evolucion_usuarios,
            "distribucion_archivos": distribucion_archivos,
            "solicitudes_estado": solicitudes_estado,
            "top_estudiantes": top_estudiantes,
            "actividad_horaria": actividad_horaria,
            "fecha_consulta": ahora_ecuador().isoformat()
        })

    except Exception as e:
        print(f"❌ Error datos_graficos_dashboard: {e}")
        return JSONResponse(status_code=500, content={"error": "Error interno generando gráficos."})
    finally:
        if conn:
            conn.close()

# =========================================================================
# 11. ENDPOINTS DE SOLICITUDES Y GESTIÓN
# =========================================================================
@app.get("/obtener_solicitudes")
def obtener_solicitudes(limit: int = 100, admin_user: dict = Depends(require_admin)):
    conn = None
    try:
        limit = max(1, min(int(limit), 500))
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a la base de datos", "status": "error"}, status_code=500)

        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("""
            DELETE FROM Solicitudes
            WHERE Estado != 'PENDIENTE'
            AND COALESCE(Fecha_Resolucion, Fecha) < (NOW() AT TIME ZONE 'America/Guayaquil' - INTERVAL '24 hours')
        """)
        conn.commit()

        query = """
            SELECT
                s.*,
                e.Url_Archivo,
                e.Tipo_Archivo
            FROM Solicitudes s
            LEFT JOIN Evidencias e ON s.Id_Evidencia = e.id
            ORDER BY s.Fecha DESC
            LIMIT %s
        """
        c.execute(query, (limit,))
        solicitudes = [firmar_fila_evidencia(row) for row in c.fetchall()]

        sol_serializables = json.loads(json.dumps(solicitudes, default=str))
        return JSONResponse(sol_serializables)

    except Exception as e:
        print(f"❌ Error obteniendo solicitudes: {e}")
        return JSONResponse({"error": "Error interno consultando solicitudes."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.post("/solicitar_recuperacion")
async def solicitar_recuperacion(
    request: Request,
    background_tasks: BackgroundTasks,
    cedula: str = Form(...),
    email: Optional[str] = Form(None),
    mensaje: Optional[str] = Form(None),
    tipo: str = Form("RECUPERACION_CONTRASENA"),
    current_user: Optional[dict] = Depends(get_optional_user)
):
    """
    - RECUPERACION_CONTRASENA: público con rate-limit, SIN enumeración de cédulas y SIN permitir sobrescribir el correo institucional.
    - Otros tipos (SOPORTE_GENERAL): requieren sesión autenticada y usan la cédula del token.
    """
    ip_cliente = obtener_ip_cliente(request)
    rate_limiter.check(f"solicitud_ip:{ip_cliente}", limit=10, window_seconds=600)

    tipo_limpio = (tipo or "RECUPERACION_CONTRASENA").strip().upper()
    conn = None
    try:
        if tipo_limpio != "RECUPERACION_CONTRASENA":
            if not current_user:
                raise HTTPException(status_code=401, detail="Autenticación requerida para enviar solicitudes de soporte.")
            cedula_limpia = current_user["cedula"]
        else:
            cedula_limpia = cedula.strip()
            rate_limiter.check(f"recup_ci:{cedula_limpia}", limit=3, window_seconds=900)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Servicio temporalmente no disponible."}, status_code=503)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT Nombre, Apellido, Email, Tipo, Activo FROM Usuarios WHERE CI=%s", (cedula_limpia,))
        user = c.fetchone()

        if tipo_limpio == "RECUPERACION_CONTRASENA":
            # Respuesta genérica para evitar enumeración de usuarios
            respuesta_generica = JSONResponse({
                "status": "ok",
                "mensaje": "Si la cédula está registrada, tu solicitud ha sido enviada al administrador."
            })
            if not user:
                return respuesta_generica

            tipo_u = user.get('Tipo') if user.get('Tipo') is not None else user.get('tipo')
            activo_u = user.get('Activo') if user.get('Activo') is not None else user.get('activo')
            if (tipo_u is not None and int(tipo_u) == 0) or (activo_u is not None and int(activo_u) == 0):
                # No permitir recuperación web de cuentas Admin ni cuentas desactivadas
                registrar_auditoria("RECUPERACION_BLOQUEADA", f"Intento de recuperación bloqueado para CI: {cedula_limpia}", "Sistema", ip_cliente)
                return respuesta_generica

            # SEGURIDAD ANTI-SECUESTRO: usar SOLO el correo registrado en BD para el envío real
            email_registrado = (user.get('email') or user.get('Email') or "").strip()
            detalle = "RECUPERACION CONTRASENA."
            if email and email.strip() and email.strip().lower() != email_registrado.lower():
                detalle += f" (Correo de contacto indicado en formulario: {email.strip()[:120]} — verificar identidad antes de aprobar)."
            if mensaje:
                detalle += f" Mensaje: {mensaje.strip()[:500]}"

            c.execute("""
                INSERT INTO Solicitudes (Tipo, CI_Solicitante, Email, Detalle, Estado, Fecha)
                VALUES (%s, %s, %s, %s, 'PENDIENTE', %s)
            """, (tipo_limpio, cedula_limpia, email_registrado or "Sin correo registrado", detalle, ahora_ecuador()))
            conn.commit()
            return respuesta_generica

        # Flujo autenticado (SOPORTE_GENERAL, etc.)
        if not user:
            return JSONResponse({"status": "error", "mensaje": "Usuario no encontrado."}, status_code=404)

        email_final = (user.get('email') or user.get('Email') or email or "Sin correo").strip()
        detalle = f"{tipo_limpio.replace('_', ' ')}."
        if mensaje:
            detalle += f" Mensaje: {mensaje.strip()[:1000]}"

        c.execute("""
            INSERT INTO Solicitudes (Tipo, CI_Solicitante, Email, Detalle, Estado, Fecha)
            VALUES (%s, %s, %s, %s, 'PENDIENTE', %s)
        """, (tipo_limpio, cedula_limpia, email_final, detalle, ahora_ecuador()))
        conn.commit()
        return JSONResponse({"status": "ok", "mensaje": "Solicitud enviada correctamente."})

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error solicitar_recuperacion: {e}")
        return JSONResponse({"status": "error", "mensaje": "Error interno al procesar la solicitud."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.post("/solicitar_subida")
async def solicitar_subida(
    cedula: Optional[str] = Form(None),
    archivo: UploadFile = File(...),
    current_user: dict = Depends(get_current_user)
):
    """Sube archivo oculto (Estado 0) para revisión del admin; usa siempre la cédula del token JWT."""
    conn = None
    temp_dir = None
    try:
        cedula_real = current_user["cedula"]
        temp_dir = tempfile.mkdtemp()
        path, nombre_limpio = guardar_upload_seguro(
            archivo, temp_dir, ALLOWED_EVIDENCE_EXTS, MAX_EVIDENCE_BYTES, solo_imagen=False
        )

        file_hash = calcular_hash(path)
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        path_procesado = garantizar_limite_storage(path)
        tamanio_kb = os.path.getsize(path_procesado) / 1024
        nombre_nube = f"evidencias/pendiente_{int(ahora_ecuador().timestamp())}_{nombre_limpio}"
        url_final = subir_archivo_b2(path_procesado, nombre_nube)

        ext = os.path.splitext(nombre_limpio)[1].lower()
        tipo_archivo = "video" if ext in ALLOWED_VIDEO_EXTS else ("documento" if ext in ALLOWED_DOC_EXTS else "imagen")

        c.execute("""
            INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
            VALUES (%s, %s, %s, 0, %s, %s, 0) RETURNING id
        """, (cedula_real, url_final, file_hash, tipo_archivo, tamanio_kb))
        id_evidencia = c.fetchone()['id']

        email = current_user.get("email") or "Sin correo"
        c.execute("""
            INSERT INTO Solicitudes (Tipo, CI_Solicitante, Email, Detalle, Id_Evidencia, Estado, Fecha)
            VALUES ('SUBIR_EVIDENCIA', %s, %s, 'Estudiante solicita subir este archivo.', %s, 'PENDIENTE', %s)
        """, (cedula_real, email, id_evidencia, ahora_ecuador()))

        conn.commit()
        return JSONResponse({"status": "ok", "mensaje": "Archivo enviado a revisión del administrador."})

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error solicitar_subida: {e}")
        return JSONResponse({"status": "error", "mensaje": "Error interno al enviar el archivo."}, status_code=500)
    finally:
        if conn:
            conn.close()
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)

@app.post("/reportar_evidencia")
async def reportar_evidencia(
    background_tasks: BackgroundTasks,
    id_evidencia: int = Form(...),
    motivo: str = Form(...),
    cedula: Optional[str] = Form(None),
    current_user: dict = Depends(get_current_user)
):
    conn = None
    try:
        cedula_real = current_user["cedula"]
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        # Verificar que la evidencia pertenezca al estudiante (prevención de IDOR)
        if current_user["tipo"] != 0:
            c.execute("SELECT id FROM Evidencias WHERE id = %s AND CI_Estudiante = %s", (id_evidencia, cedula_real))
            if not c.fetchone():
                raise HTTPException(status_code=403, detail="No autorizado para reportar esta evidencia.")

        email_usuario = current_user.get("email") or "Sin correo"
        detalle_reporte = f"Reporte de evidencia ID {id_evidencia}. Motivo: {motivo.strip()[:500]}"

        c.execute("""
            INSERT INTO Solicitudes (Tipo, CI_Solicitante, Email, Detalle, Id_Evidencia, Estado, Fecha)
            VALUES ('REPORTE_EVIDENCIA', %s, %s, %s, %s, 'PENDIENTE', %s)
        """, (cedula_real, email_usuario, detalle_reporte, id_evidencia, ahora_ecuador()))

        conn.commit()
        return JSONResponse({"status": "ok", "mensaje": "Reporte enviado al administrador."})

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"Error en reporte: {e}")
        return JSONResponse({"status": "error", "mensaje": "Error interno al enviar el reporte."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.get("/obtener_solicitudes_por_cedula")
async def obtener_solicitudes_por_cedula(
    cedula: str,
    current_user: dict = Depends(get_current_user)
):
    """Obtiene historial del estudiante autenticado (impide leer solicitudes de otros)."""
    cedula_solicitada = cedula.strip()
    if current_user["tipo"] != 0 and cedula_solicitada != current_user["cedula"]:
        raise HTTPException(status_code=403, detail="No autorizado para ver solicitudes de otro usuario.")

    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse([], status_code=503)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("""
            DELETE FROM Solicitudes
            WHERE CI_Solicitante = %s
            AND Estado != 'PENDIENTE'
            AND Fecha_Visto IS NOT NULL
            AND Fecha_Visto < (NOW() AT TIME ZONE 'America/Guayaquil' - INTERVAL '1 hour')
        """, (cedula_solicitada,))

        c.execute("""
            UPDATE Solicitudes
            SET Fecha_Visto = (NOW() AT TIME ZONE 'America/Guayaquil')
            WHERE CI_Solicitante = %s
            AND Estado != 'PENDIENTE'
            AND Fecha_Visto IS NULL
        """, (cedula_solicitada,))

        conn.commit()

        c.execute("""
            SELECT * FROM Solicitudes
            WHERE CI_Solicitante = %s
            ORDER BY Fecha DESC
        """, (cedula_solicitada,))
        rows = c.fetchall()
        return JSONResponse(jsonable_encoder(rows))

    except Exception as e:
        print(f"❌ Error historial estudiante: {e}")
        return JSONResponse([])
    finally:
        if conn:
            conn.close()

@app.post("/gestionar_solicitud")
async def gestionar_solicitud(
    background_tasks: BackgroundTasks,
    id_solicitud: int = Form(...),
    accion: str = Form(...),
    mensaje: str = Form(...),
    id_admin: Optional[str] = Form(None),
    admin_user: dict = Depends(require_admin)
):
    conn = None
    try:
        accion_limpia = accion.strip().upper()
        if accion_limpia not in ("APROBADA", "RECHAZADA"):
            return JSONResponse({"status": "error", "mensaje": "Acción inválida."}, status_code=400)

        admin_nombre = admin_user.get("nombre_completo") or admin_user["cedula"]
        print(f"📥 Gestionando solicitud {id_solicitud} - Acción: {accion_limpia}")
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"status": "error", "mensaje": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT * FROM Solicitudes WHERE ID = %s", (id_solicitud,))
        sol = c.fetchone()
        if not sol:
            return JSONResponse({"status": "error", "mensaje": "Solicitud no encontrada"}, status_code=404)

        tipo = sol.get('tipo') or sol.get('Tipo')
        id_evidencia = sol.get('id_evidencia') or sol.get('Id_Evidencia')

        if tipo == 'REPORTE_EVIDENCIA':
            if accion_limpia == 'APROBADA' and id_evidencia:
                c.execute("SELECT Url_Archivo, Hash FROM Evidencias WHERE id = %s", (id_evidencia,))
                ev_data = c.fetchone()
                if ev_data:
                    c.execute("DELETE FROM Evidencias WHERE id = %s", (id_evidencia,))
                    file_hash = ev_data.get('Hash') or ev_data.get('hash')
                    url = ev_data.get('Url_Archivo') or ev_data.get('url_archivo')

                    c.execute("SELECT COUNT(*) as total FROM Evidencias WHERE Hash = %s", (file_hash,))
                    count_res = c.fetchone()
                    total_restantes = count_res['total'] if count_res else 0

                    file_key = extraer_key_b2(url)
                    if total_restantes == 0 and file_key and s3_client and BUCKET_NAME:
                        try:
                            s3_client.delete_object(Bucket=BUCKET_NAME, Key=file_key)
                            print(f"🗑️ Archivo físico eliminado de la nube: {file_key}")
                        except Exception as e:
                            print(f"⚠️ Error borrando de S3: {e}")

        elif tipo == 'SUBIR_EVIDENCIA':
            if accion_limpia == 'APROBADA' and id_evidencia:
                c.execute("UPDATE Evidencias SET Estado = 1 WHERE id = %s", (id_evidencia,))
            elif accion_limpia == 'RECHAZADA' and id_evidencia:
                c.execute("SELECT Url_Archivo FROM Evidencias WHERE id = %s", (id_evidencia,))
                ev_data = c.fetchone()
                if ev_data:
                    url = ev_data.get('Url_Archivo') or ev_data.get('url_archivo')
                    key = extraer_key_b2(url)
                    if key and s3_client and BUCKET_NAME:
                        try:
                            s3_client.delete_object(Bucket=BUCKET_NAME, Key=key)
                        except Exception:
                            pass
                c.execute("DELETE FROM Evidencias WHERE id = %s", (id_evidencia,))

        elif tipo == 'RECUPERACION_CONTRASENA':
            if accion_limpia == 'APROBADA':
                if not mensaje or len(mensaje.strip()) < 6:
                    return JSONResponse({"status": "error", "mensaje": "La nueva contraseña debe tener al menos 6 caracteres."}, status_code=400)

                ci_estudiante = sol.get('ci_solicitante') or sol.get('CI_Solicitante')
                if not ci_estudiante:
                    return JSONResponse({"status": "error", "mensaje": "No se encontró la cédula del estudiante asociado."}, status_code=400)

                # SEGURIDAD: impedir restablecer cuentas Admin (Tipo=0) y usar solo correo oficial en BD
                c.execute("SELECT Tipo, Email FROM Usuarios WHERE CI = %s", (ci_estudiante,))
                target_u = c.fetchone()
                if not target_u:
                    return JSONResponse({"status": "error", "mensaje": "El usuario ya no existe."}, status_code=404)
                target_tipo = target_u.get('Tipo') if target_u.get('Tipo') is not None else target_u.get('tipo')
                if target_tipo is not None and int(target_tipo) == 0:
                    return JSONResponse(
                        {"status": "error", "mensaje": "⛔ Por seguridad, las contraseñas de Administrador no pueden restablecerse por solicitudes."},
                        status_code=403
                    )

                email_oficial = (target_u.get('Email') or target_u.get('email') or "").strip()
                nuevo_hash = get_password_hash(mensaje.strip())
                c.execute("UPDATE Usuarios SET Password = %s WHERE CI = %s", (nuevo_hash, ci_estudiante))

                clave_escapada = html.escape(mensaje.strip())
                asunto = "🔐 Recuperación de Acceso - U.E. Despertar"
                cuerpo = f"""
                <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; border: 1px solid #e0e0e0; border-radius: 10px; overflow: hidden;">
                    <div style="background-color: #6A0DAD; padding: 20px; text-align: center;">
                        <h2 style="color: white; margin: 0;">Restablecimiento de Contraseña</h2>
                    </div>
                    <div style="padding: 30px; background-color: #f9f9f9; text-align: center;">
                        <p style="font-size: 16px; color: #333;">Hola,</p>
                        <p style="font-size: 16px; color: #333;">El administrador ha procesado tu solicitud de acceso.</p>
                        <div style="background-color: white; padding: 15px; border-radius: 8px; border: 2px dashed #2E8B57; margin: 25px 0;">
                            <p style="font-size: 14px; color: #666; margin-bottom: 5px;">Tu nueva contraseña temporal es:</p>
                            <h1 style="color: #6A0DAD; font-family: monospace; letter-spacing: 2px; margin: 0;">{clave_escapada}</h1>
                        </div>
                        <p style="font-size: 14px; color: #888;">Por seguridad, te recomendamos cambiarla una vez que inicies sesión.</p>
                    </div>
                </div>
                """
                if email_oficial and '@' in email_oficial:
                    background_tasks.add_task(enviar_correo_real, email_oficial, asunto, cuerpo, True)
                    mensaje = "Contraseña restablecida y enviada al correo institucional registrado."
                else:
                    mensaje = "Contraseña restablecida (el estudiante no tiene correo institucional registrado; entregar personalmente)."

        c.execute("""
            UPDATE Solicitudes
            SET Estado = %s, Respuesta = %s, Resuelto_Por = %s, Fecha_Resolucion = %s
            WHERE ID = %s
        """, (accion_limpia, mensaje, admin_nombre, ahora_ecuador(), id_solicitud))

        registrar_auditoria(
            "GESTION_SOLICITUD",
            f"Admin {accion_limpia} la solicitud {id_solicitud} ({tipo})",
            admin_user["cedula"]
        )

        conn.commit()
        return JSONResponse({"status": "ok", "mensaje": "Acción ejecutada correctamente."})

    except Exception as e:
        import traceback
        print(f"❌ Error en gestionar_solicitud: {traceback.format_exc()}")
        if conn:
            conn.rollback()
        return JSONResponse(status_code=500, content={"status": "error", "mensaje": "Error interno al gestionar la solicitud."})
    finally:
        if conn:
            conn.close()
        
# =========================================================================
# 12. ENDPOINTS DE LOGS Y AUDITORÍA
# =========================================================================

@app.get("/obtener_logs")
def obtener_logs(admin_user: dict = Depends(require_admin)):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse([], status_code=503)
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("SELECT * FROM Auditoria ORDER BY Fecha DESC LIMIT 5000")
        logs = c.fetchall()
        logs_serializables = json.loads(json.dumps(logs, default=str))
        return JSONResponse(logs_serializables)
    except Exception as e:
        print(f"Error logs: {e}")
        return JSONResponse([])
    finally:
        if conn:
            conn.close()

# =========================================================================
# 13. ENDPOINTS EXISTENTES MANTENIDOS (CON CONTROL DE ACCESO)
# =========================================================================

@app.get("/listar_usuarios")
def listar_usuarios(admin_user: dict = Depends(require_admin)):
    """Lista usuarios registrados (solo Admin)."""
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("""
            SELECT ID, Nombre, Apellido, CI, Tipo, Foto, Activo, Email, Telefono
            FROM Usuarios
            ORDER BY Nombre ASC, Apellido ASC
        """)
        usuarios = [firmar_fila_usuario(row) for row in c.fetchall()]
        return JSONResponse(json.loads(json.dumps(usuarios, default=str)))
    except Exception as e:
        print(f"❌ Error listando usuarios: {e}")
        return JSONResponse({"error": "Error interno listando usuarios."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.get("/resumen_estudiantes_con_evidencias")
def resumen_estudiantes(admin_user: dict = Depends(require_admin)):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)
        query = """
            SELECT
                u.Nombre, u.Apellido, u.CI, u.Foto,
                COUNT(e.id) as total_evidencias,
                COALESCE(SUM(e.Tamanio_KB), 0) as total_kb
            FROM Usuarios u
            LEFT JOIN Evidencias e ON u.CI = e.CI_Estudiante AND e.Tipo_Archivo != 'referencia' AND e.Estado = 1
            WHERE u.Tipo = 1
            GROUP BY u.CI, u.Nombre, u.Apellido, u.Foto
            ORDER BY u.Nombre ASC, u.Apellido ASC
        """
        c.execute(query)
        data = [firmar_fila_usuario(row) for row in c.fetchall()]
        data_serializable = json.loads(json.dumps(data, default=str))
        return JSONResponse(data_serializable)
    except Exception as e:
        print(f"❌ Error resumen: {e}")
        return JSONResponse({"error": "Error interno generando resumen."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.get("/todas_evidencias")
def todas_evidencias(cedula: str, admin_user: dict = Depends(require_admin)):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse([], status_code=503)
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("SELECT * FROM Evidencias WHERE CI_Estudiante = %s AND Estado = 1 ORDER BY id DESC", (cedula.strip(),))
        evs = [firmar_fila_evidencia(row) for row in c.fetchall()]
        evs_serializables = json.loads(json.dumps(evs, default=str))
        return JSONResponse(evs_serializables)
    except Exception as e:
        print(f"❌ Error evidencias estudiante: {e}")
        return JSONResponse([])
    finally:
        if conn:
            conn.close()

@app.delete("/eliminar_evidencia/{id}")
async def eliminar_evidencia(
    id: int,
    admin_cedula: Optional[str] = Form(None),
    admin_user: dict = Depends(require_admin)
):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT * FROM Evidencias WHERE id = %s", (id,))
        evidencia = c.fetchone()
        if not evidencia:
            raise HTTPException(status_code=404, detail="Evidencia no encontrada")

        url = evidencia.get('Url_Archivo') or evidencia.get('url_archivo')
        file_hash = evidencia.get('Hash') or evidencia.get('hash')
        ci_estudiante = evidencia.get('CI_Estudiante') or evidencia.get('ci_estudiante')

        c.execute("DELETE FROM Evidencias WHERE id = %s", (id,))

        # Borrar archivo físico en B2 solo si ningún otro registro usa el mismo hash
        en_uso_por_otros = 0
        if file_hash:
            c.execute("SELECT COUNT(*) as total FROM Evidencias WHERE Hash = %s", (file_hash,))
            cnt = c.fetchone()
            en_uso_por_otros = cnt['total'] if cnt else 0

        file_key = extraer_key_b2(url)
        if en_uso_por_otros == 0 and file_key and s3_client and BUCKET_NAME:
            try:
                print(f"🗑️ Eliminando de B2: {file_key}")
                s3_client.delete_object(Bucket=BUCKET_NAME, Key=file_key)
            except Exception as e_b2:
                print(f"⚠️ Alerta: Se borró de BD pero falló en B2: {e_b2}")

        if url:
            c.execute("SELECT Foto FROM Usuarios WHERE CI = %s", (ci_estudiante,))
            user_data = c.fetchone()
            foto_actual = (user_data.get('Foto') or user_data.get('foto')) if user_data else None
            if foto_actual and normalizar_url_b2(foto_actual) == normalizar_url_b2(url):
                c.execute(
                    "SELECT Url_Archivo FROM Evidencias WHERE CI_Estudiante = %s AND Tipo_Archivo = 'referencia' ORDER BY id DESC LIMIT 1",
                    (ci_estudiante,)
                )
                ref_anterior = c.fetchone()
                if ref_anterior:
                    nueva_foto = ref_anterior.get('Url_Archivo') or ref_anterior.get('url_archivo')
                    c.execute("UPDATE Usuarios SET Foto = %s WHERE CI = %s", (nueva_foto, ci_estudiante))
                else:
                    c.execute("UPDATE Usuarios SET Foto = '' WHERE CI = %s", (ci_estudiante,))

        conn.commit()
        registrar_auditoria("EVIDENCIA_ELIMINADA", f"Admin eliminó el archivo ID {id}", admin_user["cedula"])
        return JSONResponse({"mensaje": "Evidencia eliminada correctamente"})

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error CRÍTICO eliminando evidencia {id}: {e}")
        return JSONResponse({"error": "Error interno al eliminar la evidencia."}, status_code=500)
    finally:
        if conn:
            conn.close()

# =========================================================================
# 14. CONTRASEÑAS Y DESCARGAS SEGURAS
# =========================================================================

class PasswordRequest(BaseModel):
    cedula: str
    nueva_contrasena: str
    clave_maestra: Optional[str] = None

@app.post("/cambiar_contrasena")
async def cambiar_contrasena(
    datos: PasswordRequest,
    admin_user: dict = Depends(require_admin)
):
    conn = None
    try:
        nueva_pass = datos.nueva_contrasena.strip()
        if len(nueva_pass) < 6:
            return JSONResponse({"error": "La contraseña debe tener al menos 6 caracteres."}, status_code=400)

        cedula_obj = datos.cedula.strip()
        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        c.execute("SELECT Nombre, Apellido, Tipo FROM Usuarios WHERE CI = %s", (cedula_obj,))
        u = c.fetchone()
        if not u:
            return JSONResponse({"error": "Usuario no encontrado"}, status_code=404)

        nombre_usuario = f"{u.get('Nombre') or u.get('nombre')} {u.get('Apellido') or u.get('apellido')}"
        tipo_usuario = u.get('Tipo') if u.get('Tipo') is not None else u.get('tipo')

        if int(tipo_usuario) == 0:
            if not verificar_clave_suprema(datos.clave_maestra):
                return JSONResponse(
                    {"error": "⛔ Acceso Denegado: Se requiere la Clave Suprema para cambiar la contraseña de un Administrador."},
                    status_code=403
                )

        hashed_password = get_password_hash(nueva_pass)
        c.execute("UPDATE Usuarios SET Password = %s WHERE CI = %s", (hashed_password, cedula_obj))
        conn.commit()

        registrar_auditoria(
            "CAMBIO_PASSWORD",
            f"Admin ({admin_user['cedula']}) cambió la contraseña de: {nombre_usuario} (CI: {cedula_obj})",
            admin_user["cedula"]
        )
        return JSONResponse({"mensaje": "Contraseña actualizada correctamente"})
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error cambiar_contrasena: {e}")
        return JSONResponse({"error": "Error interno al cambiar contraseña."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.post("/descargar_evidencias_zip")
async def descargar_evidencias_zip(
    ids: str = Form(...),
    current_user: dict = Depends(get_current_user)
):
    conn = None
    try:
        # Validar que todos los IDs sean enteros positivos y acotar cantidad máxima
        lista_ids = []
        for raw_id in ids.split(','):
            raw_id = raw_id.strip()
            if not raw_id:
                continue
            if not raw_id.isdigit():
                return JSONResponse({"error": "IDs de evidencias inválidos"}, status_code=400)
            lista_ids.append(int(raw_id))

        if not lista_ids:
            return JSONResponse({"error": "No hay IDs"}, status_code=400)
        if len(lista_ids) > 100:
            return JSONResponse({"error": "Máximo 100 evidencias por descarga ZIP."}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        placeholders = ','.join(['%s'] * len(lista_ids))
        if current_user["tipo"] == 0:
            c.execute(f"SELECT id, Url_Archivo FROM Evidencias WHERE id IN ({placeholders})", tuple(lista_ids))
        else:
            # Anti-IDOR: el estudiante solo puede descargar sus propias evidencias aprobadas (no referencias IA)
            c.execute(
                f"SELECT id, Url_Archivo FROM Evidencias WHERE id IN ({placeholders}) AND CI_Estudiante = %s AND Estado = 1 AND Tipo_Archivo != 'referencia'",
                tuple(lista_ids) + (current_user["cedula"],)
            )
        resultados = c.fetchall()

        if not resultados:
            return JSONResponse({"error": "No se encontraron archivos autorizados"}, status_code=404)

        zip_buffer = io.BytesIO()
        base_real = os.path.realpath(BASE_DIR)

        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for item in resultados:
                raw_url = item.get('Url_Archivo') or item.get('url_archivo') or ""
                id_ev = item.get('id') or item.get('ID')
                if not raw_url:
                    continue

                url = unquote(raw_url)
                nombre_base = os.path.basename(url.split("?", 1)[0])
                nombre_base = "".join([ch for ch in nombre_base if ch.isalnum() or ch in "._- "]) or f"archivo_{id_ev}"
                nombre_zip = f"evidencia_{id_ev}_{nombre_base}"

                archivo_agregado = False

                if "backblazeb2.com" in url or "s3" in url:
                    if s3_client and BUCKET_NAME:
                        try:
                            file_key = extraer_key_b2(raw_url)
                            if file_key:
                                file_obj = s3_client.get_object(Bucket=BUCKET_NAME, Key=file_key)
                                file_content = file_obj['Body'].read()
                                zip_file.writestr(nombre_zip, file_content)
                                archivo_agregado = True
                        except Exception as e:
                            print(f"⚠️ Error bajando ID {id_ev}: {e}")
                            zip_file.writestr(f"ERROR_ID_{id_ev}.txt", "No se pudo descargar este archivo.")
                            archivo_agregado = True

                if not archivo_agregado and "/local/" in url:
                    try:
                        local_path = os.path.basename(url.replace("/local/", "").lstrip("/"))
                        full_local_path = os.path.realpath(os.path.join(BASE_DIR, local_path))
                        if full_local_path.startswith(base_real + os.sep) and os.path.isfile(full_local_path):
                            zip_file.write(full_local_path, nombre_zip)
                        else:
                            zip_file.writestr(f"MISSING_ID_{id_ev}.txt", "Archivo no disponible.")
                    except Exception:
                        zip_file.writestr(f"ERROR_LOCAL_{id_ev}.txt", "No se pudo acceder al archivo.")

        zip_buffer.seek(0)
        fecha_str = ahora_ecuador().strftime("%Y%m%d_%H%M")
        nombre_descarga = f"seleccion_evidencias_{fecha_str}.zip"

        return StreamingResponse(
            zip_buffer,
            media_type="application/zip",
            headers={
                "Content-Disposition": f"attachment; filename={nombre_descarga}",
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

    except Exception as e:
        print(f"❌ Error CRÍTICO generando ZIP: {e}")
        return JSONResponse({"error": "Error interno generando archivo ZIP."}, status_code=500)
    finally:
        if conn:
            conn.close()

def limpieza_duplicados_startup():
    """
    V9.1 - MANTENIMIENTO INTELIGENTE (MULTI-USUARIO) CORREGIDO
    La conexión a la base de datos se mantiene abierta hasta completar la Fase 4.
    """
    print("🧹 INICIANDO PROTOCOLO DE LIMPIEZA Y MANTENIMIENTO (MODO COMPARTIDO)...")
    
    conn = None
    try:
        conn = get_db_connection()
        c = conn.cursor(cursor_factory=RealDictCursor) 
        
        # =========================================================
        # FASE 0: LIMPIEZA POR URL (SÓLO SI ES EL MISMO DUEÑO)
        # =========================================================
        print("🔍 FASE 0: Buscando URLs duplicadas en el mismo perfil...")
        c.execute("""
            SELECT Url_Archivo, CI_Estudiante, COUNT(*) as cantidad 
            FROM Evidencias 
            WHERE Url_Archivo != ''
            GROUP BY Url_Archivo, CI_Estudiante 
            HAVING COUNT(*) > 1
        """)
        duplicados_url = c.fetchall()
        
        eliminados_0 = 0
        for row in duplicados_url:
            url = row.get('Url_Archivo') or row.get('url_archivo')
            ci = row.get('CI_Estudiante') or row.get('ci_estudiante')
            
            c.execute("""
                SELECT id FROM Evidencias 
                WHERE Url_Archivo = %s AND CI_Estudiante = %s 
                ORDER BY id ASC
            """, (url, ci))
            copias = c.fetchall()
            
            for copia in copias[1:]: 
                c.execute("DELETE FROM Evidencias WHERE id = %s", (copia['id'],))
                eliminados_0 += 1
        
        if eliminados_0 > 0: print(f"   ✨ Fase 0: {eliminados_0} registros repetidos corregidos.")

        # =========================================================
        # FASE 1: REPARAR ARCHIVOS ANTIGUOS (Generar Hash faltante)
        # =========================================================
        print("⏳ FASE 1: Verificando huellas digitales (Hashes)...")
        c.execute("SELECT id, Url_Archivo FROM Evidencias WHERE Hash = 'PENDIENTE' OR Hash IS NULL")
        pendientes = c.fetchall()
        
        count_hashed = 0
        for row in pendientes:
            try:
                url = row.get('Url_Archivo') or row.get('url_archivo')
                id_ev = row.get('id')
                temp_path = None
                file_hash = None
                
                if url and "http" in url and s3_client:
                    try:
                        parsed = urlparse(url)
                        key = parsed.path.lstrip('/')
                        with tempfile.NamedTemporaryFile(delete=False) as tmp:
                            s3_client.download_fileobj(BUCKET_NAME, key, tmp)
                            temp_path = tmp.name
                        file_hash = calcular_hash(temp_path)
                    except: pass 
                elif url and "/local/" in url:
                    ruta_local = url.replace("/local/", "./")
                    if not os.path.exists(ruta_local):
                         ruta_local = os.path.join(BASE_DIR, url.replace("/local/", "").lstrip("/"))
                    if os.path.exists(ruta_local):
                        file_hash = calcular_hash(ruta_local)

                if file_hash:
                    c.execute("UPDATE Evidencias SET Hash = %s WHERE id = %s", (file_hash, id_ev))
                    count_hashed += 1
                
                if temp_path and os.path.exists(temp_path): os.remove(temp_path)
            except: pass
            
        if count_hashed > 0: print(f"   ✨ Fase 1: {count_hashed} archivos reparados.")

        # =========================================================
        # FASE 2: ELIMINAR POR HASH (SÓLO SI ES EL MISMO DUEÑO)
        # =========================================================
        print("🔍 FASE 2: Buscando contenido duplicado en el mismo perfil...")
        c.execute("""
            SELECT Hash, CI_Estudiante, COUNT(*) as cantidad 
            FROM Evidencias 
            WHERE Hash NOT IN ('PENDIENTE', '', 'RECUPERADO') 
            GROUP BY Hash, CI_Estudiante 
            HAVING COUNT(*) > 1
        """)
        grupos_hash = c.fetchall()
        
        eliminados_2 = 0
        for grupo in grupos_hash:
            hash_val = grupo.get('Hash') or grupo.get('hash')
            ci = grupo.get('CI_Estudiante') or grupo.get('ci_estudiante')

            c.execute("""
                SELECT id, Url_Archivo FROM Evidencias 
                WHERE Hash = %s AND CI_Estudiante = %s 
                ORDER BY id ASC
            """, (hash_val, ci))
            
            copias = c.fetchall()
            for copia in copias[1:]:
                c.execute("DELETE FROM Evidencias WHERE id = %s", (copia['id'],))
                eliminados_2 += 1
        
        if eliminados_2 > 0: print(f"   ✨ Fase 2: {eliminados_2} duplicados exactos eliminados.")

        # =========================================================
        # FASE 3: ELIMINAR POR NOMBRE + ESTUDIANTE
        # =========================================================
        print("🔍 FASE 3: Buscando duplicados por nombre de archivo...")
        c.execute("SELECT id, CI_Estudiante, Url_Archivo FROM Evidencias")
        todas = c.fetchall()
        agrupados = {}
        
        for ev in todas:
            url = ev.get('Url_Archivo') or ev.get('url_archivo')
            cedula = ev.get('CI_Estudiante') or ev.get('ci_estudiante')
            if not url: continue
            
            filename = os.path.basename(url)
            clean_name = re.sub(r'^\d+_', '', filename)
            clave = f"{cedula}|{clean_name}"
            
            if clave not in agrupados: agrupados[clave] = []
            agrupados[clave].append(ev)
            
        eliminados_3 = 0
        for clave, lista in agrupados.items():
            if len(lista) > 1:
                lista.sort(key=lambda x: x['id']) 
                duplicados = lista[1:] 
                for dup in duplicados:
                    c.execute("DELETE FROM Evidencias WHERE id = %s", (dup['id'],))
                    eliminados_3 += 1

        if eliminados_3 > 0: print(f"   ✨ Fase 3: {eliminados_3} archivos eliminados por nombre.")
        print(f"✅ LIMPIEZA INICIAL FINALIZADA.")

        # =========================================================
        # FASE 4: SINCRONIZACIÓN SEGURA (SOLO LECTURA / ACTUALIZAR PESO)
        # =========================================================
        print("☁️ FASE 4: Auditando existencia real en la nube...")
        c.execute("SELECT id, Url_Archivo FROM Evidencias")
        evidencias = c.fetchall()
        
        actualizados_peso = 0
        fantasmas_detectados = 0
        
        for ev in evidencias:
            url = ev.get('Url_Archivo') or ev.get('url_archivo')
            ev_id = ev.get('id')
            
            if not url: continue

            peso_kb = 0
            if "backblazeb2.com" in url or "s3" in url:
                if s3_client:
                    try:
                        parsed = urlparse(url)
                        key = parsed.path.lstrip('/')
                        meta = s3_client.head_object(Bucket=BUCKET_NAME, Key=key)
                        peso_kb = meta['ContentLength'] / 1024
                        
                        c.execute("UPDATE Evidencias SET Tamanio_KB = %s WHERE id = %s", (peso_kb, ev_id))
                        actualizados_peso += 1
                    except Exception as e:
                        error_msg = str(e)
                        if "404" in error_msg or "Not Found" in error_msg:
                            fantasmas_detectados += 1
        
        conn.commit()
        print(f"✅ FASE 4 COMPLETADA: {actualizados_peso} pesos actualizados.")
        
        # =========================================================
        # FASE 5: ACTUALIZACIÓN DE MÉTRICAS
        # =========================================================
        try:
            stats = calcular_estadisticas_reales()
            fecha_hoy = ahora_ecuador().date().isoformat()
            
            c.execute("""
                INSERT INTO Metricas_Sistema 
                (Fecha, Total_Usuarios, Total_Evidencias, Solicitudes_Pendientes, Almacenamiento_MB)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (Fecha) DO UPDATE SET
                Total_Usuarios = EXCLUDED.Total_Usuarios,
                Total_Evidencias = EXCLUDED.Total_Evidencias,
                Solicitudes_Pendientes = EXCLUDED.Solicitudes_Pendientes,
                Almacenamiento_MB = EXCLUDED.Almacenamiento_MB
            """, (fecha_hoy, stats.get("usuarios_activos",0), stats.get("total_evidencias",0), 
                  stats.get("solicitudes_pendientes",0), stats.get("almacenamiento_mb",0)))
            conn.commit()
        except Exception as e:
            print(f"⚠️ Error menor actualizando métricas: {e}")

    except Exception as e:
        print(f"❌ Error general en limpieza startup: {e}")
        import traceback
        traceback.print_exc()
    finally:
        # AHORA SÍ, LA CONEXIÓN SE CIERRA SOLO AL FINALIZAR TODO EL PROCESO
        if conn: conn.close()
        print(f"✅ MANTENIMIENTO TOTAL FINALIZADO.")

class ReasignarRequest(BaseModel):
    ids: str
    cedula_destino: str

@app.post("/reasignar_evidencias")
async def reasignar_evidencias(
    datos: ReasignarRequest,
    admin_user: dict = Depends(require_admin)
):
    """Reasignación Multi-Destino (solo Admin)."""
    conn = None
    try:
        if not datos.ids or not datos.cedula_destino:
            return JSONResponse({"error": "Faltan datos"}, status_code=400)

        ids_evidencias = []
        for raw_id in datos.ids.split(','):
            raw_id = raw_id.strip()
            if not raw_id:
                continue
            if not raw_id.isdigit():
                return JSONResponse({"error": "IDs inválidos"}, status_code=400)
            ids_evidencias.append(int(raw_id))

        cedulas_destino = [ced.strip() for ced in datos.cedula_destino.split(',') if ced.strip()]
        if not ids_evidencias or not cedulas_destino:
            return JSONResponse({"error": "Selección inválida"}, status_code=400)

        conn = get_db_connection()
        if not conn:
            return JSONResponse({"error": "Error de conexión a BD"}, status_code=500)
        c = conn.cursor(cursor_factory=RealDictCursor)

        movidos = 0
        clonados = 0
        tupla_ids = tuple(ids_evidencias)
        placeholders = ','.join(['%s'] * len(tupla_ids))

        c.execute(f"SELECT * FROM Evidencias WHERE id IN ({placeholders})", tupla_ids)
        evidencias_originales = c.fetchall()

        for ev in evidencias_originales:
            ev_id = ev.get('id') or ev.get('ID')
            url = ev.get('Url_Archivo') or ev.get('url_archivo')
            hash_arch = ev.get('Hash') or ev.get('hash')
            estado = ev.get('Estado') if ev.get('Estado') is not None else ev.get('estado')
            tipo = ev.get('Tipo_Archivo') or ev.get('tipo_archivo')
            peso = ev.get('Tamanio_KB') if ev.get('Tamanio_KB') is not None else ev.get('tamanio_kb')

            primer_destino = cedulas_destino[0]
            c.execute("UPDATE Evidencias SET CI_Estudiante = %s, Asignado_Automaticamente = 0 WHERE id = %s", (primer_destino, ev_id))
            movidos += 1

            if len(cedulas_destino) > 1:
                for otro_destino in cedulas_destino[1:]:
                    c.execute("""
                        INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
                        VALUES (%s, %s, %s, %s, %s, %s, 0)
                    """, (otro_destino, url, hash_arch, estado, tipo, peso))
                    clonados += 1

        conn.commit()
        registrar_auditoria("REASIGNAR_EVIDENCIAS", f"Admin reasignó {movidos} evidencia(s) a {len(cedulas_destino)} estudiante(s)", admin_user["cedula"])

        mensaje = "✅ Archivos asignados correctamente a 1 estudiante."
        if clonados > 0:
            mensaje += f" Y se crearon copias de la evidencia para {len(cedulas_destino)-1} estudiantes adicionales."
        return JSONResponse({"mensaje": mensaje})

    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error en reasignar_evidencias: {e}")
        return JSONResponse({"error": "Error interno al reasignar evidencias."}, status_code=500)
    finally:
        if conn:
            conn.close()

@app.delete("/confirmar_lectura_solicitud/{id_solicitud}")
async def confirmar_lectura(
    id_solicitud: int,
    current_user: dict = Depends(get_current_user)
):
    conn = None
    try:
        conn = get_db_connection()
        if not conn:
            return JSONResponse(status_code=500, content={"status": "error", "mensaje": "Error de conexión a BD"})
        cursor = conn.cursor()
        if current_user["tipo"] == 0:
            cursor.execute("DELETE FROM Solicitudes WHERE id = %s", (id_solicitud,))
        else:
            cursor.execute(
                "DELETE FROM Solicitudes WHERE id = %s AND CI_Solicitante = %s",
                (id_solicitud, current_user["cedula"])
            )
        conn.commit()
        cursor.close()
        return {"status": "ok", "mensaje": "Solicitud eliminada para ahorrar espacio."}
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error confirmar_lectura: {e}")
        return JSONResponse(status_code=500, content={"status": "error", "mensaje": "Error interno."})
    finally:
        if conn:
            conn.close()

@app.post("/limpiar_notificaciones_resueltas")
async def limpiar_notificaciones_resueltas(
    cedula: Optional[str] = Form(None),
    current_user: dict = Depends(get_current_user)
):
    conn = None
    try:
        cedula_real = current_user["cedula"]
        conn = get_db_connection()
        if not conn:
            return JSONResponse(status_code=500, content={"status": "error", "mensaje": "Error de conexión a BD"})
        c = conn.cursor()
        c.execute("DELETE FROM Solicitudes WHERE CI_Solicitante = %s AND Estado != 'PENDIENTE'", (cedula_real,))
        filas_borradas = c.rowcount
        conn.commit()
        return {"status": "ok", "mensaje": f"Se eliminaron {filas_borradas} notificaciones antiguas."}
    except Exception as e:
        if conn:
            conn.rollback()
        print(f"❌ Error limpiar_notificaciones_resueltas: {e}")
        return JSONResponse(status_code=500, content={"status": "error", "mensaje": "Error interno."})
    finally:
        if conn:
            conn.close()

@app.post("/agregar_foto_referencia")
async def agregar_foto_referencia(
    cedula: str = Form(...),
    foto: UploadFile = File(...),
    admin_user: dict = Depends(require_admin)
):
    temp_dir = None
    conn = None
    try:
        cedula = cedula.strip()
        conn = get_db_connection()
        if not conn:
            raise HTTPException(status_code=500, detail="Error de conexión a la base de datos")
        c = conn.cursor(cursor_factory=RealDictCursor)
        c.execute("SELECT CI, Tipo FROM Usuarios WHERE CI = %s", (cedula,))
        usuario = c.fetchone()
        if not usuario:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")

        temp_dir = tempfile.mkdtemp()
        path, nombre_limpio = guardar_upload_seguro(
            foto, temp_dir, ALLOWED_IMAGE_EXTS, MAX_IMAGE_BYTES, solo_imagen=True
        )

        if not s3_client:
            raise HTTPException(status_code=500, detail="Almacenamiento en nube no disponible.")

        timestamp = int(ahora_ecuador().timestamp())
        nombre_nube = f"perfiles/{cedula}_{timestamp}_{nombre_limpio}"
        url_foto = subir_archivo_b2(path, nombre_nube)

        c.execute("UPDATE Usuarios SET Foto = %s WHERE CI = %s", (url_foto, cedula))
        file_hash = calcular_hash(path)
        tamanio_kb = os.path.getsize(path) / 1024

        c.execute("""
            INSERT INTO Evidencias (CI_Estudiante, Url_Archivo, Hash, Estado, Tipo_Archivo, Tamanio_KB, Asignado_Automaticamente)
            VALUES (%s, %s, %s, 1, 'referencia', %s, 0)
        """, (cedula, url_foto, file_hash, tamanio_kb))

        conn.commit()

        tipo_u = usuario.get('Tipo') if usuario.get('Tipo') is not None else usuario.get('tipo')
        if rekog and tipo_u is not None and int(tipo_u) == 1:
            try:
                image_bytes = preparar_imagen_aws(path)
                if image_bytes:
                    rekog.index_faces(
                        CollectionId=COLLECTION_ID,
                        Image={'Bytes': image_bytes},
                        ExternalImageId=cedula,
                        MaxFaces=1,
                        QualityFilter='AUTO'
                    )
            except Exception as e_rek:
                print(f"⚠️ Error indexando rostro en AWS: {e_rek}")

        registrar_auditoria("AGREGAR_FOTO_REF", f"Admin actualizó foto de referencia de {cedula}", admin_user["cedula"])

        return JSONResponse({
            "status": "ok",
            "mensaje": "Foto de referencia actualizada correctamente.",
            "url": firmar_url_b2(url_foto)
        })

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Error interno al subir la foto de referencia.")
    finally:
        if conn:
            conn.close()
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)

class SkasnuInscripcionRequest(BaseModel):
    tipo_formulario: str
    asunto: Optional[str] = None
    datos: dict
    honey: Optional[str] = None

@app.post("/inscripcion_skasnu")
async def inscripcion_skasnu(request: Request, payload: SkasnuInscripcionRequest):
    """
    Recibe inscripciones públicas de SKASNU, las guarda como respaldo en Supabase
    y las envía de forma gratuita e inmediata vía Brevo a los correos registrados.
    """
    ip_cliente = obtener_ip_cliente(request)
    rate_limiter.check(f"skasnu_ip:{ip_cliente}", limit=5, window_seconds=600)

    # Honeypot anti-bots: si un bot llena el campo oculto, ignoramos silenciosamente
    if payload.honey and payload.honey.strip():
        return JSONResponse({"status": "ok", "mensaje": "Solicitud recibida."})

    if not isinstance(payload.datos, dict) or not payload.datos:
        raise HTTPException(status_code=400, detail="Datos de inscripción vacíos.")
    if len(payload.datos) > 25:
        raise HTTPException(status_code=400, detail="Demasiados campos enviados.")

    tipo_limpio = (payload.tipo_formulario or "SKASNU").strip()[:60]
    asunto_limpio = (payload.asunto or f"NUEVA INSCRIPCIÓN SKASNU 2027 ({tipo_limpio})").strip()[:160]

    # Limpiar y validar campos
    campos_limpios = {}
    correo_solicitante = None
    for k, v in payload.datos.items():
        clave = str(k).strip()[:60]
        if clave.startswith("_"):
            continue
        valor = str(v if v is not None else "").strip()[:2000]
        if not valor:
            continue
        campos_limpios[clave] = valor
        if ("correo" in clave.lower() or "email" in clave.lower()) and "@" in valor:
            correo_solicitante = valor

    if not campos_limpios:
        raise HTTPException(status_code=400, detail="Completa los campos del formulario.")

    # 1. Guardar respaldo en Supabase para que nunca se pierda una inscripción
    conn = None
    try:
        conn = get_db_connection()
        if conn:
            c = conn.cursor()
            c.execute("""
                CREATE TABLE IF NOT EXISTS Inscripciones_SKASNU (
                    id SERIAL PRIMARY KEY,
                    Tipo TEXT NOT NULL,
                    Correo_Solicitante TEXT,
                    Datos_JSON TEXT NOT NULL,
                    IP TEXT,
                    Fecha TIMESTAMP DEFAULT NOW()
                )
            """)
            c.execute(
                """
                INSERT INTO Inscripciones_SKASNU (Tipo, Correo_Solicitante, Datos_JSON, IP, Fecha)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (tipo_limpio, correo_solicitante or "", json.dumps(campos_limpios, ensure_ascii=False), ip_cliente, ahora_ecuador())
            )
            conn.commit()
    except Exception as e_db:
        print(f"⚠️ No se pudo guardar respaldo BD de SKASNU (se continúa con correo): {e_db}")
    finally:
        if conn:
            conn.close()

    # 2. Construir correo HTML limpio y seguro (escapado contra XSS/HTML injection)
    filas_html = []
    for k, v in campos_limpios.items():
        etiqueta = html.escape(k.replace("_", " "))
        contenido = html.escape(v).replace("\n", "<br>")
        filas_html.append(
            f"<tr>"
            f"<td style='padding:10px 14px; border:1px solid #e5e7eb; background:#f8f9fa; font-weight:600; color:#374151; width:35%;'>{etiqueta}</td>"
            f"<td style='padding:10px 14px; border:1px solid #e5e7eb; color:#111827;'>{contenido}</td>"
            f"</tr>"
        )

    fecha_ec = ahora_ecuador().strftime("%d/%m/%Y %H:%M")
    cuerpo_html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 650px; margin: 0 auto; border: 1px solid #e0e0e0; border-radius: 12px; overflow: hidden;">
        <div style="background: linear-gradient(135deg, #6A0DAD, #4a0072); padding: 22px; text-align: center; color: white;">
            <h2 style="margin: 0; font-size: 20px;">SKASNU 2027 — Nueva Inscripción</h2>
            <p style="margin: 6px 0 0 0; font-size: 13px; opacity: 0.9;">{html.escape(asunto_limpio)}</p>
        </div>
        <div style="padding: 24px; background: #ffffff;">
            <table style="width: 100%; border-collapse: collapse; font-size: 14px;">
                {''.join(filas_html)}
            </table>
            <p style="margin-top: 18px; font-size: 12px; color: #6b7280;">
                Recibido el {fecha_ec} (hora Ecuador) desde el portal oficial de la Unidad Educativa Particular Despertar.
                {"Puedes responder directamente a este correo para contactar al solicitante." if correo_solicitante else ""}
            </p>
        </div>
    </div>
    """

    # 3. Enviar a TODOS los correos registrados para SKASNU vía Brevo (100% gratis)
    destinatarios_str = os.environ.get(
        "SKASNU_RECIPIENTS",
        "despertaronu@gmail.com,tippabloeducacion@gmail.com"
    )
    destinatarios = [e.strip() for e in destinatarios_str.split(",") if e.strip() and "@" in e]

    enviado = enviar_correo_real(
        destinatario=destinatarios,
        asunto=asunto_limpio,
        mensaje=cuerpo_html,
        html_mode=True,
        reply_to=correo_solicitante,
        sender_name="SKASNU 2027 - U.E. Despertar"
    )

    if enviado:
        return JSONResponse({
            "status": "ok",
            "mensaje": "Inscripción enviada correctamente."
        })

    # Si Brevo no está configurado o falló, devolvemos 502 para que SKASNU.html active el respaldo automático
    return JSONResponse(
        status_code=502,
        content={"status": "error", "mensaje": "Servicio principal de correo temporalmente no disponible."}
    )

if __name__ == "__main__":
    import uvicorn
    import os
    
    puerto_railway = int(os.environ.get("PORT", 8080))
    
    print("=" * 60)
    print("🚀 SISTEMA EDUCATIVO DESPERTAR - BACKEND V7.0")
    print("=" * 60)
    print(f"🌍 Servidor forzado en Host: 0.0.0.0 | Puerto: {puerto_railway}")
    
    uvicorn.run("main:app", host="0.0.0.0", port=puerto_railway, access_log=False)