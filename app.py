"""
=============================================================
  SISTEMA DE AUTENTICACIÓN Y AUTORIZACIÓN - BIBLIOTECA SEGURA
  Proyecto: Fundamentos de Seguridad de la Información
  Temas: Tríada CID, Autenticación, Autorización, RBAC, Ética
=============================================================
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import sqlite3
import bcrypt
import pyotp
import qrcode
import io
import base64
import re
import datetime
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)  # Clave secreta para sesiones

# ============================================================
#  BASE DE DATOS - Inicialización
# ============================================================

def init_db():
    """Crea las tablas necesarias si no existen."""
    conn = sqlite3.connect('database.db')
    c = conn.cursor()

    # Tabla usuarios
    c.execute('''
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'USER',
            totp_secret TEXT,
            totp_enabled INTEGER DEFAULT 0,
            fecha_registro TEXT NOT NULL,
            activo INTEGER DEFAULT 1
        )
    ''')

    # Tabla libros
    c.execute('''
        CREATE TABLE IF NOT EXISTS libros (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            titulo TEXT NOT NULL,
            autor TEXT NOT NULL,
            anio INTEGER,
            disponible INTEGER DEFAULT 1
        )
    ''')

    # Tabla logs de auditoría
    c.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT NOT NULL,
            accion TEXT NOT NULL,
            ip TEXT,
            resultado TEXT NOT NULL,
            fecha TEXT NOT NULL
        )
    ''')

    # Crear admin por defecto si no existe
    admin_pass = bcrypt.hashpw("Admin@12345".encode(), bcrypt.gensalt()).decode()
    totp_secret = pyotp.random_base32()
    try:
        c.execute('''
            INSERT INTO usuarios (username, email, password_hash, role, totp_secret, totp_enabled, fecha_registro)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', ('admin', 'admin@biblioteca.com', admin_pass, 'ADMIN', totp_secret, 0,
              datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    except sqlite3.IntegrityError:
        pass  # Admin ya existe

    # Insertar libros de ejemplo
    libros_ejemplo = [
        ('El Quijote', 'Miguel de Cervantes', 1605),
        ('Cien Años de Soledad', 'Gabriel García Márquez', 1967),
        ('1984', 'George Orwell', 1949),
        ('El Principito', 'Antoine de Saint-Exupéry', 1943),
    ]
    for libro in libros_ejemplo:
        try:
            c.execute('INSERT INTO libros (titulo, autor, anio) VALUES (?, ?, ?)', libro)
        except:
            pass

    conn.commit()
    conn.close()


# ============================================================
#  UTILIDADES DE SEGURIDAD
# ============================================================

def validar_contrasena(password):
    """
    Valida que la contraseña cumpla con los requisitos de seguridad.
    
    Criterios (Tríada CID - Confidencialidad):
    - Mínimo 8 caracteres
    - Al menos una letra mayúscula
    - Al menos una letra minúscula
    - Al menos un número
    - Al menos un carácter especial
    - No contiene espacios
    
    Returns: (bool, list_of_errors)
    """
    errores = []

    if len(password) < 8:
        errores.append("❌ Mínimo 8 caracteres")
    else:
        errores.append("✅ Mínimo 8 caracteres")

    if not re.search(r'[A-Z]', password):
        errores.append("❌ Al menos una letra MAYÚSCULA")
    else:
        errores.append("✅ Al menos una letra MAYÚSCULA")

    if not re.search(r'[a-z]', password):
        errores.append("❌ Al menos una letra minúscula")
    else:
        errores.append("✅ Al menos una letra minúscula")

    if not re.search(r'\d', password):
        errores.append("❌ Al menos un número")
    else:
        errores.append("✅ Al menos un número")

    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-]', password):
        errores.append("❌ Al menos un carácter especial (!@#$%^&*...)")
    else:
        errores.append("✅ Al menos un carácter especial")

    if ' ' in password:
        errores.append("❌ No debe contener espacios")
    else:
        errores.append("✅ Sin espacios")

    es_valida = all(e.startswith("✅") for e in errores)
    return es_valida, errores


def calcular_fuerza(password):
    """
    Calcula la fuerza de la contraseña (0-100).
    Returns: (porcentaje, nivel, color)
    """
    puntos = 0

    if len(password) >= 8:   puntos += 20
    if len(password) >= 12:  puntos += 10
    if len(password) >= 16:  puntos += 10
    if re.search(r'[A-Z]', password):              puntos += 15
    if re.search(r'[a-z]', password):              puntos += 15
    if re.search(r'\d', password):                 puntos += 15
    if re.search(r'[!@#$%^&*(),.?":{}|<>_\-]', password): puntos += 15

    if puntos <= 30:
        return puntos, "Muy débil", "#e74c3c"
    elif puntos <= 50:
        return puntos, "Débil", "#e67e22"
    elif puntos <= 70:
        return puntos, "Moderada", "#f1c40f"
    elif puntos <= 85:
        return puntos, "Fuerte", "#2ecc71"
    else:
        return puntos, "Muy fuerte", "#27ae60"


def registrar_log(usuario, accion, resultado, ip="127.0.0.1"):
    """
    Registra cada acción en la base de datos para auditoría.
    Principio: Integridad (Tríada CID)
    """
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('''
        INSERT INTO logs (usuario, accion, ip, resultado, fecha)
        VALUES (?, ?, ?, ?, ?)
    ''', (usuario, accion, ip, resultado,
          datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()


def obtener_ip():
    """Obtiene la IP del cliente."""
    return request.remote_addr or "0.0.0.0"


# ============================================================
#  DECORADORES DE AUTORIZACIÓN - RBAC
# ============================================================

from functools import wraps

def requiere_login(f):
    """Verifica que el usuario esté autenticado."""
    @wraps(f)
    def decorador(*args, **kwargs):
        if 'usuario_id' not in session:
            flash('⚠️ Debes iniciar sesión primero.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorador


def requiere_rol(*roles):
    """
    Verifica que el usuario tenga el rol requerido.
    Implementa RBAC (Role-Based Access Control) y
    el Principio de Mínimo Privilegio.
    """
    def decorador_externo(f):
        @wraps(f)
        def decorador(*args, **kwargs):
            if 'usuario_id' not in session:
                flash('⚠️ Debes iniciar sesión.', 'warning')
                return redirect(url_for('login'))
            if session.get('rol') not in roles:
                registrar_log(
                    session.get('username', 'desconocido'),
                    f"Intento de acceso no autorizado a {request.path}",
                    "DENEGADO",
                    obtener_ip()
                )
                flash('🚫 Acceso denegado: No tienes permisos suficientes.', 'danger')
                return redirect(url_for('panel'))
            return f(*args, **kwargs)
        return decorador
    return decorador_externo


# ============================================================
#  RUTAS - REGISTRO
# ============================================================

@app.route('/')
def index():
    if 'usuario_id' in session:
        return redirect(url_for('panel'))
    return redirect(url_for('registro'))


@app.route('/registro', methods=['GET', 'POST'])
def registro():
    """
    Registro de nuevos usuarios.
    - Valida contraseña fuerte
    - Hashea la contraseña con bcrypt (Confidencialidad)
    - Asigna rol USER por defecto (Mínimo Privilegio)
    - Genera secreto TOTP para 2FA
    """
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        # --- Validaciones básicas ---
        if not username or not email or not password:
            flash('⚠️ Todos los campos son obligatorios.', 'warning')
            return render_template('registro.html')

        if len(username) < 3 or len(username) > 20:
            flash('⚠️ El usuario debe tener entre 3 y 20 caracteres.', 'warning')
            return render_template('registro.html')

        if not re.match(r'^[a-zA-Z0-9_]+$', username):
            flash('⚠️ El usuario solo puede contener letras, números y _.', 'warning')
            return render_template('registro.html')

        if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email):
            flash('⚠️ Email inválido.', 'warning')
            return render_template('registro.html')

        if password != confirm:
            flash('⚠️ Las contraseñas no coinciden.', 'warning')
            return render_template('registro.html')

        # --- Validación de contraseña fuerte ---
        es_valida, criterios = validar_contrasena(password)
        if not es_valida:
            flash('⚠️ La contraseña no cumple los requisitos de seguridad.', 'warning')
            return render_template('registro.html', criterios=criterios, password_ingresada=True)

        # --- Hashear contraseña (bcrypt) ---
        salt = bcrypt.gensalt(rounds=12)  # rounds=12 aumenta la seguridad
        password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

        # --- Generar secreto TOTP para 2FA ---
        totp_secret = pyotp.random_base32()

        # --- Guardar en base de datos ---
        try:
            conn = sqlite3.connect('database.db')
            c = conn.cursor()
            c.execute('''
                INSERT INTO usuarios (username, email, password_hash, role, totp_secret, totp_enabled, fecha_registro)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (username, email, password_hash, 'USER', totp_secret, 0,
                  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit()
            conn.close()

            registrar_log(username, "Registro de nuevo usuario", "EXITOSO", obtener_ip())
            flash(f'✅ Cuenta creada exitosamente. ¡Bienvenido, {username}!', 'success')
            return redirect(url_for('login'))

        except sqlite3.IntegrityError as e:
            if 'username' in str(e):
                flash('⚠️ Ese nombre de usuario ya está en uso.', 'warning')
            elif 'email' in str(e):
                flash('⚠️ Ese email ya está registrado.', 'warning')
            return render_template('registro.html')

    return render_template('registro.html')


# ============================================================
#  RUTAS - LOGIN
# ============================================================

@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Autenticación de usuarios.
    Factor 1: Contraseña verificada con bcrypt.
    """
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute('SELECT * FROM usuarios WHERE username = ? AND activo = 1', (username,))
        usuario = c.fetchone()
        conn.close()

        if usuario and bcrypt.checkpw(password.encode('utf-8'), usuario[3].encode('utf-8')):
            # Guardar en sesión temporalmente para el paso 2FA
            session['pre_auth_id']    = usuario[0]
            session['pre_auth_user']  = usuario[1]
            session['pre_auth_rol']   = usuario[4]
            session['totp_secret']    = usuario[5]
            session['totp_enabled']   = usuario[6]

            registrar_log(username, "Login - Factor 1 exitoso", "PENDIENTE_2FA", obtener_ip())
            return redirect(url_for('verificar_2fa'))
        else:
            registrar_log(username or "desconocido", "Intento de login fallido", "FALLIDO", obtener_ip())
            flash('❌ Usuario o contraseña incorrectos.', 'danger')

    return render_template('login.html')


@app.route('/2fa', methods=['GET', 'POST'])
def verificar_2fa():
    """
    Autenticación Factor 2: Código TOTP.
    """
    if 'pre_auth_id' not in session:
        return redirect(url_for('login'))

    # Generar QR si el usuario aún no activó 2FA
    qr_data = None
    if not session.get('totp_enabled'):
        totp_uri = pyotp.totp.TOTP(session['totp_secret']).provisioning_uri(
            name=session['pre_auth_user'],
            issuer_name="Biblioteca Segura"
        )
        img = qrcode.make(totp_uri)
        buf = io.BytesIO()
        img.save(buf)
        qr_data = base64.b64encode(buf.getvalue()).decode()

    if request.method == 'POST':
        codigo = request.form.get('codigo', '').strip()
        totp = pyotp.TOTP(session['totp_secret'])

        if totp.verify(codigo, valid_window=1):
            # Autenticación completa - crear sesión real
            session['usuario_id'] = session.pop('pre_auth_id')
            session['username']   = session.pop('pre_auth_user')
            session['rol']        = session.pop('pre_auth_rol')
            session.pop('totp_secret', None)
            session.pop('totp_enabled', None)

            # Activar 2FA si es la primera vez
            conn = sqlite3.connect('database.db')
            c = conn.cursor()
            c.execute('UPDATE usuarios SET totp_enabled = 1 WHERE id = ?', (session['usuario_id'],))
            conn.commit()
            conn.close()

            registrar_log(session['username'], "Login completo con 2FA", "EXITOSO", obtener_ip())
            flash(f'✅ Bienvenido, {session["username"]}! Rol: {session["rol"]}', 'success')
            return redirect(url_for('panel'))
        else:
            registrar_log(session.get('pre_auth_user', '?'), "Código 2FA incorrecto", "FALLIDO", obtener_ip())
            flash('❌ Código incorrecto. Intenta de nuevo.', 'danger')

    return render_template('2fa.html', qr_data=qr_data, username=session.get('pre_auth_user'))


# ============================================================
#  RUTAS - PANEL PRINCIPAL
# ============================================================

@app.route('/panel')
@requiere_login
def panel():
    """Panel principal, diferente según el rol."""
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('SELECT * FROM usuarios WHERE id = ?', (session['usuario_id'],))
    usuario = c.fetchone()
    c.execute('SELECT * FROM libros WHERE disponible = 1')
    libros = c.fetchall()
    conn.close()
    return render_template('panel.html', usuario=usuario, libros=libros, rol=session['rol'])


@app.route('/perfil')
@requiere_login
def perfil():
    """Perfil propio del usuario (accesible por todos los roles)."""
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('SELECT id, username, email, role, fecha_registro FROM usuarios WHERE id = ?',
              (session['usuario_id'],))
    usuario = c.fetchone()
    conn.close()
    return render_template('perfil.html', usuario=usuario)


# ============================================================
#  RUTAS - ADMIN (solo ADMIN)
# ============================================================

@app.route('/admin/usuarios')
@requiere_login
@requiere_rol('ADMIN')
def admin_usuarios():
    """Lista todos los usuarios. Solo ADMIN."""
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('SELECT id, username, email, role, fecha_registro, activo FROM usuarios')
    usuarios = c.fetchall()
    conn.close()
    registrar_log(session['username'], "Acceso a lista de usuarios", "EXITOSO", obtener_ip())
    return render_template('admin_usuarios.html', usuarios=usuarios)


@app.route('/admin/asignar_rol', methods=['POST'])
@requiere_login
@requiere_rol('ADMIN')
def asignar_rol():
    """Asigna un rol a un usuario. Solo ADMIN."""
    usuario_id = request.form.get('usuario_id')
    nuevo_rol  = request.form.get('rol')

    roles_validos = ['USER', 'ADMIN', 'AUDITOR']
    if nuevo_rol not in roles_validos:
        flash('⚠️ Rol no válido.', 'warning')
        return redirect(url_for('admin_usuarios'))

    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('SELECT username FROM usuarios WHERE id = ?', (usuario_id,))
    target = c.fetchone()
    if target:
        c.execute('UPDATE usuarios SET role = ? WHERE id = ?', (nuevo_rol, usuario_id))
        conn.commit()
        registrar_log(session['username'],
                      f"Cambio de rol: {target[0]} → {nuevo_rol}", "EXITOSO", obtener_ip())
        flash(f'✅ Rol de {target[0]} actualizado a {nuevo_rol}.', 'success')
    conn.close()
    return redirect(url_for('admin_usuarios'))


@app.route('/admin/libros', methods=['GET', 'POST'])
@requiere_login
@requiere_rol('ADMIN')
def admin_libros():
    """Agrega libros. Solo ADMIN."""
    if request.method == 'POST':
        titulo = request.form.get('titulo', '').strip()
        autor  = request.form.get('autor', '').strip()
        anio   = request.form.get('anio', '').strip()
        if titulo and autor:
            conn = sqlite3.connect('database.db')
            c = conn.cursor()
            c.execute('INSERT INTO libros (titulo, autor, anio) VALUES (?, ?, ?)',
                      (titulo, autor, anio or None))
            conn.commit()
            conn.close()
            registrar_log(session['username'], f"Libro agregado: {titulo}", "EXITOSO", obtener_ip())
            flash(f'✅ Libro "{titulo}" agregado.', 'success')
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('SELECT * FROM libros')
    libros = c.fetchall()
    conn.close()
    return render_template('admin_libros.html', libros=libros)


# ============================================================
#  RUTAS - AUDITOR (solo AUDITOR y ADMIN)
# ============================================================

@app.route('/logs')
@requiere_login
@requiere_rol('AUDITOR', 'ADMIN')
def ver_logs():
    """Logs de auditoría. Solo AUDITOR y ADMIN (solo lectura)."""
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('SELECT * FROM logs ORDER BY id DESC LIMIT 100')
    logs = c.fetchall()
    conn.close()
    registrar_log(session['username'], "Acceso a logs de auditoría", "EXITOSO", obtener_ip())
    return render_template('logs.html', logs=logs)


# ============================================================
#  API - Validación en tiempo real (AJAX)
# ============================================================

@app.route('/api/validar_password', methods=['POST'])
def api_validar_password():
    """Endpoint para validar contraseña en tiempo real desde el frontend."""
    data = request.get_json()
    password = data.get('password', '')
    es_valida, criterios = validar_contrasena(password)
    fuerza, nivel, color = calcular_fuerza(password)
    return jsonify({
        'valida': es_valida,
        'criterios': criterios,
        'fuerza': fuerza,
        'nivel': nivel,
        'color': color
    })


# ============================================================
#  LOGOUT
# ============================================================

@app.route('/logout')
@requiere_login
def logout():
    registrar_log(session.get('username', '?'), "Cierre de sesión", "EXITOSO", obtener_ip())
    session.clear()
    flash('👋 Sesión cerrada correctamente.', 'info')
    return redirect(url_for('login'))


# ============================================================
#  INICIO
# ============================================================

if __name__ == '__main__':
    init_db()
    print("=" * 60)
    print("  BIBLIOTECA SEGURA - Sistema de Autenticación")
    print("  http://127.0.0.1:5000")
    print("  Admin por defecto → usuario: admin | pass: Admin@12345")
    print("=" * 60)
    app.run(debug=True)
