from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
import re
import os
from functools import wraps
from openai import OpenAI  # Importación actualizada
from datetime import datetime

app = Flask(__name__)

# Configuration
app.config['SECRET_KEY'] = os.urandom(24)
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = 'Mdet0805!.'
app.config['MYSQL_DB'] = 'flask_auth'
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

# Inicialización del cliente OpenAI (nueva forma)
client = OpenAI(api_key="insert api_key")

# Initialize MySQL
mysql = MySQL(app)

# ----------------------------
# Decoradores
# ----------------------------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash('Por favor, inicie sesión para acceder a esta página', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash('Por favor, inicie sesión para acceder a esta página', 'danger')
            return redirect(url_for('login'))
        elif session.get('role') != 'admin':
            flash('No tienes permiso para acceder a esta página', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

# ----------------------------
# Rutas
# ----------------------------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        role = 'cliente'
        
        error = None
        
        cur = mysql.connection.cursor()
        
        # Verificar si existe el nombre de usuario
        cur.execute("SELECT * FROM users WHERE username = %s", [username])
        user = cur.fetchone()
        if user:
            error = 'El usuario ya existe'
        
        # Verificar si existe el correo
        cur.execute("SELECT * FROM users WHERE email = %s", [email])
        user = cur.fetchone()
        if user:
            error = 'El correo electrónico ya existe'
        
        # Validar formato de email
        if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email):
            error = 'Formato de correo inválido'
        
        # Verificar longitud de contraseña
        if len(password) < 8:
            error = 'La contraseña debe tener al menos 8 caracteres'
        
        # Verificar coincidencia de contraseñas
        if password != confirm_password:
            error = 'Las contraseñas no coinciden'
        
        if error is None:
            hashed_password = generate_password_hash(password)
            cur.execute("""
                INSERT INTO users (username, email, password, role) 
                VALUES (%s, %s, %s, %s)
            """, (username, email, hashed_password, role))
            
            mysql.connection.commit()
            cur.close()
            
            flash('Registro exitoso, puedes ingresar ahora', 'success')
            return redirect(url_for('login'))
        
        cur.close()
        flash(error, 'danger')
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password_candidate = request.form['password']
        
        cur = mysql.connection.cursor()
        result = cur.execute("SELECT * FROM users WHERE username = %s", [username])
        
        if result > 0:
            user = cur.fetchone()
            stored_hash = user['password']
            
            if check_password_hash(stored_hash, password_candidate):
                session['logged_in'] = True
                session['username'] = username
                session['user_id'] = user['id']
                session['role'] = user['role']
                
                flash('Has iniciado sesión correctamente', 'success')
                
                if user['role'] == 'admin':
                    return redirect(url_for('admin_dashboard'))
                else:
                    return redirect(url_for('dashboard'))
            else:
                error = 'Credenciales inválidas'
                flash(error, 'danger')
                return render_template('login.html')
        else:
            error = 'Usuario no encontrado'
            flash(error, 'danger')
            return render_template('login.html')
        
        cur.close()
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash('Ya has cerrado sesión', 'success')
    return redirect(url_for('login'))

# ----------------------------
# Rutas de administrador
# ----------------------------
@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    cur = mysql.connection.cursor()
    
    # Contar usuarios por rol
    cur.execute("SELECT role, COUNT(*) as count FROM users GROUP BY role")
    user_stats = cur.fetchall()
    
    # Últimos usuarios registrados
    cur.execute("SELECT * FROM users ORDER BY register_date DESC LIMIT 5")
    recent_users = cur.fetchall()
    
    # Pagos recientes
    cur.execute("""
        SELECT p.*, u.username 
        FROM payments p 
        JOIN users u ON p.user_id = u.id 
        ORDER BY p.payment_date DESC LIMIT 5
    """)
    recent_payments = cur.fetchall()
    
    cur.close()
    
    return render_template('admin_dashboard.html',
                           user_stats=user_stats,
                           recent_users=recent_users,
                           recent_payments=recent_payments)

@app.route('/admin/users')
@admin_required
def admin_users():
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users ORDER BY register_date DESC")
    users = cur.fetchall()
    cur.close()
    
    return render_template('admin_users.html', users=users)

@app.route('/admin/user/<int:user_id>', methods=['GET', 'POST'])
@admin_required
def admin_user_edit(user_id):
    cur = mysql.connection.cursor()
    
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        role = request.form['role']
        
        cur.execute("""
            UPDATE users
            SET username = %s, email = %s, role = %s
            WHERE id = %s
        """, (username, email, role, user_id))
        
        if 'password' in request.form and request.form['password']:
            hashed_password = generate_password_hash(request.form['password'])
            cur.execute("UPDATE users SET password = %s WHERE id = %s",
                        (hashed_password, user_id))
        
        mysql.connection.commit()
        flash('Usuario actualizado correctamente', 'success')
        return redirect(url_for('admin_users'))
    
    # Cargar datos del usuario
    cur.execute("SELECT * FROM users WHERE id = %s", [user_id])
    user = cur.fetchone()
    
    if not user:
        flash('Usuario no encontrado', 'danger')
        return redirect(url_for('admin_users'))
    
    cur.close()
    
    return render_template('admin_user_edit.html', user=user)

@app.route('/admin/user/add', methods=['GET', 'POST'])
@admin_required
def admin_user_add():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        role = request.form['role']
        
        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM users WHERE username = %s OR email = %s",
                    [username, email])
        existing_user = cur.fetchone()
        
        if existing_user:
            flash('El nombre de usuario o correo ya están en uso', 'danger')
            return render_template('admin_user_add.html')
        
        hashed_password = generate_password_hash(password)
        cur.execute("""
            INSERT INTO users (username, email, password, role)
            VALUES (%s, %s, %s, %s)
        """, (username, email, hashed_password, role))
        
        mysql.connection.commit()
        cur.close()
        
        flash('Usuario creado correctamente', 'success')
        return redirect(url_for('admin_users'))
    
    return render_template('admin_user_add.html')

@app.route('/admin/user/confirm_delete/<int:user_id>')
@admin_required
def admin_user_confirm_delete(user_id):
    """Página de confirmación para eliminar usuarios"""
    cur = mysql.connection.cursor()
    cur.execute("SELECT id, username FROM users WHERE id = %s", [user_id])
    user = cur.fetchone()
    cur.close()
    
    if not user:
        flash('Usuario no encontrado', 'danger')
        return redirect(url_for('admin_users'))
        
    return render_template('admin_user_confirm_delete.html', user=user)

@app.route('/admin/user/delete/<int:user_id>', methods=['POST'])
@admin_required
def admin_user_delete(user_id):
    """Procesa la eliminación de un usuario"""
    try:
        # Evitar que un administrador elimine su propio usuario
        if user_id == session.get('user_id'):
            flash('No puedes eliminar tu propio usuario', 'danger')
            return redirect(url_for('admin_users'))
        
        cur = mysql.connection.cursor()
        
        # Verificar si el usuario existe
        cur.execute("SELECT username FROM users WHERE id = %s", [user_id])
        user = cur.fetchone()
        
        if not user:
            flash('Usuario no encontrado', 'danger')
            return redirect(url_for('admin_users'))
            
        # Eliminar el usuario
        cur.execute("DELETE FROM users WHERE id = %s", [user_id])
        mysql.connection.commit()
        cur.close()
        
        flash(f'Usuario "{user["username"]}" eliminado correctamente', 'success')
    except Exception as e:
        flash(f'Error al eliminar usuario: {str(e)}', 'danger')
    
    return redirect(url_for('admin_users'))

@app.route('/admin/payments')
@admin_required
def admin_payments():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT p.*, u.username 
        FROM payments p 
        JOIN users u ON p.user_id = u.id 
        ORDER BY p.payment_date DESC
    """)
    payments = cur.fetchall()
    cur.close()
    
    return render_template('admin_payments.html', payments=payments)

@app.route('/admin/payment/add', methods=['GET', 'POST'])
@admin_required
def admin_payment_add():
    if request.method == 'POST':
        user_id = request.form['user_id']
        amount = request.form['amount']
        payment_date = request.form['payment_date']
        expiry_date = request.form['expiry_date']
        status = request.form['status']
        
        cur = mysql.connection.cursor()
        cur.execute("""
            INSERT INTO payments (user_id, amount, payment_date, expiry_date, status)
            VALUES (%s, %s, %s, %s, %s)
        """, (user_id, amount, payment_date, expiry_date, status))
        
        mysql.connection.commit()
        cur.close()
        
        flash('Pago registrado correctamente', 'success')
        return redirect(url_for('admin_payments'))
    
    # Listar clientes para selección
    cur = mysql.connection.cursor()
    cur.execute("SELECT id, username FROM users WHERE role = 'cliente'")
    users = cur.fetchall()
    cur.close()
    
    return render_template('admin_payment_add.html', users=users)

# ----------------------------
# Rutas de cliente
# ----------------------------
@app.route('/my_payments')
@login_required
def my_payments():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT * FROM payments
        WHERE user_id = %s
        ORDER BY payment_date DESC
    """, [session['user_id']])
    payments = cur.fetchall()
    cur.close()
    
    return render_template('my_payments.html', payments=payments)

# Unica definición del dashboard que mezcla TODA la lógica (estado de pago + perfil de salud + rutinas).
@app.route('/dashboard')
@login_required
def dashboard():
    cur = mysql.connection.cursor()
    
    # Perfil de salud
    cur.execute("SELECT * FROM health_profiles WHERE user_id = %s", [session['user_id']])
    health_profile = cur.fetchone()
    
    # Rutinas personalizadas
    cur.execute("SELECT * FROM personalized_routines WHERE user_id = %s ORDER BY created_at DESC", [session['user_id']])
    routines = cur.fetchall()
    
    # Estado de pago: obtener el último pago y determinar si la membresía sigue activa
    cur.execute("""
        SELECT * FROM payments 
        WHERE user_id = %s 
        ORDER BY expiry_date DESC 
        LIMIT 1
    """, [session['user_id']])
    payment = cur.fetchone()

    # Entrenamientos de la semana (últimos 7 días)
    cur.execute("""
        SELECT COUNT(*) AS week_count
        FROM progress
        WHERE user_id = %s
          AND measurement_date >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)
    """, [session['user_id']])
    week_stats = cur.fetchone()
    progress_week_count = week_stats['week_count'] if week_stats else 0

    # Consistencia (días únicos con registros en últimos 30 días)
    cur.execute("""
        SELECT COUNT(DISTINCT measurement_date) AS active_days
        FROM progress
        WHERE user_id = %s
          AND measurement_date >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)
    """, [session['user_id']])
    consistency_stats = cur.fetchone()
    active_days = consistency_stats['active_days'] if consistency_stats else 0
    consistency_percent = min(int((active_days / 30) * 100), 100)

    # Serie para gráfica (peso)
    cur.execute("""
        SELECT measurement_date, weight
        FROM progress
        WHERE user_id = %s
        ORDER BY measurement_date DESC
        LIMIT 8
    """, [session['user_id']])
    chart_rows = cur.fetchall()
    
    cur.close()
    
    membership_active = False
    if payment:
        today = datetime.now().date()
        if payment['expiry_date'] >= today and payment['status'] == 'pagado':
            membership_active = True

    # Porcentaje de completitud del perfil de salud
    health_completion_percent = 0
    if health_profile:
        profile_fields = [
            health_profile.get('age'),
            health_profile.get('height'),
            health_profile.get('weight'),
            health_profile.get('medical_conditions'),
            health_profile.get('medications'),
            health_profile.get('injuries'),
            health_profile.get('fitness_goals')
        ]
        filled_fields = [v for v in profile_fields if v is not None and str(v).strip() != ""]
        health_completion_percent = int((len(filled_fields) / len(profile_fields)) * 100)

    # Formateo de puntos para Chart.js
    chart_rows = list(reversed(chart_rows)) if chart_rows else []
    chart_labels = []
    chart_values = []
    for row in chart_rows:
        measurement_date = row.get('measurement_date')
        weight_value = row.get('weight')
        if measurement_date and weight_value is not None:
            chart_labels.append(measurement_date.strftime('%d/%m'))
            chart_values.append(float(weight_value))

    # Métrica de rendimiento (variación de peso entre primer y último punto)
    ai_performance_label = "+0%"
    if len(chart_values) >= 2 and chart_values[0] > 0:
        delta_pct = ((chart_values[-1] - chart_values[0]) / chart_values[0]) * 100
        ai_performance_label = f"{delta_pct:+.1f}%"
    
    return render_template('dashboard.html',
                           health_profile=health_profile,
                           routines=routines,
                           payment=payment,
                           membership_active=membership_active,
                           health_completion_percent=health_completion_percent,
                           progress_week_count=progress_week_count,
                           consistency_percent=consistency_percent,
                           ai_performance_label=ai_performance_label,
                           chart_labels=chart_labels,
                           chart_values=chart_values)

@app.route('/health_profile', methods=['GET', 'POST'])
@login_required
def health_profile():
    if request.method == 'POST':
        age = request.form['age']
        height = request.form['height']
        weight = request.form['weight']
        medical_conditions = request.form['medical_conditions']
        medications = request.form['medications']
        injuries = request.form['injuries']
        fitness_goals = request.form['fitness_goals']
        
        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM health_profiles WHERE user_id = %s", [session['user_id']])
        profile = cur.fetchone()
        
        if profile:
            cur.execute("""
                UPDATE health_profiles 
                SET age=%s, height=%s, weight=%s, medical_conditions=%s, 
                    medications=%s, injuries=%s, fitness_goals=%s
                WHERE user_id=%s
            """, (age, height, weight, medical_conditions, medications, injuries, fitness_goals, session['user_id']))
        else:
            cur.execute("""
                INSERT INTO health_profiles
                (user_id, age, height, weight, medical_conditions, medications, injuries, fitness_goals)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """, (session['user_id'], age, height, weight, medical_conditions, medications, injuries, fitness_goals))
        
        mysql.connection.commit()
        cur.close()
        
        flash('Perfil de salud actualizado exitosamente', 'success')
        return redirect(url_for('dashboard'))
    
    # Obtener perfil si existe
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM health_profiles WHERE user_id = %s", [session['user_id']])
    profile = cur.fetchone()
    cur.close()
    
    return render_template('health_profile.html', profile=profile)

@app.route('/generate_routine', methods=['GET', 'POST'])
@login_required
def generate_routine():
    if request.method == 'POST':
        additional_info = request.form['additional_info']
        routine_type = request.form['routine_type']
        
        # Verificar si el usuario tiene perfil de salud
        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM health_profiles WHERE user_id = %s", [session['user_id']])
        profile = cur.fetchone()
        cur.close()
        
        if not profile:
            flash('Por favor complete su perfil de salud primero', 'danger')
            return redirect(url_for('health_profile'))
        
        # Prompt para la API de OpenAI
        prompt = f"""
        Genera una rutina de ejercicios personalizada para un cliente de gimnasio con el siguiente perfil:
        
        - Edad: {profile['age']} años
        - Altura: {profile['height']} cm
        - Peso: {profile['weight']} kg
        - Condiciones médicas: {profile['medical_conditions']}
        - Medicamentos: {profile['medications']}
        - Lesiones: {profile['injuries']}
        - Objetivos de fitness: {profile['fitness_goals']}
        - Tipo de rutina solicitada: {routine_type}
        - Información adicional: {additional_info}
        
        La rutina debe ser segura considerando cualquier condición médica, medicamento o lesión mencionada.
        Proporciona una rutina detallada que incluya:
        1. Calentamiento
        2. Ejercicios principales con series, repeticiones y descansos
        3. Enfriamiento
        4. Recomendaciones de frecuencia semanal
        5. Precauciones específicas basadas en su perfil de salud
        """
        
        try:
            # Llamada actualizada a la API de OpenAI
            response = client.chat.completions.create(
                model="gpt-3.5-turbo",
                messages=[
                    {"role": "system",
                     "content": "Eres un entrenador personal experto en crear rutinas de ejercicio personalizadas, seguras y efectivas considerando condiciones médicas y limitaciones físicas."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=1500,
                temperature=0.7
            )
            
            # Forma actualizada de acceder al contenido generado
            generated_routine = response.choices[0].message.content
            
            # Guardar la rutina en la BD
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO personalized_routines
                (user_id, routine_type, additional_info, generated_routine)
                VALUES (%s, %s, %s, %s)
            """, (session['user_id'], routine_type, additional_info, generated_routine))
            
            routine_id = cur.lastrowid
            mysql.connection.commit()
            cur.close()
            
            flash('Rutina personalizada generada exitosamente', 'success')
            return redirect(url_for('view_routine', routine_id=routine_id))
        
        except Exception as e:
            flash(f'Error al generar la rutina: {str(e)}', 'danger')
            return redirect(url_for('generate_routine'))
    
    return render_template('generate_routine.html')

@app.route('/view_routine/<int:routine_id>')
@login_required
def view_routine(routine_id):
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT * FROM personalized_routines
        WHERE id=%s AND user_id=%s
    """, (routine_id, session['user_id']))
    routine = cur.fetchone()
    cur.close()
    
    if not routine:
        flash('Rutina no encontrada o no tienes acceso a ella', 'danger')
        return redirect(url_for('dashboard'))
    
    return render_template('view_routine.html', routine=routine)

@app.route('/my_routines')
@login_required
def my_routines():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT * FROM personalized_routines
        WHERE user_id = %s
        ORDER BY created_at DESC
    """, [session['user_id']])
    routines = cur.fetchall()
    cur.close()
    
    return render_template('my_routines.html', routines=routines)

@app.route('/progress', methods=['GET', 'POST'])
@login_required
def progress():
    cur = mysql.connection.cursor()

    if request.method == 'POST':
        # Recoger datos del formulario
        measurement_date = request.form['measurement_date']
        weight = request.form['weight']
        overload = request.form['overload']
        exercise_name = request.form['exercise_name']
        repetitions = request.form.get('repetitions', '')  # Con get para manejar si no existe
        notes = request.form.get('notes', '')  # Con get para manejar si no existe

        # Validar o convertir datos según sea necesario
        try:
            weight = float(weight)
            overload = float(overload)
            if repetitions:  # Solo convertir si se proporcionó
                repetitions = int(repetitions)
        except ValueError:
            flash('El peso, sobrecarga y repeticiones deben ser valores numéricos', 'danger')
            return redirect(url_for('progress'))

        cur.execute("""
            INSERT INTO progress (user_id, measurement_date, weight, overload, exercise_name, repetitions, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (session['user_id'], measurement_date, weight, overload, exercise_name, repetitions, notes))
        mysql.connection.commit()
        flash('Registro de progreso agregado correctamente', 'success')
        return redirect(url_for('progress'))

    # Consultar registros de progreso del usuario
    cur.execute("""
        SELECT * FROM progress
        WHERE user_id = %s
        ORDER BY measurement_date DESC
    """, [session['user_id']])
    progress_records = cur.fetchall()
    cur.close()
    return render_template('progress.html', progress_records=progress_records)

@app.route('/chat_trainer', methods=['GET', 'POST'])
@login_required
def chat_trainer():
    if request.method == 'POST':
        user_message = request.form['message']
        
        # Obtener el perfil de salud del usuario
        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM health_profiles WHERE user_id = %s", [session['user_id']])
        profile = cur.fetchone()
        cur.close()
        
        profile_context = ""
        if profile:
            profile_context = f"""
            Perfil del usuario:
            - Edad: {profile['age']} años
            - Altura: {profile['height']} cm
            - Peso: {profile['weight']} kg
            - Condiciones médicas: {profile['medical_conditions']}
            - Medicamentos: {profile['medications']}
            - Lesiones: {profile['injuries']}
            - Objetivos de fitness: {profile['fitness_goals']}
            """
        
        try:
            # Llamar a la API de OpenAI (versión v0.x)
            response = client.chat.completions.create(
                model="gpt-3.5-turbo",
                messages=[
                    {"role": "system", "content": f"Eres un entrenador personal virtual experto. Proporcionas consejos de ejercicio y nutrición seguros y personalizados. {profile_context}"},
                    {"role": "user", "content": user_message}
                ],
                max_tokens=500,
                temperature=0.7
            )
            
            # Extraer la respuesta
            ai_response = response.choices[0].message['content']
            
            # Guardar la conversación en la base de datos (opcional)
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO trainer_chats 
                (user_id, user_message, ai_response) 
                VALUES (%s, %s, %s)
            """, (session['user_id'], user_message, ai_response))
            mysql.connection.commit()
            cur.close()
            
            return render_template('chat_trainer.html', ai_response=ai_response, user_message=user_message)
            
        except Exception as e:
            flash(f'Error al comunicarse con el entrenador virtual: {str(e)}', 'danger')
            return redirect(url_for('chat_trainer'))
    
    return render_template('chat_trainer.html')

@app.route('/eliminar_rutina/<int:routine_id>', methods=['POST'])
def eliminar_rutina(routine_id):
    cursor = mysql.connection.cursor()
    cursor.execute("DELETE FROM personalized_routines WHERE id = %s", (routine_id,))
    mysql.connection.commit()
    cursor.close()
    flash('Rutina eliminada correctamente', 'success')
    return redirect(url_for('my_routines'))  # Asegúrate que 'my_routines' sea tu función que muestra las rutinas



# ----------------------------
# Crear las tablas si no existen
# ----------------------------
def create_tables():
    cur = mysql.connection.cursor()
    
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(100) NOT NULL,
        email VARCHAR(100) NOT NULL,
        password VARCHAR(255) NOT NULL,
        role VARCHAR(20) DEFAULT 'cliente',
        register_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)
    
    cur.execute("""
    CREATE TABLE IF NOT EXISTS health_profiles (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        age INT,
        height FLOAT,
        weight FLOAT,
        medical_conditions TEXT,
        medications TEXT,
        injuries TEXT,
        fitness_goals TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)
    
    cur.execute("""
    CREATE TABLE IF NOT EXISTS personalized_routines (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        routine_type VARCHAR(255),
        additional_info TEXT,
        generated_routine TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)
    
    cur.execute("""
    CREATE TABLE IF NOT EXISTS payments (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        amount FLOAT NOT NULL,
        payment_date DATE NOT NULL,
        expiry_date DATE NOT NULL,
        status VARCHAR(20) DEFAULT 'pagado',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS progress (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        measurement_date DATE NOT NULL,
        weight FLOAT,
        overload FLOAT,
        exercise_name VARCHAR(255),
        repetitions INT,
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)        

    # Tabla para chat con el entrenador virtual
    cur.execute("""
    CREATE TABLE IF NOT EXISTS trainer_chats (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        user_message TEXT,
        ai_response TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)
    
    mysql.connection.commit()
    cur.close()
    
    mysql.connection.commit()
    cur.close()

# ----------------------------
# Main
# ----------------------------
if __name__ == '__main__':
    with app.app_context():
        create_tables()
    app.run(debug=True)