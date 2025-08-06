# app.py - Multi-Company Flask API with Authentication
from flask import Flask, request, jsonify, session
from flask_cors import CORS
import psycopg2
from psycopg2.extras import RealDictCursor
import os
from datetime import datetime, date, timedelta
import decimal
import json
import bcrypt
import jwt
import secrets
import re
from functools import wraps
import requests
from PIL import Image, ImageDraw, ImageFont
import io
import base64
import random
import string

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'your-secret-key-change-in-production')
CORS(app, supports_credentials=True)

# Database configuration
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'database': os.getenv('DB_NAME', 'cleaning_services'),
    'user': os.getenv('DB_USER', 'your_username'),
    'password': os.getenv('DB_PASSWORD', 'your_password'),
    'port': os.getenv('DB_PORT', '5432')
}

# JWT configuration
JWT_SECRET = os.getenv('JWT_SECRET', 'jwt-secret-key-change-in-production')
JWT_EXPIRATION_HOURS = 24

class DecimalEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, decimal.Decimal):
            return float(obj)
        if isinstance(obj, (date, datetime)):
            return obj.isoformat()
        return super(DecimalEncoder, self).default(obj)

app.json_encoder = DecimalEncoder

def get_db_connection():
    """Create database connection"""
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        return conn
    except psycopg2.Error as e:
        print(f"Database connection error: {e}")
        return None

def hash_password(password):
    """Hash password using bcrypt"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed):
    """Check password against hash"""
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def generate_jwt_token(user_data):
    """Generate JWT token for user"""
    payload = {
        'user_id': user_data['id'],
        'username': user_data['username'],
        'email': user_data['email'],
        'role': user_data['role'],
        'company_id': user_data['company_id'],
        'exp': datetime.utcnow() + timedelta(hours=JWT_EXPIRATION_HOURS)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm='HS256')

def verify_jwt_token(token):
    """Verify JWT token and return payload"""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def generate_captcha():
    """Generate simple math captcha"""
    num1 = random.randint(1, 10)
    num2 = random.randint(1, 10)
    operation = random.choice(['+', '-'])
    
    if operation == '+':
        answer = num1 + num2
        question = f"{num1} + {num2}"
    else:
        if num1 < num2:
            num1, num2 = num2, num1
        answer = num1 - num2
        question = f"{num1} - {num2}"
    
    # Create simple image captcha
    img = Image.new('RGB', (120, 40), color='white')
    draw = ImageDraw.Draw(img)
    
    try:
        font = ImageFont.truetype("arial.ttf", 16)
    except:
        font = ImageFont.load_default()
    
    draw.text((10, 10), question + " = ?", fill='black', font=font)
    
    # Add some noise
    for _ in range(20):
        x = random.randint(0, 120)
        y = random.randint(0, 40)
        draw.point((x, y), fill='gray')
    
    # Convert to base64
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return {
        'image': f"data:image/png;base64,{img_str}",
        'answer': answer,
        'question': question
    }

def require_auth(allowed_roles=None):
    """Decorator to require authentication and optional role check"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            token = request.headers.get('Authorization')
            if not token:
                return jsonify({'error': 'No authorization token provided'}), 401
            
            if token.startswith('Bearer '):
                token = token[7:]
            
            payload = verify_jwt_token(token)
            if not payload:
                return jsonify({'error': 'Invalid or expired token'}), 401
            
            # Check if user is still active
            conn = get_db_connection()
            if not conn:
                return jsonify({'error': 'Database connection failed'}), 500
            
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT u.*, c.name as company_name 
                        FROM users u 
                        LEFT JOIN companies c ON u.company_id = c.id 
                        WHERE u.id = %s AND u.active = true
                    """, (payload['user_id'],))
                    user = cur.fetchone()
                    
                    if not user:
                        return jsonify({'error': 'User not found or inactive'}), 401
                    
                    # Check role permissions
                    if allowed_roles and user['role'] not in allowed_roles and 'super_admin' not in allowed_roles:
                        if user['role'] != 'super_admin':  # Super admin can access everything
                            return jsonify({'error': 'Insufficient permissions'}), 403
                    
                    # Add user info to request context
                    request.current_user = dict(user)
                    return f(*args, **kwargs)
            finally:
                conn.close()
        
        return decorated_function
    return decorator

def check_company_access(company_id):
    """Check if current user can access the specified company"""
    user = request.current_user
    
    if user['role'] == 'super_admin':
        return True
    
    if user['company_id'] == company_id:
        return True
    
    return False

def log_activity(action, resource_type, resource_id=None, old_values=None, new_values=None):
    """Log user activity"""
    if not hasattr(request, 'current_user'):
        return
    
    user = request.current_user
    conn = get_db_connection()
    if not conn:
        return
    
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO activity_logs (user_id, company_id, action, resource_type, 
                                         resource_id, old_values, new_values, ip_address, user_agent)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (user['id'], user['company_id'], action, resource_type, resource_id,
                  json.dumps(old_values) if old_values else None,
                  json.dumps(new_values) if new_values else None,
                  request.remote_addr, request.headers.get('User-Agent')))
            conn.commit()
    except Exception as e:
        print(f"Failed to log activity: {e}")
    finally:
        conn.close()

# AUTHENTICATION ENDPOINTS

@app.route('/api/auth/captcha', methods=['GET'])
def get_captcha():
    """Generate captcha for login form"""
    captcha_data = generate_captcha()
    
    # Store answer in session (in production, use Redis or database)
    session['captcha_answer'] = captcha_data['answer']
    
    return jsonify({
        'image': captcha_data['image'],
        'question': captcha_data['question']
    })

@app.route('/api/auth/login', methods=['POST'])
def login():
    """User login with captcha verification"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    username = data.get('username')
    password = data.get('password')
    captcha_answer = data.get('captcha_answer')
    
    if not all([username, password, captcha_answer]):
        return jsonify({'error': 'Username, password, and captcha are required'}), 400
    
    # Verify captcha
    if 'captcha_answer' not in session or int(captcha_answer) != session['captcha_answer']:
        return jsonify({'error': 'Invalid captcha'}), 400
    
    # Clear captcha from session
    session.pop('captcha_answer', None)
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Get user by username or email
            cur.execute("""
                SELECT u.*, c.name as company_name 
                FROM users u 
                LEFT JOIN companies c ON u.company_id = c.id 
                WHERE (u.username = %s OR u.email = %s) AND u.active = true
            """, (username, username))
            
            user = cur.fetchone()
            
            if not user:
                return jsonify({'error': 'Invalid credentials'}), 401
            
            # Check if account is locked
            if user['account_locked_until'] and user['account_locked_until'] > datetime.now():
                return jsonify({'error': 'Account is temporarily locked due to failed login attempts'}), 423
            
            # Verify password
            if not check_password(password, user['password_hash']):
                # Increment failed login attempts
                cur.execute("""
                    UPDATE users 
                    SET failed_login_attempts = failed_login_attempts + 1,
                        account_locked_until = CASE 
                            WHEN failed_login_attempts >= 4 THEN %s 
                            ELSE account_locked_until 
                        END
                    WHERE id = %s
                """, (datetime.now() + timedelta(minutes=30), user['id']))
                conn.commit()
                return jsonify({'error': 'Invalid credentials'}), 401
            
            # Reset failed login attempts on successful login
            cur.execute("""
                UPDATE users 
                SET failed_login_attempts = 0, 
                    account_locked_until = NULL, 
                    last_login = %s
                WHERE id = %s
            """, (datetime.now(), user['id']))
            
            # Generate JWT token
            token = generate_jwt_token(user)
            
            # Create session record
            session_token = secrets.token_urlsafe(32)
            cur.execute("""
                INSERT INTO user_sessions (user_id, session_token, expires_at, ip_address, user_agent)
                VALUES (%s, %s, %s, %s, %s)
            """, (user['id'], session_token, datetime.now() + timedelta(hours=JWT_EXPIRATION_HOURS),
                  request.remote_addr, request.headers.get('User-Agent')))
            
            conn.commit()
            
            # Log login activity
            log_activity('LOGIN', 'user', user['id'])
            
            user_data = dict(user)
            user_data.pop('password_hash', None)  # Remove password hash from response
            
            return jsonify({
                'token': token,
                'user': user_data,
                'session_token': session_token
            })
            
    except Exception as e:
        print(f"Login error: {e}")
        return jsonify({'error': 'Login failed'}), 500
    finally:
        conn.close()

@app.route('/api/auth/logout', methods=['POST'])
@require_auth()
def logout():
    """User logout"""
    data = request.get_json() or {}
    session_token = data.get('session_token')
    
    conn = get_db_connection()
    if conn:
        try:
            with conn.cursor() as cur:
                if session_token:
                    cur.execute("DELETE FROM user_sessions WHERE session_token = %s", (session_token,))
                else:
                    # Delete all sessions for user
                    cur.execute("DELETE FROM user_sessions WHERE user_id = %s", (request.current_user['id'],))
                conn.commit()
        finally:
            conn.close()
    
    log_activity('LOGOUT', 'user', request.current_user['id'])
    return jsonify({'message': 'Logged out successfully'})

@app.route('/api/auth/profile', methods=['GET'])
@require_auth()
def get_profile():
    """Get current user profile"""
    user = dict(request.current_user)
    user.pop('password_hash', None)
    return jsonify(user)

@app.route('/api/auth/change-password', methods=['POST'])
@require_auth()
def change_password():
    """Change user password"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    current_password = data.get('current_password')
    new_password = data.get('new_password')
    
    if not all([current_password, new_password]):
        return jsonify({'error': 'Current password and new password are required'}), 400
    
    # Password strength validation
    if len(new_password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters long'}), 400
    
    if not re.search(r'[A-Z]', new_password):
        return jsonify({'error': 'Password must contain at least one uppercase letter'}), 400
    
    if not re.search(r'[a-z]', new_password):
        return jsonify({'error': 'Password must contain at least one lowercase letter'}), 400
    
    if not re.search(r'\d', new_password):
        return jsonify({'error': 'Password must contain at least one number'}), 400
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Verify current password
            cur.execute("SELECT password_hash FROM users WHERE id = %s", (request.current_user['id'],))
            user = cur.fetchone()
            
            if not check_password(current_password, user['password_hash']):
                return jsonify({'error': 'Current password is incorrect'}), 400
            
            # Update password
            new_password_hash = hash_password(new_password)
            cur.execute("""
                UPDATE users 
                SET password_hash = %s, updated_at = %s
                WHERE id = %s
            """, (new_password_hash, datetime.now(), request.current_user['id']))
            
            conn.commit()
            log_activity('PASSWORD_CHANGE', 'user', request.current_user['id'])
            
            return jsonify({'message': 'Password changed successfully'})
            
    finally:
        conn.close()

# COMPANY MANAGEMENT ENDPOINTS

@app.route('/api/companies', methods=['GET'])
@require_auth(['super_admin'])
def get_companies():
    """Get all companies (super admin only)"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT c.*, 
                       COUNT(u.id) as user_count,
                       COUNT(cx.id) as complex_count
                FROM companies c
                LEFT JOIN users u ON c.id = u.company_id AND u.active = true
                LEFT JOIN complexes cx ON c.id = cx.company_id AND cx.active = true
                GROUP BY c.id
                ORDER BY c.name
            """)
            companies = cur.fetchall()
            return jsonify([dict(company) for company in companies])
    finally:
        conn.close()

@app.route('/api/companies', methods=['POST'])
@require_auth(['super_admin'])
def create_company():
    """Create new company (super admin only)"""
    data = request.get_json()
    
    if not data or 'name' not in data:
        return jsonify({'error': 'Company name is required'}), 400
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                INSERT INTO companies (name, business_name, tax_id, email, phone, address, 
                                     city, state, country, zip_code, logo_url)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (data['name'], data.get('business_name'), data.get('tax_id'),
                  data.get('email'), data.get('phone'), data.get('address'),
                  data.get('city'), data.get('state'), data.get('country', 'USA'),
                  data.get('zip_code'), data.get('logo_url')))
            
            company = cur.fetchone()
            conn.commit()
            
            log_activity('CREATE', 'company', company['id'], None, dict(company))
            return jsonify(dict(company)), 201
    finally:
        conn.close()

# USER MANAGEMENT ENDPOINTS

@app.route('/api/users', methods=['GET'])
@require_auth(['super_admin', 'company_admin'])
def get_users():
    """Get users based on role permissions"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            if request.current_user['role'] == 'super_admin':
                # Super admin can see all users
                cur.execute("""
                    SELECT u.id, u.username, u.email, u.first_name, u.last_name, 
                           u.phone, u.role, u.active, u.last_login, u.created_at,
                           c.name as company_name, u.company_id
                    FROM users u
                    LEFT JOIN companies c ON u.company_id = c.id
                    ORDER BY u.created_at DESC
                """)
            else:
                # Company admin can only see users from their company
                cur.execute("""
                    SELECT u.id, u.username, u.email, u.first_name, u.last_name, 
                           u.phone, u.role, u.active, u.last_login, u.created_at,
                           c.name as company_name, u.company_id
                    FROM users u
                    LEFT JOIN companies c ON u.company_id = c.id
                    WHERE u.company_id = %s
                    ORDER BY u.created_at DESC
                """, (request.current_user['company_id'],))
            
            users = cur.fetchall()
            return jsonify([dict(user) for user in users])
    finally:
        conn.close()

@app.route('/api/users', methods=['POST'])
@require_auth(['super_admin', 'company_admin'])
def create_user():
    """Create new user"""
    data = request.get_json()
    
    required_fields = ['username', 'email', 'password', 'first_name', 'last_name', 'role']
    if not data or not all(field in data for field in required_fields):
        return jsonify({'error': 'All required fields must be provided'}), 400
    
    # Role validation
    valid_roles = ['company_admin', 'coordinator', 'cleaner', 'complex_supervisor']
    if request.current_user['role'] == 'super_admin':
        valid_roles.append('super_admin')
    
    if data['role'] not in valid_roles:
        return jsonify({'error': 'Invalid role specified'}), 400
    
    # Company assignment
    if request.current_user['role'] == 'super_admin':
        company_id = data.get('company_id')
        if data['role'] != 'super_admin' and not company_id:
            return jsonify({'error': 'Company ID required for non-super admin users'}), 400
    else:
        company_id = request.current_user['company_id']
    
    # Password validation
    password = data['password']
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters long'}), 400
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Check if username or email already exists
            cur.execute("""
                SELECT id FROM users WHERE username = %s OR email = %s
            """, (data['username'], data['email']))
            
            if cur.fetchone():
                return jsonify({'error': 'Username or email already exists'}), 409
            
            password_hash = hash_password(password)
            
            cur.execute("""
                INSERT INTO users (company_id, username, email, password_hash, first_name, 
                                 last_name, phone, role, email_verified)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id, username, email, first_name, last_name, phone, role, 
                         active, created_at, company_id
            """, (company_id, data['username'], data['email'], password_hash,
                  data['first_name'], data['last_name'], data.get('phone'),
                  data['role'], True))  # Auto-verify for admin-created users
            
            user = cur.fetchone()
            conn.commit()
            
            log_activity('CREATE', 'user', user['id'], None, dict(user))
            return jsonify(dict(user)), 201
            
    except psycopg2.IntegrityError as e:
        return jsonify({'error': 'Username or email already exists'}), 409
    finally:
        conn.close()

# COMPLEXES ENDPOINTS (Company-scoped)

@app.route('/api/complexes', methods=['GET'])
@require_auth(['super_admin', 'company_admin', 'coordinator', 'complex_supervisor'])
def get_complexes():
    """Get complexes based on user role and permissions"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            user = request.current_user
            
            if user['role'] == 'super_admin':
                # Super admin can see all complexes
                query = """
                    SELECT c.*, co.name as company_name,
                           json_agg(
                               json_build_object(
                                   'id', u.id,
                                   'number', u.unit_number,
                                   'type', u.unit_type,
                                   'bedrooms', u.bedrooms,
                                   'bathrooms', u.bathrooms,
                                   'square_feet', u.square_feet
                               ) ORDER BY u.unit_number
                           ) FILTER (WHERE u.id IS NOT NULL) as units
                    FROM complexes c
                    LEFT JOIN companies co ON c.company_id = co.id
                    LEFT JOIN units u ON c.id = u.complex_id AND u.active = true
                    WHERE c.active = true
                    GROUP BY c.id, co.name
                    ORDER BY co.name, c.name
                """
                cur.execute(query)
            elif user['role'] == 'complex_supervisor':
                # Complex supervisor can only see assigned complexes
                query = """
                    SELECT c.*, co.name as company_name,
                           json_agg(
                               json_build_object(
                                   'id', u.id,
                                   'number', u.unit_number,
                                   'type', u.unit_type,
                                   'bedrooms', u.bedrooms,
                                   'bathrooms', u.bathrooms,
                                   'square_feet', u.square_feet
                               ) ORDER BY u.unit_number
                           ) FILTER (WHERE u.id IS NOT NULL) as units
                    FROM complexes c
                    LEFT JOIN companies co ON c.company_id = co.id
                    LEFT JOIN units u ON c.id = u.complex_id AND u.active = true
                    INNER JOIN complex_supervisors cs ON c.id = cs.complex_id
                    WHERE c.active = true AND cs.user_id = %s
                    GROUP BY c.id, co.name
                    ORDER BY c.name
                """
                cur.execute(query, (user['id'],))
            else:
                # Company admin and coordinator see company complexes
                query = """
                    SELECT c.*, co.name as company_name,
                           json_agg(
                               json_build_object(
                                   'id', u.id,
                                   'number', u.unit_number,
                                   'type', u.unit_type,
                                   'bedrooms', u.bedrooms,
                                   'bathrooms', u.bathrooms,
                                   'square_feet', u.square_feet
                               ) ORDER BY u.unit_number
                           ) FILTER (WHERE u.id IS NOT NULL) as units
                    FROM complexes c
                    LEFT JOIN companies co ON c.company_id = co.id
                    LEFT JOIN units u ON c.id = u.complex_id AND u.active = true
                    WHERE c.company_id = %s AND c.active = true
                    GROUP BY c.id, co.name
                    ORDER BY c.name
                """
                cur.execute(query, (user['company_id'],))
            
            complexes = cur.fetchall()
            
            result = []
            for complex_data in complexes:
                complex_dict = dict(complex_data)
                if complex_dict['units'] is None:
                    complex_dict['units'] = []
                result.append(complex_dict)
            
            return jsonify(result)
    finally:
        conn.close()

@app.route('/api/complexes', methods=['POST'])
@require_auth(['super_admin', 'company_admin'])
def create_complex():
    """Create new complex"""
    data = request.get_json()
    
    if not data or 'name' not in data or 'address' not in data:
        return jsonify({'error': 'Name and address are required'}), 400
    
    # Determine company_id
    if request.current_user['role'] == 'super_admin':
        company_id = data.get('company_id')
        if not company_id:
            return jsonify({'error': 'Company ID is required'}), 400
    else:
        company_id = request.current_user['company_id']
        if not check_company_access(company_id):
            return jsonify({'error': 'Access denied'}), 403
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                INSERT INTO complexes (company_id, name, address, city, state, zip_code,
                                     contact_person, contact_phone, contact_email)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (company_id, data['name'], data['address'], data.get('city'),
                  data.get('state'), data.get('zip_code'), data.get('contact_person'),
                  data.get('contact_phone'), data.get('contact_email')))
            
            complex_data = cur.fetchone()
            conn.commit()
            
            log_activity('CREATE', 'complex', complex_data['id'], None, dict(complex_data))
            return jsonify(dict(complex_data)), 201
    finally:
        conn.close()

# CLEANERS ENDPOINTS (Company-scoped)

@app.route('/api/cleaners', methods=['GET'])
@require_auth(['super_admin', 'company_admin', 'coordinator'])
def get_cleaners():
    """Get cleaners based on user permissions"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            user = request.current_user
            
            if user['role'] == 'super_admin':
                # Super admin can see all cleaners
                query = """
                    SELECT c.*, co.name as company_name,
                           COALESCE(
                               json_agg(cs.cleaning_type_id) FILTER (WHERE cs.cleaning_type_id IS NOT NULL),
                               '[]'::json
                           ) as specialties
                    FROM cleaners c
                    LEFT JOIN companies co ON c.company_id = co.id
                    LEFT JOIN cleaner_specialties cs ON c.id = cs.cleaner_id
                    WHERE c.active = true
                    GROUP BY c.id, co.name
                    ORDER BY co.name, c.first_name, c.last_name
                """
                cur.execute(query)
            else:
                # Company admin and coordinator see company cleaners
                query = """
                    SELECT c.*, co.name as company_name,
                           COALESCE(
                               json_agg(cs.cleaning_type_id) FILTER (WHERE cs.cleaning_type_id IS NOT NULL),
                               '[]'::json
                           ) as specialties
                    FROM cleaners c
                    LEFT JOIN companies co ON c.company_id = co.id
                    LEFT JOIN cleaner_specialties cs ON c.id = cs.cleaner_id
                    WHERE c.company_id = %s AND c.active = true
                    GROUP BY c.id, co.name
                    ORDER BY c.first_name, c.last_name
                """
                cur.execute(query, (user['company_id'],))
            
            cleaners = cur.fetchall()
            return jsonify([dict(cleaner) for cleaner in cleaners])
    finally:
        conn.close()

# APPOINTMENTS ENDPOINTS (Role-based access)

@app.route('/api/appointments', methods=['GET'])
@require_auth(['super_admin', 'company_admin', 'coordinator', 'cleaner', 'complex_supervisor'])
def get_appointments():
    """Get appointments based on user role and permissions"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            user = request.current_user
            
            base_query = """
                SELECT a.*, 
                       co.name as company_name,
                       c.name as complex_name,
                       u.unit_number,
                       cl.first_name || ' ' || cl.last_name as cleaner_name,
                       ct.name_en, ct.name_es, ct.color_code
                FROM appointments a
                JOIN companies co ON a.company_id = co.id
                JOIN complexes c ON a.complex_id = c.id
                JOIN units u ON a.unit_id = u.id
                LEFT JOIN cleaners cl ON a.cleaner_id = cl.id
                JOIN cleaning_types ct ON a.cleaning_type_id = ct.id
            """
            
            if user['role'] == 'super_admin':
                # Super admin sees all appointments
                query = base_query + " ORDER BY a.appointment_date DESC, a.appointment_time DESC"
                cur.execute(query)
            elif user['role'] in ['company_admin', 'coordinator']:
                # Company staff see company appointments
                query = base_query + " WHERE a.company_id = %s ORDER BY a.appointment_date DESC, a.appointment_time DESC"
                cur.execute(query, (user['company_id'],))
            elif user['role'] == 'cleaner':
                # Cleaners see only their assignments
                cur.execute("""
                    SELECT cleaner_id FROM cleaners WHERE user_id = %s
                """, (user['id'],))
                cleaner_record = cur.fetchone()
                
                if cleaner_record:
                    query = base_query + " WHERE a.cleaner_id = %s ORDER BY a.appointment_date DESC, a.appointment_time DESC"
                    cur.execute(query, (cleaner_record['cleaner_id'],))
                else:
                    return jsonify([])
            elif user['role'] == 'complex_supervisor':
                # Complex supervisors see appointments for assigned complexes
                query = base_query + """
                    INNER JOIN complex_supervisors cs ON c.id = cs.complex_id
                    WHERE cs.user_id = %s 
                    ORDER BY a.appointment_date DESC, a.appointment_time DESC
                """
                cur.execute(query, (user['id'],))
            
            appointments = cur.fetchall()
            return jsonify([dict(appointment) for appointment in appointments])
    finally:
        conn.close()

# DASHBOARD STATS ENDPOINT

@app.route('/api/dashboard/stats', methods=['GET'])
@require_auth()
def get_dashboard_stats():
    """Get dashboard statistics based on user role"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            user = request.current_user
            stats = {}
            
            if user['role'] == 'super_admin':
                # Super admin sees system-wide stats
                cur.execute("SELECT COUNT(*) as total_companies FROM companies WHERE active = true")
                stats['total_companies'] = cur.fetchone()['total_companies']
                
                cur.execute("SELECT COUNT(*) as total_users FROM users WHERE active = true")
                stats['total_users'] = cur.fetchone()['total_users']
                
                cur.execute("SELECT COUNT(*) as total_complexes FROM complexes WHERE active = true")
                stats['total_complexes'] = cur.fetchone()['total_complexes']
                
                cur.execute("""
                    SELECT COUNT(*) as today_appointments
                    FROM appointments 
                    WHERE appointment_date = CURRENT_DATE
                """)
                stats['today_appointments'] = cur.fetchone()['today_appointments']
                
            elif user['role'] in ['company_admin', 'coordinator']:
                # Company staff see company stats
                company_id = user['company_id']
                
                cur.execute("""
                    SELECT COUNT(*) as today_appointments
                    FROM appointments 
                    WHERE company_id = %s AND appointment_date = CURRENT_DATE
                """, (company_id,))
                stats['today_appointments'] = cur.fetchone()['today_appointments']
                
                cur.execute("""
                    SELECT COUNT(*) as total_complexes 
                    FROM complexes 
                    WHERE company_id = %s AND active = true
                """, (company_id,))
                stats['total_complexes'] = cur.fetchone()['total_complexes']
                
                cur.execute("""
                    SELECT COUNT(*) as active_cleaners 
                    FROM cleaners 
                    WHERE company_id = %s AND active = true
                """, (company_id,))
                stats['active_cleaners'] = cur.fetchone()['active_cleaners']
                
                cur.execute("""
                    SELECT COALESCE(SUM(price), 0) as weekly_revenue
                    FROM appointments 
                    WHERE company_id = %s 
                    AND appointment_date >= CURRENT_DATE - INTERVAL '7 days'
                    AND status IN ('completed', 'in-progress')
                """, (company_id,))
                stats['weekly_revenue'] = float(cur.fetchone()['weekly_revenue'] or 0)
                
            elif user['role'] == 'cleaner':
                # Cleaners see their personal stats
                cur.execute("SELECT id FROM cleaners WHERE user_id = %s", (user['id'],))
                cleaner_record = cur.fetchone()
                
                if cleaner_record:
                    cleaner_id = cleaner_record['id']
                    
                    cur.execute("""
                        SELECT COUNT(*) as my_appointments_today
                        FROM appointments 
                        WHERE cleaner_id = %s AND appointment_date = CURRENT_DATE
                    """, (cleaner_id,))
                    stats['my_appointments_today'] = cur.fetchone()['my_appointments_today']
                    
                    cur.execute("""
                        SELECT COUNT(*) as pending_appointments
                        FROM appointments 
                        WHERE cleaner_id = %s AND status = 'scheduled'
                        AND appointment_date >= CURRENT_DATE
                    """, (cleaner_id,))
                    stats['pending_appointments'] = cur.fetchone()['pending_appointments']
                    
                    cur.execute("""
                        SELECT COUNT(*) as completed_this_week
                        FROM appointments 
                        WHERE cleaner_id = %s AND status = 'completed'
                        AND appointment_date >= CURRENT_DATE - INTERVAL '7 days'
                    """, (cleaner_id,))
                    stats['completed_this_week'] = cur.fetchone()['completed_this_week']
                    
            elif user['role'] == 'complex_supervisor':
                # Complex supervisors see stats for assigned complexes
                cur.execute("""
                    SELECT COUNT(*) as assigned_complexes
                    FROM complex_supervisors cs
                    JOIN complexes c ON cs.complex_id = c.id
                    WHERE cs.user_id = %s AND c.active = true
                """, (user['id'],))
                stats['assigned_complexes'] = cur.fetchone()['assigned_complexes']
                
                cur.execute("""
                    SELECT COUNT(*) as today_appointments
                    FROM appointments a
                    INNER JOIN complex_supervisors cs ON a.complex_id = cs.complex_id
                    WHERE cs.user_id = %s AND a.appointment_date = CURRENT_DATE
                """, (user['id'],))
                stats['today_appointments'] = cur.fetchone()['today_appointments']
            
            return jsonify(stats)
    finally:
        conn.close()

# HEALTH CHECK
@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})

# ERROR HANDLERS
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)