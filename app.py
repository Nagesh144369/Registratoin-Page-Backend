from flask import Flask, request, jsonify, send_from_directory
import re
import sqlite3
import hashlib
from datetime import datetime
import os

app = Flask(__name__, static_folder='.')

# ---------------- DATABASE SETUP ----------------

def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fname TEXT NOT NULL,
            lname TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            mobile TEXT NOT NULL,
            gender TEXT NOT NULL,
            dob TEXT NOT NULL,
            address TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def email_exists(email):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
    result = cursor.fetchone()
    conn.close()
    return result is not None

# ---------------- VALIDATIONS ----------------

def valid_fname(name):
    return bool(re.fullmatch(r"[A-Z][a-zA-Z. ]{1,14}", name))

def valid_lname(name):
    return bool(re.fullmatch(r"[A-Z][a-zA-Z]{1,14}", name))

def valid_email(email):
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@gmail\.com", email))

def valid_password(pwd):
    return bool(re.fullmatch(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&]).{7,}", pwd))

def valid_mobile(mobile):
    return bool(re.fullmatch(r"[6-9]\d{9}", mobile))

def valid_address(addr):
    return len(addr) <= 15 and bool(re.fullmatch(r"[a-zA-Z0-9 ,.]+", addr))

# ---------------- API ----------------

@app.route("/")
def home():
    return send_from_directory('.', 'index.html')

@app.route("/index.html")
def register_page():
    return send_from_directory('.', 'index.html')

@app.route("/login.html")
def login_page():
    return send_from_directory('.', 'login.html')

@app.route("/dashboard.html")
def dashboard_page():
    return send_from_directory('.', 'dashboard.html')

@app.route("/admin.html")
def admin_page():
    return send_from_directory('.', 'admin.html')

@app.route("/favicon.ico")
def favicon():
    return '', 204  # Return empty response with no content status

# Serve other static files (CSS, JS, etc.)
@app.route("/<path:path>")
def serve_static(path):
    return send_from_directory('.', path)

@app.route("/register", methods=["POST"])
def register():
    data = request.json

    fname = data.get("fname","")
    lname = data.get("lname","")
    email = data.get("email","")
    password = data.get("password","")
    cpassword = data.get("cpassword","") 
    mobile = data.get("mobile","")
    gender = data.get("gender","")
    dob = data.get("dob","")
    address = data.get("address","")
    agree = data.get("agree",False)

    # ---------- VALIDATION ----------
    if not agree:
        return jsonify({"error":"Accept terms"}),400
    if not valid_fname(fname):
        return jsonify({"error":"Invalid First Name"}),400
    if not valid_lname(lname):
        return jsonify({"error":"Invalid Last Name"}),400
    if not valid_email(email):
        return jsonify({"error":"Only Gmail allowed"}),400
    if email_exists(email):
        return jsonify({"error":"Email already registered"}),400
    if not valid_password(password):
        return jsonify({"error":"Weak Password"}),400
    if password != cpassword:
        return jsonify({"error":"Passwords do not match"}),400
    if not valid_mobile(mobile):
        return jsonify({"error":"Invalid Mobile"}),400
    if not gender:
        return jsonify({"error":"Gender required"}),400
    if not dob:
        return jsonify({"error":"DOB required"}),400
    if not valid_address(address):
        return jsonify({"error":"Invalid Address"}),400

    # ---------- SAVE TO DATABASE ----------
    try:
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO users (fname, lname, email, password_hash, mobile, gender, dob, address)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (fname, lname, email, hash_password(password), mobile, gender, dob, address))
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        
        # ---------- CONSOLE LOGGING ----------
        print("\n" + "="*50)
        print("NEW USER REGISTERED")
        print("="*50)
        print(f"User ID: {user_id}")
        print(f"Name: {fname} {lname}")
        print(f"Email: {email}")
        print(f"Mobile: {mobile}")
        print(f"Gender: {gender}")
        print(f"Date of Birth: {dob}")
        print(f"Address: {address}")
        print(f"Registration Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*50 + "\n")
        
    except Exception as e:
        print(f"\n❌ DATABASE ERROR: {str(e)}\n")
        return jsonify({"error":"Database error occurred"}),500

    # ---------- SUCCESS ----------
    return jsonify({
        "message":"Account Created Successfully",
        "user_id": user_id,
        "user": {  # Changed from "data" to "user" for consistency with login
            "name": f"{fname} {lname}",
            "email": email,
            "mobile": mobile,
            "gender": gender,
            "dob": dob,
            "address": address
        }
    })

@app.route("/login", methods=["POST"])
def login():
    data = request.json
    
    email = data.get("email", "")
    password = data.get("password", "")
    
    # ---------- VALIDATION ----------
    if not email or not password:
        return jsonify({"error": "Email and password required"}), 400
    
    if not valid_email(email):
        return jsonify({"error": "Invalid email format"}), 400
    
    # ---------- CHECK USER ----------
    try:
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, fname, lname, email, mobile, gender, dob, address, password_hash
            FROM users WHERE email = ?
        ''', (email,))
        user = cursor.fetchone()
        conn.close()
        
        if not user:
            print(f"\n❌ FAILED LOGIN ATTEMPT: {email} - User not found")
            return jsonify({"error": "Invalid email or password"}), 401
        
        # Verify password
        if hash_password(password) != user[8]:
            print(f"\n❌ FAILED LOGIN ATTEMPT: {email} - Invalid password")
            return jsonify({"error": "Invalid email or password"}), 401
        
        # ---------- SUCCESS ----------
        print("\n" + "="*50)
        print("USER LOGIN SUCCESSFUL")
        print("="*50)
        print(f"User ID: {user[0]}")
        print(f"Name: {user[1]} {user[2]}")
        print(f"Email: {user[3]}")
        print(f"Login Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*50 + "\n")
        
        return jsonify({
            "message": "Login successful",
            "user": {
                "id": user[0],
                "name": f"{user[1]} {user[2]}",
                "email": user[3],
                "mobile": user[4],
                "gender": user[5],
                "dob": user[6],
                "address": user[7]
            }
        })
    
        
    except Exception as e:
        print(f"\n❌ LOGIN ERROR: {str(e)}")
        return jsonify({"error": "Database error occurred"}), 500

@app.route("/users", methods=["GET"])
def get_users():
    try:
        print("\n📊 ADMIN REQUEST: Fetching all users")
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, fname, lname, email, mobile, gender, dob, address, created_at 
            FROM users ORDER BY created_at DESC
        ''')
        users = cursor.fetchall()
        conn.close()
        
        print(f"📋 Found {len(users)} users in database")
        
        user_list = []
        for user in users:
            user_data = {
                "id": user[0],
                "name": f"{user[1]} {user[2]}",
                "email": user[3],
                "mobile": user[4],
                "gender": user[5],
                "dob": user[6],
                "address": user[7],
                "created_at": user[8]
            }
            user_list.append(user_data)
            print(f"👤 User: {user_data['name']} ({user_data['email']})")
        
        print("✅ Sending user data to admin dashboard\n")
        return jsonify({"users": user_list})
    except Exception as e:
        print(f"\n❌ DATABASE ERROR in get_users: {str(e)}\n")
        return jsonify({"error":"Database error occurred"}),500

@app.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    try:
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        
        # Check if user exists
        cursor.execute('SELECT email FROM users WHERE id = ?', (user_id,))
        user = cursor.fetchone()
        
        if not user:
            conn.close()
            return jsonify({"error": "User not found"}), 404
        
        # Delete the user
        cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
        conn.commit()
        conn.close()
        
        print(f"\n🗑️ ADMIN ACTION: User deleted - ID: {user_id}, Email: {user[0]}")
        
        return jsonify({"message": "User deleted successfully"})
    except Exception as e:
        print(f"\n❌ DELETE ERROR: {str(e)}")
        return jsonify({"error": "Database error occurred"}), 500

# Create admin user if not exists (for testing)
def create_admin_user():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Check if admin exists
    cursor.execute('SELECT id FROM users WHERE email = ?', ('admin@gmail.com',))
    admin = cursor.fetchone()
    
    if not admin:
        # Create admin user with password: Admin@123
        admin_password = hash_password('Admin@123')
        cursor.execute('''
            INSERT INTO users (fname, lname, email, password_hash, mobile, gender, dob, address)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', ('Admin', 'User', 'admin@gmail.com', admin_password, '9999999999', 'Male', '1990-01-01', 'Admin HQ'))
        conn.commit()
        print("\n👑 Admin user created: admin@gmail.com / Admin@123")
    
    conn.close()

# ---------------- RUN ----------------

if __name__ == "__main__":
    init_db()  # Initialize database on startup
    create_admin_user()  # Create admin user for testing
    
    print("\n" + "="*60)
    print("🚀 FLASK APPLICATION STARTED")
    print("="*60)
    print("📝 Registration Page: http://localhost:5000/")
    print("📝 Registration Page: http://localhost:5000/index.html")
    print("🔐 Login Page:        http://localhost:5000/login.html")
    print("📊 User Dashboard:    http://localhost:5000/dashboard.html")
    print("🛡️ Admin Dashboard:   http://localhost:5000/admin.html")
    print("👥 View All Users:    http://localhost:5000/users")
    print("="*60)
    print("💡 Admin access:      admin@gmail.com / Admin@123")
    print("💡 Demo user:         Register a new account to test")
    print("🔄 Press Ctrl+C to stop the server")
    print("="*60 + "\n")
    
    app.run(debug=True, host='127.0.0.1', port=5000)
    