from flask import Flask, render_template, request, redirect, session, send_file, g, url_for
import sqlite3
import hashlib
import os
from datetime import datetime, timezone, timedelta
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet
import io


DATABASE_PATH = "database.db"
DATABASE_TIMEOUT = 10


app = Flask(__name__)
app.secret_key = "secretkey123"

# ---------- SECURITY QUESTIONS ----------
SECURITY_QUESTIONS = [
    "What is your mother's maiden name?",
    "What is the name of your first pet?",
    "What city were you born in?",
    "What is your favorite book?",
    "What was the name of your first school?",
    "What is your favorite movie?",
    "In what city did your mother and father meet?"
]

# ---------- DATABASE ----------
def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DATABASE_PATH, timeout=DATABASE_TIMEOUT)
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    conn = g.pop("db", None)
    if conn is not None:
        if exception is not None:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        conn.close()


def fetch_all(query, params=()):
    cur = get_db().execute(query, params)
    rows = cur.fetchall()
    cur.close()
    return rows


def fetch_one(query, params=()):
    cur = get_db().execute(query, params)
    row = cur.fetchone()
    cur.close()
    return row


def execute_write(query, params=()):
    conn = get_db()
    try:
        conn.execute(query, params)
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        raise

# ---------- PASSWORD HASH ----------
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# ---------- ENCRYPTION ----------
# Load encryption key
def load_encryption_key():
    try:
        with open("secret.key", "rb") as key_file:
            key = key_file.read()
        return Fernet(key)
    except FileNotFoundError:
        # Generate a new key if it doesn't exist
        key = Fernet.generate_key()
        with open("secret.key", "wb") as key_file:
            key_file.write(key)
        return Fernet(key)

cipher = load_encryption_key()

# ---------- FILE SECURITY SCANNING ----------
# Dangerous file extensions
DANGEROUS_EXTENSIONS = {".exe", ".bat", ".ps1", ".vbs", ".scr", ".js", ".com", ".pif", ".msi"}

# Suspicious patterns in file content
SUSPICIOUS_PATTERNS = [
    b"eval(",
    b"exec(",
    b"os.system",
    b"subprocess",
    b"rm -rf",
    b"powershell",
    b"cmd.exe",
    b"wget",
    b"curl",
    b"<script>",
    b"javascript:",
]

# EICAR malware signature
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

def scan_file(file_path):
    """
    Multi-layer file security scanner.
    Returns: {
        'status': 'SAFE' or 'THREAT',
        'reason': str or None,
        'threat_score': int (0-100),
        'detected_patterns': list of strings
    }
    """
    threat_score = 0
    detected_issues = []
    
    try:
        # ---------- LAYER 1: FILE EXTENSION CHECK ----------
        file_extension = os.path.splitext(file_path)[1].lower()
        if file_extension in DANGEROUS_EXTENSIONS:
            detected_issues.append(f"Dangerous file extension: {file_extension}")
            return {
                'status': 'THREAT',
                'reason': f"Dangerous file extension detected: {file_extension}",
                'threat_score': 100,
                'detected_patterns': detected_issues
            }
        
        # Read file once
        with open(file_path, "rb") as f:
            file_content = f.read()
        
        # Limit scan to first 1MB for performance
        scan_content = file_content[:1024 * 1024]
        
        # ---------- LAYER 2: EICAR MALWARE SIGNATURE ----------
        if EICAR_SIGNATURE in scan_content:
            detected_issues.append("EICAR malware signature")
            return {
                'status': 'THREAT',
                'reason': 'Malware signature detected (EICAR)',
                'threat_score': 100,
                'detected_patterns': detected_issues
            }
        
        # ---------- LAYER 3: SUSPICIOUS CONTENT PATTERNS ----------
        pattern_count = 0
        for pattern in SUSPICIOUS_PATTERNS:
            if pattern in scan_content:
                pattern_count += 1
                pattern_name = pattern.decode('utf-8', errors='ignore')
                detected_issues.append(pattern_name)
        
        if pattern_count > 0:
            threat_score += 40 * pattern_count
        
        # ---------- LAYER 4: BASE64 / ENCODED CONTENT DETECTION ----------
        # Check for significant base64-like content
        try:
            text_content = file_content.decode('utf-8', errors='ignore').lower()
            # Simple heuristic: check for high entropy base64-like patterns
            base64_chars = sum(1 for c in file_content if c in b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
            if len(file_content) > 0 and (base64_chars / len(file_content)) > 0.8:
                threat_score += 20
                detected_issues.append("Base64 encoded content")
        except Exception:
            pass
        
        # ---------- THREAT SCORE EVALUATION ----------
        if threat_score > 30:
            return {
                'status': 'THREAT',
                'reason': f'File threat score too high ({threat_score}/100)',
                'threat_score': threat_score,
                'detected_patterns': detected_issues
            }
        
        # File is safe
        return {
            'status': 'SAFE',
            'reason': None,
            'threat_score': threat_score,
            'detected_patterns': detected_issues if detected_issues else ['No threats detected']
        }
    
    except Exception as e:
        # Log scanning errors
        return {
            'status': 'THREAT',
            'reason': f'Scanning error: {str(e)}',
            'threat_score': 100,
            'detected_patterns': ['Scan error']
        }


# ---------- MALWARE SCANNING (LEGACY) ----------
def scan_file_for_malware(file_path):
    """Legacy function for backward compatibility"""
    result = scan_file(file_path)
    return result['status'] == "SAFE"



# ---------- LOG FUNCTION ----------
def log_action(user, action, status):
    ist_timezone = timezone(timedelta(hours=5, minutes=30))
    ist_timestamp = datetime.now(timezone.utc).astimezone(ist_timezone).strftime("%Y-%m-%d %H:%M:%S")

    try:
        execute_write(
            "INSERT INTO logs (user, action, status, timestamp) VALUES (?, ?, ?, ?)",
            (user, action, status, ist_timestamp)
        )
    except sqlite3.Error as db_error:
        app.logger.warning("Failed to write log action: %s", db_error)


def is_admin_user(username):
    return username == "admin"

# ---------- ROUTES ----------

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = hash_password(request.form["password"])

        user = fetch_one(
            "SELECT username FROM users WHERE username=? AND password=?",
            (username, password)
        )

        if user:
            session["user"] = username
            log_action(username, "User login", "SAFE")
            return redirect("/dashboard")
        else:
            log_action(username, "Failed login attempt", "Threat")
            return "Invalid credentials"

    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = hash_password(request.form["password"])
        security_question = request.form["security_question"]
        security_answer = hash_password(request.form["security_answer"].strip().lower())

        try:
            execute_write(
                "INSERT INTO users (username, password, security_question, security_answer) VALUES (?, ?, ?, ?)",
                (username, password, security_question, security_answer)
            )
            log_action(username, "User registration", "SAFE")
            return redirect("/")
        except sqlite3.IntegrityError:
            log_action(username, "Failed registration - user exists", "Threat")
            return "User already exists"
        except sqlite3.Error as db_error:
            log_action(username, f"Failed registration - database error: {db_error}", "Threat")
            return "Registration failed due to a database error"

    return render_template("register.html", security_questions=SECURITY_QUESTIONS)

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")

    username = session["user"]
    admin_user = is_admin_user(username)

    if admin_user:
        stats = fetch_one("""
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN scan_status='SAFE' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN scan_status='THREAT' OR status='THREAT' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status='THREAT' THEN 1 ELSE 0 END), 0)
            FROM files
        """)
        recent_reports = fetch_all("""
            SELECT id, filename, sender, receiver, scan_time,
                   COALESCE(threat_score, 0),
                   COALESCE(scan_status, 'SAFE')
            FROM files
            ORDER BY id DESC
            LIMIT 6
        """)
    else:
        stats = fetch_one("""
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN scan_status='SAFE' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN scan_status='THREAT' OR status='THREAT' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status='THREAT' THEN 1 ELSE 0 END), 0)
            FROM files
            WHERE sender=? OR receiver=?
        """, (username, username))
        recent_reports = fetch_all("""
            SELECT id, filename, sender, receiver, scan_time,
                   COALESCE(threat_score, 0),
                   COALESCE(scan_status, 'SAFE')
            FROM files
            WHERE sender=? OR receiver=?
            ORDER BY id DESC
            LIMIT 6
        """, (username, username))

    total_files = stats[0] if stats else 0
    safe_files = stats[1] if stats else 0
    threats_detected = stats[2] if stats else 0
    blocked_files = stats[3] if stats else 0

    return render_template(
        "dashboard.html",
        user=username,
        is_admin=admin_user,
        total_files=total_files,
        safe_files=safe_files,
        threats_detected=threats_detected,
        blocked_files=blocked_files,
        recent_reports=recent_reports
    )

# ---------- FILE UPLOAD ----------
ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif"}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "user" not in session:
        log_action(session.get("user", "unknown"), "Unauthorized upload access", "Threat")
        return "Access Denied"

    if request.method == "POST":
        file = request.files["file"]
        receiver = request.form["receiver"]

        if file.filename == "":
            return "No file selected"

        if not allowed_file(file.filename):
            log_action(session["user"], "Upload blocked - invalid file type", "Threat")
            return "File type not allowed"

        filename = secure_filename(file.filename)

        # Read file ONCE (IMPORTANT)
        file_data = file.read()

        if len(file_data) > MAX_FILE_SIZE:
            log_action(session["user"], "Upload blocked - file too large", "Threat")
            return "File too large"

        scan_path = os.path.join("uploads", f"scan_{filename}")

        try:
            # Write temp scan file
            with open(scan_path, "wb") as f:
                f.write(file_data)

            # ---------- MULTI-LAYER FILE SECURITY SCAN ----------
            scan_result = scan_file(scan_path)
            scan_status = scan_result['status']
            scan_reason = scan_result['reason']
            threat_score = scan_result['threat_score']
            detected_patterns = ', '.join(scan_result['detected_patterns'])
            
            # Get IST timestamp for scan
            ist_timezone = timezone(timedelta(hours=5, minutes=30))
            scan_time = datetime.now(timezone.utc).astimezone(ist_timezone).strftime("%Y-%m-%d %H:%M:%S")
            
            if scan_status == "THREAT":
                os.remove(scan_path)
                threat_message = f"Malicious file detected: {scan_reason}"
                log_action(session["user"], threat_message, "Threat")
                
                # Store threat scan result
                execute_write(
                    "INSERT INTO files (filename, sender, receiver, status, scan_time, threat_score, detected_patterns, scan_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (filename, session["user"], receiver, "THREAT", scan_time, threat_score, detected_patterns, scan_status)
                )
                file_id = get_db().execute("SELECT last_insert_rowid()").fetchone()[0]
                
                # Debug logging
                print(f"[DEBUG] THREAT file stored with ID: {file_id}")
                
                return redirect(url_for("scan_report", file_id=file_id))
            
            # File passed all security checks
            # Encrypt & store
            encrypted_data = cipher.encrypt(file_data)
            final_path = os.path.join("uploads", filename)

            with open(final_path, "wb") as f:
                f.write(encrypted_data)

            os.remove(scan_path)

            # Store safe file scan result
            execute_write(
                "INSERT INTO files (filename, sender, receiver, status, scan_time, threat_score, detected_patterns, scan_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (filename, session["user"], receiver, "SAFE", scan_time, threat_score, detected_patterns, scan_status)
            )
            file_id = get_db().execute("SELECT last_insert_rowid()").fetchone()[0]
            
            # Debug logging
            print(f"[DEBUG] SAFE file stored with ID: {file_id}")

            log_action(session["user"], f"File uploaded safely: {filename}", "SAFE")
            return redirect(url_for("scan_report", file_id=file_id))

        except Exception as e:
            if os.path.exists(scan_path):
                os.remove(scan_path)
            log_action(session["user"], f"Upload error: {e}", "Threat")
            return f"Upload failed: {e}"

    return render_template("upload.html")


# ---------- FILE DOWNLOAD ----------
@app.route("/download")
def download_list():
    if "user" not in session:
        return "Access Denied"

    files = fetch_all("""
        SELECT id, filename, sender 
        FROM files 
        WHERE receiver=? AND status='SAFE'
    """, (session["user"],))

    return render_template("download.html", files=files)


@app.route("/download/<int:file_id>")
def download_file(file_id):
    if "user" not in session:
        log_action(session.get("user", "unknown"), "Unauthorized download access", "Threat")
        return "Access Denied"

    row = fetch_one("""
        SELECT filename 
        FROM files 
        WHERE id=? AND receiver=? AND status='SAFE'
    """, (file_id, session["user"]))

    if not row:
        log_action(session["user"], "Unauthorized download attempt", "Threat")
        return "Unauthorized or blocked file"

    filename = row[0]
    file_path = os.path.join("uploads", filename)

    try:
        with open(file_path, "rb") as f:
            encrypted_data = f.read()

        decrypted_data = cipher.decrypt(encrypted_data)

        log_action(session["user"], f"File downloaded: {filename}", "SAFE")

        return send_file(
            io.BytesIO(decrypted_data),
            as_attachment=True,
            download_name=filename
        )

    except Exception:
        log_action(session["user"], "Decryption failed", "Threat")
        return "File corrupted or tampered"


@app.route("/scan_reports")
def scan_reports():
    if "user" not in session:
        return redirect("/")

    username = session["user"]

    if is_admin_user(username):
        reports = fetch_all("""
            SELECT id, filename, sender, receiver, scan_time,
                   COALESCE(threat_score, 0),
                   COALESCE(scan_status, 'SAFE')
            FROM files
            ORDER BY id DESC
        """)
    else:
        reports = fetch_all("""
            SELECT id, filename, sender, receiver, scan_time,
                   COALESCE(threat_score, 0),
                   COALESCE(scan_status, 'SAFE')
            FROM files
            WHERE sender=? OR receiver=?
            ORDER BY id DESC
        """, (username, username))

    return render_template(
        "scan_reports.html",
        reports=reports,
        user=username,
        is_admin=is_admin_user(username)
    )

# ---------- SYSTEM LOGS (ADMIN USER ONLY) ----------
@app.route("/logs")
def view_logs():
    if "user" not in session or not is_admin_user(session["user"]):
        log_action(session.get("user", "unknown"), "Unauthorized logs access", "Threat")
        return "Access Denied"
    
    # Get search parameters
    search_user = request.args.get('user', '')
    search_status = request.args.get('status', '')
    limit = request.args.get('limit', 100, type=int)
    
    # Build query with optional filters
    query = "SELECT * FROM logs WHERE 1=1"
    params = []
    
    if search_user:
        query += " AND user LIKE ?"
        params.append(f'%{search_user}%')
    
    if search_status:
        query += " AND status = ?"
        params.append(search_status)
    
    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    logs = fetch_all(query, params)
    
    return render_template("logs.html", 
                          logs=logs, 
                          user=session["user"],
                          search_user=search_user,
                          search_status=search_status,
                          limit=limit)

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        username = request.form["username"]
        
        user = fetch_one(
            "SELECT security_question FROM users WHERE username=?",
            (username,)
        )
        
        if user:
            session["reset_username"] = username
            session["reset_attempts"] = 0
            return redirect("/verify_security_answer")
        else:
            log_action(username, "Forgot password - invalid username", "Threat")
            return "Username not found"
    
    return render_template("forgot_password.html")


@app.route("/verify_security_answer", methods=["GET", "POST"])
def verify_security_answer():
    if "reset_username" not in session:
        return redirect("/forgot_password")
    
    username = session["reset_username"]
    attempts = session.get("reset_attempts", 0)
    
    # Check if max attempts exceeded
    if attempts >= 3:
        log_action(username, "Multiple password reset attempts", "Threat")
        session.clear()
        return "Too many attempts. Please try again later."
    
    user = fetch_one(
        "SELECT security_question, security_answer FROM users WHERE username=?",
        (username,)
    )
    
    if not user:
        return redirect("/forgot_password")
    
    security_question = user[0]
    stored_answer = user[1]
    
    if request.method == "POST":
        answer = hash_password(request.form["security_answer"].strip().lower())
        
        if answer == stored_answer:
            session["reset_verified"] = True
            return redirect("/reset_password")
        else:
            session["reset_attempts"] = attempts + 1
            log_action(username, "Failed security question answer attempt", "Threat")
            return render_template(
                "verify_security_answer.html",
                security_question=security_question,
                attempts=session["reset_attempts"],
                error="Incorrect answer. Attempts: {}/3".format(session["reset_attempts"])
            )
    
    return render_template("verify_security_answer.html", security_question=security_question, attempts=attempts)


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if "reset_username" not in session or not session.get("reset_verified"):
        return redirect("/forgot_password")
    
    username = session["reset_username"]
    
    if request.method == "POST":
        new_password = hash_password(request.form["new_password"])
        confirm_password = hash_password(request.form["confirm_password"])
        
        if new_password != confirm_password:
            return render_template("reset_password.html", error="Passwords do not match")
        
        try:
            execute_write(
                "UPDATE users SET password=? WHERE username=?",
                (new_password, username)
            )
            log_action(username, "Password reset successfully", "SAFE")
            session.clear()
            return redirect("/")
        except sqlite3.Error as db_error:
            log_action(username, f"Password reset failed: {db_error}", "Threat")
            return "Password reset failed"
    
    return render_template("reset_password.html")


@app.route("/scan_report/<int:file_id>")
def scan_report(file_id):
    if "user" not in session:
        return redirect("/")
    
    # Retrieve file scan information
    file_info = fetch_one("""
        SELECT filename, sender, receiver, scan_time, threat_score, 
               detected_patterns, scan_status, status
        FROM files 
        WHERE id=?
    """, (file_id,))
    
    if not file_info:
        app.logger.warning(f"File ID {file_id} not found in database")
        return "File not found", 404
    
    # Debug logging
    print(f"[DEBUG] File data for ID {file_id}: {file_info}")
    
    # Safe NULL handling for detected_patterns
    detected_patterns = file_info[5] or "No threats detected"
    
    return render_template(
        "scan_report.html",
        file_id=file_id,
        filename=file_info[0],
        uploader=file_info[1],
        receiver=file_info[2],
        scan_time=file_info[3] or "N/A",
        threat_score=file_info[4] or 0,
        detected_patterns=detected_patterns,
        scan_status=file_info[6] or "SAFE",
        status=file_info[7],
        user=session["user"]
    )


@app.route("/logout")
def logout():
    user = session.get("user", "unknown")
    session.clear()
    log_action(user, "User logout", "SAFE")
    return redirect("/")


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            security_question TEXT,
            security_answer TEXT
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            status TEXT DEFAULT 'SAFE',
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            scan_time TEXT,
            threat_score INTEGER DEFAULT 0,
            detected_patterns TEXT,
            scan_status TEXT DEFAULT 'SAFE'
        );

        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    user_columns = [column[1] for column in db.execute("PRAGMA table_info(users)").fetchall()]
    
    # Migrate legacy role column
    if "role" in user_columns:
        db.executescript("""
            DROP TABLE IF EXISTS users_old;
            ALTER TABLE users RENAME TO users_old;

            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                security_question TEXT,
                security_answer TEXT
            );

            INSERT INTO users (id, username, password, security_question, security_answer)
            SELECT id, username, password, NULL, NULL FROM users_old;

            DROP TABLE users_old;
        """)
    
    # Add missing columns to existing users table
    if "security_question" not in user_columns:
        try:
            db.execute("ALTER TABLE users ADD COLUMN security_question TEXT")
            db.execute("ALTER TABLE users ADD COLUMN security_answer TEXT")
            db.commit()
        except sqlite3.OperationalError:
            pass  # Columns already exist
    
    # Migrate files table for scan report columns
    file_columns = [column[1] for column in db.execute("PRAGMA table_info(files)").fetchall()]
    if "scan_time" not in file_columns:
        try:
            db.execute("ALTER TABLE files ADD COLUMN scan_time TEXT")
            db.execute("ALTER TABLE files ADD COLUMN threat_score INTEGER DEFAULT 0")
            db.execute("ALTER TABLE files ADD COLUMN detected_patterns TEXT")
            db.execute("ALTER TABLE files ADD COLUMN scan_status TEXT DEFAULT 'SAFE'")
            db.commit()
        except sqlite3.OperationalError:
            pass  # Columns already exist

    db.commit()

if __name__ == "__main__":
    # Check if uploads directory exists
    if not os.path.exists("uploads"):
        os.makedirs("uploads")

    with app.app_context():
        init_db()
    
    app.run(debug=True, host='0.0.0.0', port=5000)