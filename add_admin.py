import sqlite3
import hashlib

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

conn = sqlite3.connect("database.db")
cur = conn.cursor()

cur.execute(
    "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
    ("admin", hash_password("admin123"))
)

conn.commit()
conn.close()

print("Admin user created")
