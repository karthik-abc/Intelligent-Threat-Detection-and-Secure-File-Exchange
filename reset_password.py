import sqlite3
import hashlib

conn = sqlite3.connect("database.db")
cur = conn.cursor()

password = hashlib.sha256("admin123".encode()).hexdigest()

cur.execute("UPDATE users SET password=? WHERE username='admin'", (password,))
conn.commit()

print("Admin password fixed")

conn.close()