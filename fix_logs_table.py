import sqlite3

conn = sqlite3.connect("database.db")
cur = conn.cursor()

# 🔴 Remove old logs table completely
cur.execute("DROP TABLE IF EXISTS logs")

# ✅ Create logs table WITH timestamp
cur.execute("""
CREATE TABLE logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    user TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL
)
""")

conn.commit()
conn.close()

print("Logs table recreated with timestamp successfully")
