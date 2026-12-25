import sqlite3

conn = sqlite3.connect("database.db")
cur = conn.cursor()

cur.execute("PRAGMA table_info(logs)")
columns = cur.fetchall()

for col in columns:
    print(col)

conn.close()
