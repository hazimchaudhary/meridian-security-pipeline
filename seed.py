"""Create expenses.db with sample data. No real people, no real money."""
import os, sqlite3
from werkzeug.security import generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "expenses.db")
if os.path.exists(DB):
    os.remove(DB)
c = sqlite3.connect(DB)
c.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, name TEXT, role TEXT);
CREATE TABLE claims (id INTEGER PRIMARY KEY, user_id INTEGER, merchant TEXT,
                     amount REAL, note TEXT, status TEXT, submitted_on TEXT);
""")
# Deliberately weak sample passwords for local teaching accounts only.
users = [("jdoe", "password1", "Jane Doe", "staff"),
         ("rsmith", "letmein", "Rob Smith", "staff"),
         ("achen", "Summer2026", "Ada Chen", "finance"),
         ("admin", "admin", "System Admin", "admin")]
for u, p, n, r in users:
    c.execute("INSERT INTO users (username,password,name,role) VALUES (?,?,?,?)",
              (u, generate_password_hash(p), n, r))
claims = [(1, "Dublin Coach", 24.50, "Client visit", "2026-09-03"),
          (1, "Aer Lingus", 310.00, "Conference travel", "2026-09-11"),
          (2, "Tesco", 18.20, "Team lunch", "2026-09-24"),
          (3, "Hotel Riu", 480.00, "Offsite accommodation", "2026-10-02"),
          (4, "Amazon", 129.99, "Spare laptop charger", "2026-10-15")]
c.executemany(
    "INSERT INTO claims (user_id,merchant,amount,note,status,submitted_on) "
    "VALUES (?,?,?,?,'pending',?)", claims)
c.commit()
c.close()
os.makedirs(os.path.join(BASE, "receipts"), exist_ok=True)
for i in range(1, 6):
    with open(os.path.join(BASE, "receipts", f"claim-{i}.txt"), "w", encoding="utf-8") as f:
        f.write(f"Meridian Expenses - receipt for claim {i}\nSample data. Not a real receipt.\n")
print("seeded:", DB)
