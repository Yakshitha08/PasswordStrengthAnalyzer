from flask import Flask, render_template, request
import sqlite3
import bcrypt
from password_checker import analyze_password, generate_strong_password

app = Flask(__name__)
DB = "passwords.db"

def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS password_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            password_hash TEXT
        )
    """)
    conn.commit()
    conn.close()

def password_reused(password):
    conn = sqlite3.connect(DB)
    cursor = conn.execute("SELECT password_hash FROM password_history")
    rows = cursor.fetchall()

    for row in rows:
        stored_hash = row[0].encode()
        if bcrypt.checkpw(password.encode(), stored_hash):
            conn.close()
            return True

    conn.close()
    return False

@app.route("/", methods=["GET", "POST"])
def home():
    strength = None
    feedback = []
    suggestion = None
    reused = False

    if request.method == "POST":
        password = request.form["password"]
        strength, feedback = analyze_password(password)
        suggestion = generate_strong_password()
        reused = password_reused(password)

        if not reused:
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
            conn = sqlite3.connect(DB)
            conn.execute(
                "INSERT INTO password_history(password_hash) VALUES (?)",
                (hashed.decode(),)
            )
            conn.commit()
            conn.close()

    return render_template(
        "index.html",
        strength=strength,
        feedback=feedback,
        suggestion=suggestion,
        reused=reused
    )

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
