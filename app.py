from flask import Flask, render_template, redirect, request, session
from flask_bcrypt import Bcrypt
from functools import wraps
import sqlite3

app = Flask(__name__)
app.secret_key = "ma_cle_secrete_123"

bcrypt = Bcrypt(app)

#creation base de donne

def init_bd():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   email TEXT NOT NULL UNIQUE,
                   password TEXT NOT NULL
                   )
                """)
    conn.commit()
    conn.close()

#fonction de protection
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/connexion")
        return f(*args, **kwargs)
    return decorated_function

#page princile

@app.route("/")
@login_required
def accueil():
    if "user_id" not in session:
        return redirect("/connexion")
    return render_template("index.html")

#gestion de l'inscription de l'utilisateur

@app.route("/inscription", methods=["GET", "POST"])

def inscription():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        if len(password) < 8 :
            return render_template("inscription.html", erreur="Le mot de passe est trop court")
        
        #chiffrement du mot de passe
        hash = bcrypt.generate_password_hash(password)

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()

        try:
            cursor.execute("INSERT INTO users (email, password) VALUES (?, ?)",
                        (email, hash)
                        )
            conn.commit()
            conn.close()

            return redirect("/connexion")
        except:
            conn.close()
            return render_template(
                "inscription.html",
                erreur="Cet email est déjà utilisé !"
            )
    
    return render_template("inscription.html")

#gestion de connexion

@app.route("/connexion", methods=["GET", "POST"])

def connexion():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        if user and bcrypt.check_password_hash(user[2], password):
            session["user_id"] = user[0]
            return redirect("/")
        else:
            return render_template("connexion.html", erreur="Email ou mot de passe incorrect !")
    return render_template("connexion.html")

@app.route("/deconnexion")
def deconnexion():
    session.clear() #on supprime la session
    return redirect("/connexion")

if __name__ == "__main__":
    init_bd()
    app.run(debug=True)