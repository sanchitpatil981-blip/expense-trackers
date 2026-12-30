import os, secrets, sqlite3
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
DEPTS = ["CSE", "ISE", "ECE", "ME", "CV"]
PER_PAGE = 8

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()

def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS students(
        id INTEGER PRIMARY KEY, usn TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
        department TEXT NOT NULL, semester INTEGER NOT NULL, email TEXT, phone TEXT);
    """)
    if not con.execute("SELECT 1 FROM users").fetchone():   # first run only
        for u, p, r in [("admin", "admin123", "admin"), ("student", "student123", "student")]:
            con.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                        (u, generate_password_hash(p), r))
        names = ["Aarav Patil", "Diya Kulkarni", "Rohan Desai", "Sneha Joshi", "Kiran Naik",
                 "Priya Hegde", "Arjun Rao", "Meera Shetty", "Vikram Pawar", "Ananya Bhat",
                 "Sahil Mulla", "Pooja Kamat"]
        for i, n in enumerate(names):
            d = DEPTS[i % 5]
            con.execute("INSERT INTO students(usn,name,department,semester,email,phone) VALUES(?,?,?,?,?,?)",
                        (f"2XX23{d}{i+1:03}", n, d, i % 8 + 1,
                         f"{n.split()[0].lower()}@college.edu", f"90000000{i:02}"))
    con.commit()
    con.close()

def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

app.jinja_env.globals.update(csrf=csrf, DEPTS=DEPTS)

@app.before_request
def check_csrf():
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf", ""):
        abort(400)

def login_required(admin=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if "user" not in session:
                return redirect(url_for("login"))
            if admin and session["role"] != "admin":
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?",
                         (request.form["username"].strip(),)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(user=u["username"], role=u["role"])
            return redirect(url_for("home"))
        flash("Wrong username or password.", "danger")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required()
def home():
    return render_template("home.html")

@app.route("/dashboard")
@login_required()
def dashboard():
    rows = db().execute("SELECT department d, semester s, COUNT(*) c FROM students GROUP BY d, s").fetchall()
    matrix = {d: [0] * 8 for d in DEPTS}
    for r in rows:
        matrix[r["d"]][r["s"] - 1] = r["c"]
    dept = [sum(matrix[d]) for d in DEPTS]
    sem = [sum(col) for col in zip(*matrix.values())]
    return render_template("dashboard.html", matrix=matrix, dept=dept, sem=sem, total=sum(dept))

@app.route("/students")
@login_required()
def view():
    q = request.args.get("q", "").strip()
    dept = request.args.get("dept", "")
    sem = request.args.get("sem", "")
    where, args = "WHERE (name LIKE ? OR usn LIKE ?)", [f"%{q}%", f"%{q}%"]
    if dept:
        where += " AND department=?"
        args.append(dept)
    if sem:
        where += " AND semester=?"
        args.append(sem)
    count = db().execute(f"SELECT COUNT(*) FROM students {where}", args).fetchone()[0]
    pages = max(1, -(-count // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db().execute(f"SELECT * FROM students {where} ORDER BY usn LIMIT ? OFFSET ?",
                        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template("view.html", rows=rows, q=q, dept=dept, sem=sem,
                           page=page, pages=pages, count=count)

def save(sid=None):
    f = request.form
    usn, name = f["usn"].strip().upper(), f["name"].strip()
    if not usn or not name or f["department"] not in DEPTS or f["semester"] not in list("12345678"):
        flash("Fill in USN, name, department and semester correctly.", "danger")
        return False
    data = [usn, name, f["department"], int(f["semester"]), f["email"].strip(), f["phone"].strip()]
    try:
        with db():
            if sid:
                db().execute("UPDATE students SET usn=?,name=?,department=?,semester=?,email=?,phone=? WHERE id=?",
                             data + [sid])
            else:
                db().execute("INSERT INTO students(usn,name,department,semester,email,phone) VALUES(?,?,?,?,?,?)", data)
    except sqlite3.IntegrityError:
        flash(f"USN {usn} already exists.", "danger")
        return False
    flash(f"{name} saved.", "success")
    return True

def get_student(sid):
    return db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone() or abort(404)

@app.route("/students/add", methods=["GET", "POST"])
@login_required(admin=True)
def add():
    if request.method == "POST" and save():
        return redirect(url_for("view"))
    return render_template("add.html", s=request.form)

@app.route("/students/<int:sid>/update", methods=["GET", "POST"])
@login_required(admin=True)
def update(sid):
    s = dict(get_student(sid))
    if request.method == "POST":
        if save(sid):
            return redirect(url_for("view"))
        s = request.form
    return render_template("update.html", s=s)

@app.route("/students/<int:sid>/delete", methods=["GET", "POST"])
@login_required(admin=True)
def delete(sid):
    s = get_student(sid)
    if request.method == "POST":
        with db():
            db().execute("DELETE FROM students WHERE id=?", (sid,))
        flash(f"{s['name']} deleted.", "success")
        return redirect(url_for("view"))
    return render_template("delete.html", s=s)

init_db()

if __name__ == "__main__":
    app.run(debug=False)