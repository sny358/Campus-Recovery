import os
import secrets
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, abort, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import segno  



from database import get_db, init_db
from matching import calculate_match_score

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    UPLOAD_FOLDER=str(UPLOAD_FOLDER),
)

CATEGORIES = [
    "Electronics", "ID Card", "Books", "Bag", "Wallet",
    "Keys", "Clothing", "Water Bottle", "Jewellery", "Other"
]

LOCATIONS = [
    "Main Gate", "Library", "Canteen", "Auditorium", "Sports Ground",
    "Computer Lab", "Classroom Block", "Hostel", "Parking Area", "Other"
]


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


def validate_csrf():
    token = request.form.get("csrf_token", "")
    if not token or token != session.get("_csrf_token"):
        abort(400, description="Invalid CSRF token.")


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_image(file):
    if not file or file.filename == "":
        return None

    if not allowed_file(file.filename):
        flash("Only PNG, JPG, JPEG, or WEBP images are allowed.", "danger")
        return None

    filename = secure_filename(file.filename)
    unique_name = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(6)}_{filename}"
    file.save(os.path.join(app.config["UPLOAD_FOLDER"], unique_name))
    return unique_name


def current_user():
    if "user_id" not in session:
        return None

    db = get_db()
    user = db.execute(
        "SELECT id, name, email, role FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()
    db.close()
    return user


def log_event(db, item_id, actor_id, event):
    db.execute(
        "INSERT INTO item_events (item_id, actor_id, event) VALUES (?, ?, ?)",
        (item_id, actor_id, event)
    )


@app.before_request
def ensure_csrf_session():
    session.permanent = True


@app.route("/")
def index():
    db = get_db()
    found_items = db.execute(
        """SELECT i.*, u.name AS reporter_name
           FROM items i JOIN users u ON u.id = i.reporter_id
           WHERE i.report_type = 'found' AND i.status != 'returned'
           ORDER BY i.created_at DESC LIMIT 8"""
    ).fetchall()

    lost_items = db.execute(
        """SELECT i.*, u.name AS reporter_name
           FROM items i JOIN users u ON u.id = i.reporter_id
           WHERE i.report_type = 'lost' AND i.status != 'returned'
           ORDER BY i.created_at DESC LIMIT 8"""
    ).fetchall()

    stats = {
        "lost": db.execute(
            "SELECT COUNT(*) FROM items WHERE report_type='lost'"
        ).fetchone()[0],
        "found": db.execute(
            "SELECT COUNT(*) FROM items WHERE report_type='found'"
        ).fetchone()[0],
        "returned": db.execute(
            "SELECT COUNT(*) FROM items WHERE status='returned'"
        ).fetchone()[0],
    }

    db.close()
    return render_template(
        "index.html",
        found_items=found_items,
        lost_items=lost_items,
        stats=stats,
        user=current_user(),
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        validate_csrf()

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not name or not email or not password:
            flash("All fields are required.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        else:
            db = get_db()
            try:
                db.execute(
                    """INSERT INTO users (name, email, password_hash, role)
                       VALUES (?, ?, ?, ?)""",
                    (name, email, generate_password_hash(password), "student")
                )
                db.commit()
                flash("Account created. Please log in.", "success")
                db.close()
                return redirect(url_for("login"))
            except Exception:
                flash("An account with this email already exists.", "danger")
            finally:
                db.close()

    return render_template("register.html", user=current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        validate_csrf()

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            session["name"] = user["name"]
            flash(f"Welcome back, {user['name']}!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html", user=current_user())


@app.route("/logout", methods=["POST"])
def logout():
    validate_csrf()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user_id = session["user_id"]

    my_reports = db.execute(
        """SELECT * FROM items WHERE reporter_id = ?
           ORDER BY created_at DESC""",
        (user_id,)
    ).fetchall()

    my_claims = db.execute(
        """SELECT c.*, i.title, i.report_type, i.status AS item_status
           FROM claims c JOIN items i ON i.id = c.item_id
           WHERE c.claimant_id = ?
           ORDER BY c.created_at DESC""",
        (user_id,)
    ).fetchall()

    pending_matches = db.execute(
        """SELECT m.*, 
                  l.title AS lost_title, f.title AS found_title,
                  l.id AS lost_id, f.id AS found_id
           FROM matches m
           JOIN items l ON l.id = m.lost_item_id
           JOIN items f ON f.id = m.found_item_id
           WHERE (l.reporter_id = ? OR f.reporter_id = ?)
             AND m.status = 'suggested'
           ORDER BY m.score DESC""",
        (user_id, user_id)
    ).fetchall()

    db.close()
    return render_template(
        "dashboard.html",
        user=current_user(),
        reports=my_reports,
        claims=my_claims,
        matches=pending_matches,
    )


@app.route("/report/<report_type>", methods=["GET", "POST"])
@login_required
def report(report_type):
    if report_type not in ("lost", "found"):
        abort(404)

    if request.method == "POST":
        validate_csrf()

        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()
        color = request.form.get("color", "").strip()
        brand = request.form.get("brand", "").strip()
        location = request.form.get("location", "").strip()
        incident_date = request.form.get("incident_date", "").strip()
        verification_question = request.form.get("verification_question", "").strip()
        verification_answer = request.form.get("verification_answer", "").strip()

        if not all([title, category, description, location, incident_date]):
            flash("Please complete all required fields.", "danger")
        else:
            image_path = save_image(request.files.get("image"))
            recovery_token = secrets.token_urlsafe(16) if report_type == "found" else None

            db = get_db()
            cursor = db.execute(
                """INSERT INTO items
                   (reporter_id, report_type, title, category, description,
                    color, brand, location, incident_date, image_path,
                    verification_question, verification_answer_hash, recovery_token)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session["user_id"], report_type, title, category, description,
                    color, brand, location, incident_date, image_path,
                    verification_question if report_type == "lost" else None,
                    generate_password_hash(verification_answer) if report_type == "lost" else None,
                    recovery_token,
                )
            )

            item_id = cursor.lastrowid
            log_event(db, item_id, session["user_id"], f"{report_type.title()} report created")

            if report_type == "lost":
                found_items = db.execute(
                    """SELECT * FROM items
                       WHERE report_type='found' AND status IN ('open', 'matched')"""
                ).fetchall()

                lost_item = db.execute(
                    "SELECT * FROM items WHERE id = ?", (item_id,)
                ).fetchone()

                for found_item in found_items:
                    score, reasons = calculate_match_score(lost_item, found_item)

                    if score >= 35:
                        db.execute(
                            """INSERT INTO matches
                               (lost_item_id, found_item_id, score) VALUES (?, ?, ?)""",
                            (item_id, found_item["id"], score)
                        )

            db.commit()
            db.close()
            flash("Report submitted successfully.", "success")
            return redirect(url_for("item", item_id=item_id))

    return render_template(
        "report.html",
        report_type=report_type,
        categories=CATEGORIES,
        locations=LOCATIONS,
        user=current_user(),
    )


@app.route("/items/<int:item_id>")
def item(item_id):
    db = get_db()
    item = db.execute(
        """SELECT i.*, u.name AS reporter_name
           FROM items i JOIN users u ON u.id = i.reporter_id
           WHERE i.id = ?""",
        (item_id,)
    ).fetchone()

    if not item:
        db.close()
        abort(404)

    events = db.execute(
        """SELECT e.*, u.name AS actor_name
           FROM item_events e LEFT JOIN users u ON u.id = e.actor_id
           WHERE e.item_id = ? ORDER BY e.created_at DESC""",
        (item_id,)
    ).fetchall()

    related = []

    if item["report_type"] == "lost":
        related = db.execute(
            """SELECT f.*, m.score
               FROM matches m JOIN items f ON f.id = m.found_item_id
               WHERE m.lost_item_id = ? AND m.status = 'suggested'
               ORDER BY m.score DESC""",
            (item_id,)
        ).fetchall()
    else:
        related = db.execute(
            """SELECT l.*, m.score
               FROM matches m JOIN items l ON l.id = m.lost_item_id
               WHERE m.found_item_id = ? AND m.status = 'suggested'
               ORDER BY m.score DESC""",
            (item_id,)
        ).fetchall()

    db.close()
    return render_template(
        "item.html",
        item=item,
        events=events,
        related=related,
        user=current_user(),
    )


@app.route("/items/<int:item_id>/claim", methods=["POST"])
@login_required
def claim_item(item_id):
    validate_csrf()

    proof = request.form.get("proof_description", "").strip()
    answer = request.form.get("verification_answer", "").strip()

    db = get_db()
    item = db.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()

    if not item or item["report_type"] != "found":
        db.close()
        abort(404)

    if item["status"] in ("returned", "closed"):
        flash("This item is no longer available for claims.", "warning")
        db.close()
        return redirect(url_for("item", item_id=item_id))

    if not proof or not answer:
        flash("Proof description and verification answer are required.", "danger")
        db.close()
        return redirect(url_for("item", item_id=item_id))

    existing = db.execute(
        """SELECT id FROM claims
           WHERE item_id = ? AND claimant_id = ? AND status = 'pending'""",
        (item_id, session["user_id"])
    ).fetchone()

    if existing:
        flash("You already have a pending claim for this item.", "warning")
        db.close()
        return redirect(url_for("item", item_id=item_id))

    db.execute(
        """INSERT INTO claims
           (item_id, claimant_id, proof_description, verification_answer)
           VALUES (?, ?, ?, ?)""",
        (item_id, session["user_id"], proof, answer)
    )

    db.execute(
        "UPDATE items SET status = 'claimed' WHERE id = ?", (item_id,)
    )
    log_event(db, item_id, session["user_id"], "Claim submitted")

    db.commit()
    db.close()

    flash("Claim submitted. The finder/admin will review it.", "success")
    return redirect(url_for("item", item_id=item_id))


@app.route("/matches")
@login_required
def matches():
    db = get_db()
    user_id = session["user_id"]

    matches = db.execute(
        """SELECT m.*,
                  l.title AS lost_title, l.location AS lost_location,
                  f.title AS found_title, f.location AS found_location,
                  l.id AS lost_id, f.id AS found_id,
                  l.reporter_id AS lost_owner, f.reporter_id AS found_owner
           FROM matches m
           JOIN items l ON l.id = m.lost_item_id
           JOIN items f ON f.id = m.found_item_id
           WHERE l.reporter_id = ? OR f.reporter_id = ?
           ORDER BY m.score DESC""",
        (user_id, user_id)
    ).fetchall()

    db.close()
    return render_template("matches.html", matches=matches, user=current_user())


@app.route("/matches/<int:match_id>/<action>", methods=["POST"])
@login_required
def match_action(match_id, action):
    validate_csrf()

    if action not in ("confirm", "dismiss"):
        abort(400)

    db = get_db()
    match = db.execute("SELECT * FROM matches WHERE id = ?", (match_id,)).fetchone()

    if not match:
        db.close()
        abort(404)

    lost = db.execute(
        "SELECT * FROM items WHERE id = ?", (match["lost_item_id"],)
    ).fetchone()
    found = db.execute(
        "SELECT * FROM items WHERE id = ?", (match["found_item_id"],)
    ).fetchone()

    if session["user_id"] not in (lost["reporter_id"], found["reporter_id"]):
        db.close()
        abort(403)

    if action == "confirm":
        db.execute(
            "UPDATE matches SET status = 'confirmed' WHERE id = ?", (match_id,)
        )
        db.execute(
            "UPDATE items SET status = 'matched' WHERE id IN (?, ?)",
            (lost["id"], found["id"])
        )
        log_event(db, lost["id"], session["user_id"], "Match confirmed")
        log_event(db, found["id"], session["user_id"], "Match confirmed")
        flash("Match confirmed.", "success")
    else:
        db.execute(
            "UPDATE matches SET status = 'dismissed' WHERE id = ?", (match_id,)
        )
        flash("Match dismissed.", "info")

    db.commit()
    db.close()
    return redirect(url_for("matches"))


@app.route("/admin")
@login_required
@admin_required
def admin():
    db = get_db()

    pending_claims = db.execute(
        """SELECT c.*, i.title, i.verification_question, i.status AS item_status,
                  u.name AS claimant_name, u.email AS claimant_email
           FROM claims c
           JOIN items i ON i.id = c.item_id
           JOIN users u ON u.id = c.claimant_id
           WHERE c.status = 'pending'
           ORDER BY c.created_at DESC"""
    ).fetchall()

    all_items = db.execute(
        """SELECT i.*, u.name AS reporter_name
           FROM items i JOIN users u ON u.id = i.reporter_id
           ORDER BY i.created_at DESC"""
    ).fetchall()

    db.close()
    return render_template(
        "admin.html",
        user=current_user(),
        claims=pending_claims,
        items=all_items,
    )


@app.route("/admin/claims/<int:claim_id>/<action>", methods=["POST"])
@login_required
@admin_required
def claim_action(claim_id, action):
    validate_csrf()

    if action not in ("approve", "reject"):
        abort(400)

    db = get_db()
    claim = db.execute("SELECT * FROM claims WHERE id = ?", (claim_id,)).fetchone()

    if not claim:
        db.close()
        abort(404)

    item = db.execute(
        "SELECT * FROM items WHERE id = ?", (claim["item_id"],)
    ).fetchone()

    if action == "approve":
        correct = check_password_hash(
            item["verification_answer_hash"],
            claim["verification_answer"]
        )

        if not correct:
            db.execute(
                "UPDATE claims SET status = 'rejected' WHERE id = ?", (claim_id,)
            )
            db.execute(
                "UPDATE items SET status = 'open' WHERE id = ?", (item["id"],)
            )
            log_event(db, item["id"], session["user_id"], "Claim rejected: verification failed")
            flash("Claim rejected because the ownership answer did not match.", "danger")
        else:
            db.execute(
                "UPDATE claims SET status = 'approved' WHERE id = ?", (claim_id,)
            )
            db.execute(
                "UPDATE items SET status = 'returned' WHERE id = ?", (item["id"],)
            )
            log_event(db, item["id"], session["user_id"], "Item returned after verified claim")
            flash("Ownership verified. Item marked as returned.", "success")
    else:
        db.execute(
            "UPDATE claims SET status = 'rejected' WHERE id = ?", (claim_id,)
        )
        db.execute(
            "UPDATE items SET status = 'open' WHERE id = ?", (item["id"],)
        )
        log_event(db, item["id"], session["user_id"], "Claim rejected by admin")
        flash("Claim rejected.", "info")

    db.commit()
    db.close()
    return redirect(url_for("admin"))


@app.route("/admin/items/<int:item_id>/close", methods=["POST"])
@login_required
@admin_required
def close_item(item_id):
    validate_csrf()

    db = get_db()
    db.execute("UPDATE items SET status = 'closed' WHERE id = ?", (item_id,))
    log_event(db, item_id, session["user_id"], "Item closed by admin")
    db.commit()
    db.close()

    flash("Item closed.", "info")
    return redirect(url_for("admin"))


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/recover/<token>")
def recover(token):
    db = get_db()
    item = db.execute(
        """SELECT i.*, u.name AS reporter_name
           FROM items i JOIN users u ON u.id = i.reporter_id
           WHERE i.recovery_token = ? AND i.report_type = 'found'""",
        (token,)
    ).fetchone()
    db.close()

    if not item:
        abort(404)

    return render_template("recover.html", item=item, user=current_user())


@app.route("/qr/<int:item_id>.svg")
def qr(item_id):
    db = get_db()
    item = db.execute(
        "SELECT recovery_token FROM items WHERE id = ? AND report_type = 'found'",
        (item_id,)
    ).fetchone()
    db.close()

    if not item or not item["recovery_token"]:
        abort(404)

    url = url_for("recover", token=item["recovery_token"], _external=True)
    qr = segno.make(url, error="h")
    svg = qr.svg_data_uri(scale=6, border=2)

    return f'<img src="{svg}" alt="Recovery QR code" width="220" height="220">'


@app.errorhandler(403)
def forbidden(error):
    return render_template("base.html", user=current_user()), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("base.html", user=current_user()), 404


if __name__ == "__main__":
    init_db()
    app.run(debug=True)