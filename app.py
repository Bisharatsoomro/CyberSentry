import os, secrets
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, redirect, url_for, flash, request, abort, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from wtforms import StringField, PasswordField, TextAreaField, SelectField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")
db_url = os.environ.get("DATABASE_URL", "sqlite:///cybersentry.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = os.environ.get("UPLOAD_FOLDER", "private_uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to continue."

ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "csv", "log"}

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(180), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(10), nullable=False, default="user")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    cases = db.relationship("Case", backref="owner", lazy=True)

class Case(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(30), default="Submitted", nullable=False)
    result = db.Column(db.Text, default="", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    messages = db.relationship("Message", backref="case", lazy=True, cascade="all, delete-orphan")

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    case_id = db.Column(db.Integer, db.ForeignKey("case.id"), nullable=False)
    sender_role = db.Column(db.String(10), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

class RegisterForm(FlaskForm):
    name = StringField("Full name", validators=[DataRequired(), Length(min=2, max=100)])
    email = StringField("Email address", validators=[DataRequired(), Email(), Length(max=180)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8)])
    confirm = PasswordField("Confirm password", validators=[DataRequired(), EqualTo("password")])
    submit = SubmitField("Create account")

class LoginForm(FlaskForm):
    email = StringField("Email address", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Sign in")

class CaseForm(FlaskForm):
    title = StringField("Case title", validators=[DataRequired(), Length(min=4, max=160)])
    category = SelectField("Investigation type", choices=[("Scam / phishing", "Scam / phishing"), ("Suspicious message", "Suspicious message"), ("Digital evidence", "Digital evidence"), ("Account security", "Account security"), ("Other", "Other")])
    description = TextAreaField("What happened?", validators=[DataRequired(), Length(min=10, max=8000)])
    submit = SubmitField("Submit case")

class MessageForm(FlaskForm):
    body = TextAreaField("Your message", validators=[DataRequired(), Length(min=1, max=4000)])
    submit = SubmitField("Send message")

class StatusForm(FlaskForm):
    status = SelectField("Status", choices=[("Submitted","Submitted"),("In review","In review"),("Need more information","Need more information"),("Completed","Completed")])
    result = TextAreaField("Investigation result / guidance", validators=[Length(max=8000)])
    submit = SubmitField("Save update")

@app.context_processor
def inject_year():
    return {"year": datetime.utcnow().year}

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("admin_dashboard" if current_user.role == "admin" else "user_dashboard"))
    return render_template("landing.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("user_dashboard"))
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash("An account with that email already exists.", "error")
        else:
            user = User(name=form.name.data.strip(), email=email, password_hash=generate_password_hash(form.password.data), role="user")
            db.session.add(user); db.session.commit()
            login_user(user)
            flash("Welcome to CyberSentry AI. Your account is ready.", "success")
            return redirect(url_for("user_dashboard"))
    return render_template("auth.html", form=form, mode="register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("admin_dashboard" if current_user.role == "admin" else "user_dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data.strip().lower()).first()
        if user and check_password_hash(user.password_hash, form.password.data):
            login_user(user)
            return redirect(url_for("admin_dashboard" if user.role == "admin" else "user_dashboard"))
        flash("Email or password is incorrect.", "error")
    return render_template("auth.html", form=form, mode="login")

@app.post("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def user_dashboard():
    if current_user.role == "admin":
        return redirect(url_for("admin_dashboard"))
    cases = Case.query.filter_by(user_id=current_user.id).order_by(Case.created_at.desc()).all()
    stats = {"total": len(cases), "active": sum(c.status != "Completed" for c in cases), "completed": sum(c.status == "Completed" for c in cases)}
    return render_template("user_dashboard.html", cases=cases, stats=stats)

@app.route("/cases/new", methods=["GET", "POST"])
@login_required
def new_case():
    if current_user.role == "admin":
        abort(403)
    form = CaseForm()
    if form.validate_on_submit():
        case = Case(title=form.title.data.strip(), category=form.category.data, description=form.description.data.strip(), user_id=current_user.id)
        db.session.add(case); db.session.commit()
        flash("Your case has been submitted.", "success")
        return redirect(url_for("case_detail", case_id=case.id))
    return render_template("case_form.html", form=form)

def visible_case(case_id):
    case = db.session.get(Case, case_id)
    if not case:
        abort(404)
    if current_user.role != "admin" and case.user_id != current_user.id:
        abort(403)
    return case

@app.route("/cases/<int:case_id>")
@login_required
def case_detail(case_id):
    case = visible_case(case_id)
    form = MessageForm()
    return render_template("case_detail.html", case=case, form=form)

@app.post("/cases/<int:case_id>/message")
@login_required
def send_message(case_id):
    case = visible_case(case_id)
    form = MessageForm()
    if form.validate_on_submit():
        msg = Message(body=form.body.data.strip(), user_id=current_user.id, case_id=case.id, sender_role=current_user.role)
        db.session.add(msg); db.session.commit()
        flash("Message sent.", "success")
    else:
        flash("Please enter a valid message.", "error")
    return redirect(url_for("case_detail", case_id=case.id))

@app.route("/admin")
@admin_required
def admin_dashboard():
    cases = Case.query.order_by(Case.created_at.desc()).all()
    users = User.query.filter_by(role="user").order_by(User.created_at.desc()).all()
    stats = {"users": len(users), "cases": len(cases), "pending": sum(c.status != "Completed" for c in cases)}
    return render_template("admin_dashboard.html", cases=cases[:12], users=users[:8], stats=stats)

@app.route("/admin/cases/<int:case_id>", methods=["GET", "POST"])
@admin_required
def admin_case(case_id):
    case = db.session.get(Case, case_id)
    if not case: abort(404)
    form = StatusForm(status=case.status, result=case.result)
    if form.validate_on_submit():
        case.status = form.status.data
        case.result = form.result.data.strip()
        db.session.commit()
        flash("Case update saved and visible to its owner.", "success")
        return redirect(url_for("admin_case", case_id=case.id))
    message_form = MessageForm()
    return render_template("admin_case.html", case=case, form=form, message_form=message_form)

@app.route("/admin/users")
@admin_required
def admin_users():
    users = User.query.filter_by(role="user").order_by(User.created_at.desc()).all()
    return render_template("admin_users.html", users=users)

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You do not have permission to view this page."), 403

@app.errorhandler(404)
def missing(_):
    return render_template("error.html", code=404, message="The page you requested could not be found."), 404

@app.errorhandler(413)
def too_large(_):
    return render_template("error.html", code=413, message="Upload is too large. Maximum request size is 8 MB."), 413

def initialize():
    db.create_all()
    # Set these environment variables on the host to create the first administrator.
    email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD", "")
    if email and password and not User.query.filter_by(email=email).first():
        admin = User(name=os.environ.get("ADMIN_NAME", "CyberSentry Admin"), email=email,
                     password_hash=generate_password_hash(password), role="admin")
        db.session.add(admin); db.session.commit()

with app.app_context():
    initialize()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
