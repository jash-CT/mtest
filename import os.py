import os
from datetime import datetime, timedelta

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from argon2 import PasswordHasher
from marshmallow import Schema, fields, validate, ValidationError

# ==============================
# Secure App Configuration
# ==============================
app = Flask(__name__)

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secure.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", os.urandom(32))
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=15)

Talisman(app)
db = SQLAlchemy(app)
jwt = JWTManager(app)
limiter = Limiter(app, key_func=get_remote_address)

password_hasher = PasswordHasher()

# ==============================
# Database Models
# ==============================
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)

# ==============================
# Input Validation Schemas
# ==============================
class RegisterSchema(Schema):
    username = fields.Str(required=True, validate=validate.Length(min=4))
    password = fields.Str(required=True, validate=validate.Length(min=8))
    role = fields.Str(required=True, validate=validate.OneOf(["user", "admin"]))

class LoginSchema(Schema):
    username = fields.Str(required=True)
    password = fields.Str(required=True)

# ==============================
# Secure Error Handling
# ==============================
@app.errorhandler(Exception)
def handle_exception(error):
    return jsonify({"error": "Request failed"}), 400

# ==============================
# Authentication Routes
# ==============================
@app.route("/register", methods=["POST"])
@limiter.limit("5/minute")
def register():
    try:
        data = RegisterSchema().load(request.json)
    except ValidationError:
        return jsonify({"error": "Invalid input"}), 400

    if User.query.filter_by(username=data["username"]).first():
        return jsonify({"error": "User already exists"}), 409

    user = User(
        username=data["username"],
        password_hash=password_hasher.hash(data["password"]),
        role=data["role"]
    )

    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "User registered"}), 201

@app.route("/login", methods=["POST"])
@limiter.limit("5/minute")
def login():
    try:
        data = LoginSchema().load(request.json)
    except ValidationError:
        return jsonify({"error": "Invalid input"}), 400

    user = User.query.filter_by(username=data["username"]).first()
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    try:
        password_hasher.verify(user.password_hash, data["password"])
    except Exception:
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_access_token(identity={
        "id": user.id,
        "role": user.role
    })

    return jsonify(access_token=token), 200

# ==============================
# Protected Endpoint
# ==============================
@app.route("/secure-data", methods=["GET"])
@jwt_required()
def secure_data():
    identity = get_jwt_identity()

    if identity["role"] != "admin":
        return jsonify({"error": "Access denied"}), 403

    return jsonify({
        "message": "Highly sensitive data accessed securely",
        "timestamp": datetime.utcnow().isoformat()
    }), 200

# ==============================
# Initialize Database
# ==============================
with app.app_context():
    db.create_all()

# ==============================
# Secure Startup
# ==============================
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
