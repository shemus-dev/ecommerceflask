from flask import Flask, request, jsonify, make_response, render_template, session,redirect,url_for
import jwt 
from datetime import datetime, timedelta
from functools import wraps
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash 




app = Flask(__name__)

# SQLite database configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config["SECRET_KEY"] = "533c2117c64f41bca035b7745f4c1a61"

db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    role =  db.Column(db.String(150), unique=True, nullable=False)
    phonenumber = db.Column(db.Integer,unique=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

    def __repr__(self):
        return f"<User {self.username}>"





# Token decorator
def token_required(func):
    @wraps(func)
    def decorated(*args, **kwargs):
        token = request.args.get("token")
        if not token:
            return jsonify({"Alert!": "Token is missing!"})
        try:
            payload = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"Alert!": "Token has expired!"})
        except jwt.InvalidTokenError:
            return jsonify({"Alert!": "Invalid Token!"})

        return func(*args, **kwargs)  
    return decorated    


# Home
@app.route("/")
def home():
    if not session.get("logged_in"):
        return render_template("login.html")  # make sure you have templates/login.html
    else:
        return "Logged in currently"


# Public
@app.route("/public")
def public():
    return "For public"


# Authenticated
@app.route("/auth")
@token_required
def auth():
    return "JWT is verified. Welcome to your dashboard!"


# Login           
@app.route("/login", methods=["POST"])
def login():
    if request.form["username"] == "admin" and request.form["password"] == "12345":
        session["logged_in"] = True
        token = jwt.encode(
            {   # creates a signed token containing some data (payload) about the user
                "user": request.form["username"],
                "exp": datetime.utcnow() + timedelta(seconds=120)  # ✅ use exp for expiry
            },
            app.config["SECRET_KEY"],
            algorithm="HS256"
        )
        return jsonify({"token": token})
    else:
        return make_response(
            "Unable to verify",
            403,
            {"WWW-Authenticate": 'Basic realm="Authentication Failed!"'}
        )
    

  #register  
@app.route('/register', methods=['GET'])
def register():
    data = request.get_json()

    # Check if username or email already exists
    if User.query.filter_by(username=data['username']).first():
        return jsonify({"error": "Username already exists"}), 400
    if User.query.filter_by(email=data['email']).first():
        return jsonify({"error": "Email already exists"}), 400

    # Hash the password
    hashed_password = generate_password_hash(data['password'], method='sha256')

    # Create new user
    new_user = User( 
        role = data['role'],
        username=data['username'],
        email=data['email'],
        password=hashed_password
    )

    db.session.add(new_user)
    db.session.commit()

    return jsonify({"message": "User registered successfully!"}), 201


@app.route("/logout")
def logout():
    session.clear()   # wipes out login + token
    print("Session after logout:", dict(session))  # debug
    return redirect(url_for("home"))


if __name__ == "__main__":
     with app.app_context():
        db.create_all()
     app.run(debug=True )
