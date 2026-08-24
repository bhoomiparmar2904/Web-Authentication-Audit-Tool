from flask import Flask, request, session, redirect

app = Flask(__name__)

# Demo-only secret key
app.secret_key = "demo-secret-key"


@app.route("/")
def home():
    if "user" in session:
        return """
        <h1>Demo Application</h1>
        <p>Welcome, authenticated user!</p>
        <a href="/logout">Logout</a>
        """

    return """
    <h1>Demo Application</h1>
    <p>This is an authorized local application for WebAuth Sentinel testing.</p>
    <a href="/login">Login</a>
    """


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username")
        password = request.form.get("password")

        if username == "admin" and password == "admin123":
            session["user"] = username
            return redirect("/")

        return """
        <h3>Invalid username or password</h3>
        <a href="/login">Try again</a>
        """

    return """
    <h1>Demo Login</h1>

    <form method="POST">

        <label>Username</label><br>
        <input type="text" name="username"><br><br>

        <label>Password</label><br>
        <input type="password" name="password"><br><br>

        <button type="submit">Login</button>

    </form>
    """


@app.route("/logout")
def logout():

    session.clear()

    return """
    <h1>Logged Out</h1>
    <p>Your demo session has been cleared.</p>
    <a href="/login">Login again</a>
    """


if __name__ == "__main__":
    app.run(port=5001, debug=True)
    