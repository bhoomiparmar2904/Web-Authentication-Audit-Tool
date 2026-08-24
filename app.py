from flask import Flask
from flask import request, render_template_string
from audit_engine import audit_target, calculate_score

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    results = []
    score = None
    target = ""

    if request.method == "POST":

        target = request.form.get("target", "").strip()

        if target:
            results = audit_target(target)
            score = calculate_score(results)

    return render_template_string("""
    <!DOCTYPE html>
    <html>

    <head>

        <title>WebAuth Sentinel</title>

        <style>

            body {
                font-family: Arial, sans-serif;
                background: #0f172a;
                color: white;
                margin: 0;
                padding: 0;
            }

            .container {
                width: 85%;
                max-width: 1100px;
                margin: 50px auto;
            }

            h1 {
                text-align: center;
                font-size: 40px;
            }

            .subtitle {
                text-align: center;
                color: #94a3b8;
                margin-bottom: 35px;
            }

            .card {
                background: #1e293b;
                padding: 30px;
                border-radius: 15px;
                margin-bottom: 25px;
            }

            input {
                width: 100%;
                box-sizing: border-box;
                padding: 15px;
                margin: 10px 0 15px;
                border-radius: 8px;
                border: 1px solid #475569;
                background: #0f172a;
                color: white;
            }

            button {
                width: 100%;
                padding: 15px;
                border: none;
                border-radius: 8px;
                background: #2563eb;
                color: white;
                font-size: 16px;
                cursor: pointer;
            }

            .score {
                text-align: center;
                font-size: 55px;
                font-weight: bold;
                margin: 20px;
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }

            th, td {
                padding: 14px;
                border-bottom: 1px solid #334155;
                text-align: left;
            }

            th {
                color: #93c5fd;
            }

            .PASS {
                color: #4ade80;
                font-weight: bold;
            }

            .WARN {
                color: #facc15;
                font-weight: bold;
            }

            .FAIL {
                color: #f87171;
                font-weight: bold;
            }

            .INFO {
                color: #60a5fa;
                font-weight: bold;
            }

            .evidence {
                color: #cbd5e1;
                font-size: 14px;
            }

        </style>

    </head>

    <body>

        <div class="container">

            <h1>🛡️ WebAuth Sentinel</h1>

            <div class="subtitle">
                Web Authentication & Session Security Audit Platform
            </div>

            <div class="card">

                <h2>Start Security Audit</h2>

                <form method="POST">

                    <label>Authorized Target URL</label>

                    <input
                        type="url"
                        name="target"
                        value="{{ target }}"
                        placeholder="https://your-authorized-demo-app.com"
                        required
                    >

                    <button type="submit">
                        START AUTHENTICATION AUDIT
                    </button>

                </form>

            </div>

            {% if score is not none %}

            <div class="card">

                <h2>Security Assessment</h2>

                <div class="score">
                    {{ score }}/100
                </div>

                <p style="text-align:center;">
                    Target: {{ target }}
                </p>

            </div>

            <div class="card">

                <h2>Audit Findings</h2>

                <table>

                    <tr>
                        <th>ID</th>
                        <th>Category</th>
                        <th>Test</th>
                        <th>Status</th>
                        <th>Severity</th>
                        <th>Evidence</th>
                    </tr>

                    {% for result in results %}

                    <tr>

                        <td>{{ result.id }}</td>

                        <td>{{ result.category }}</td>

                        <td>{{ result.test }}</td>

                        <td class="{{ result.status }}">
                            {{ result.status }}
                        </td>

                        <td>
                            {{ result.severity }}
                        </td>

                        <td class="evidence">
                            {{ result.evidence }}
                        </td>

                    </tr>

                    {% endfor %}

                </table>

            </div>

            {% endif %}

        </div>

    </body>

    </html>
    """,
    results=results,
    score=score,
    target=target
    )


if __name__ == "__main__":
    app.run(debug=True)