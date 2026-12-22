
from functools import wraps
import os
import hmac
import secrets
import subprocess
from datetime import datetime
from ai_report import process_grafana_alert
from typing import Callable, TypeVar

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from db import execute, execute_returning, fetch_all, fetch_one
from ssrf import fetch_attachment_url, validate_attachment_url

ViewFunction = TypeVar("ViewFunction", bound=Callable[..., object])


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)

    @app.before_request
    def protect_against_csrf() -> None:
        session.setdefault("_csrf_token", secrets.token_urlsafe(32))

        # Grafana uses a bearer token instead of a browser CSRF token.
        # All other POST requests remain protected.
        if request.method == "POST" and request.path != "/webhooks/grafana":
            submitted_token = request.form.get("csrf_token", "")
            expected_token = session.get("_csrf_token", "")

            if not submitted_token or not hmac.compare_digest(
                submitted_token, expected_token
            ):
                abort(400, description="Invalid or missing CSRF token.")

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "script-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def inject_csrf_token() -> dict[str, str]:
        return {"csrf_token": session["_csrf_token"]}

    @app.after_request
    def log_request(response: object) -> object:
        username = session.get("username", "anonymous")
        app.logger.info(
            "request timestamp=%s method=%s path=%s status=%s username=%s",
            datetime.now().isoformat(),
            request.method,
            request.path,
            getattr(response, "status_code", "unknown"),
            username,
        )
        return response

    @app.context_processor
    def inject_current_user() -> dict[str, object]:
        return {"current_user": session.get("username")}

    def login_required(view: ViewFunction) -> ViewFunction:
        @wraps(view)
        def wrapped_view(*args: object, **kwargs: object) -> object:
            if "user_id" not in session:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped_view  # type: ignore[return-value]

    def role_required(*allowed_roles: str) -> Callable[[ViewFunction], ViewFunction]:
        def decorator(view: ViewFunction) -> ViewFunction:
            @wraps(view)
            def wrapped_view(*args: object, **kwargs: object) -> object:
                if "user_id" not in session:
                    flash("Please log in to continue.", "error")
                    return redirect(url_for("login", next=request.path))
                if session.get("role") not in allowed_roles:
                    return "Forbidden", 403
                return view(*args, **kwargs)

            return wrapped_view  # type: ignore[return-value]

        return decorator

    def can_manage_ticket(ticket: dict[str, object]) -> bool:
        return session.get("role") in {"agent", "admin"} or ticket["created_by"] == session["user_id"]

    @app.get("/")
    def hello() -> object:
        if "user_id" in session:
            return redirect(url_for("tickets"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register() -> str:
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if not username or not email or len(password) < 8:
                flash("Username, email, and a password of at least 8 characters are required.", "error")
                return render_template("register.html"), 400

            if fetch_one("SELECT id FROM users WHERE email = %s", (email,)):
                flash("An account with that email already exists.", "error")
                return render_template("register.html"), 409

            execute(
                """
                INSERT INTO users (username, email, password_hash, role)
                VALUES (%s, %s, %s, 'user')
                """,
                (username, email, generate_password_hash(password)),
            )
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login() -> str:
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = fetch_one(
                "SELECT id, username, password_hash, role FROM users WHERE email = %s",
                (email,),
            )

            if user is None or not check_password_hash(str(user["password_hash"]), password):
                app.logger.warning("Failed login for email=%s", email)
                flash("Invalid email or password.", "error")
                return render_template("login.html"), 401

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            next_url = request.args.get("next")
            return redirect(next_url if next_url and next_url.startswith("/") else url_for("hello"))

        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout() -> object:
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("hello"))

    @app.get("/agent")
    @role_required("agent", "admin")
    def agent_home() -> str:
        return render_template("status.html", heading="Agent area", message="Manage and resolve customer tickets.")

    @app.get("/admin")
    @role_required("admin")
    def admin_home() -> str:
        return render_template("status.html", heading="Admin area", message="Manage HelpDesk users and access.")

    @app.route("/search")
    @login_required
    def search() -> str:
        query_text = request.args.get("q", "")
        app.logger.info("search query=%s", query_text)

        if session.get("role") in {"agent", "admin"}:
            query = """
                SELECT t.id, t.title, t.status, t.priority, t.created_at,
                       u.username AS creator
                FROM tickets t
                JOIN users u ON u.id = t.created_by
                WHERE t.title ILIKE %s
                ORDER BY t.created_at DESC
            """
            params = (f"%{query_text}%",)
        else:
            query = """
                SELECT t.id, t.title, t.status, t.priority, t.created_at,
                       u.username AS creator
                FROM tickets t
                JOIN users u ON u.id = t.created_by
                WHERE t.title ILIKE %s AND t.created_by = %s
                ORDER BY t.created_at DESC
            """
            params = (f"%{query_text}%", session["user_id"])

        results = fetch_all(query, params)
        return render_template("search.html", tickets=results, query=query_text)

    @app.route("/admin/users")
    @role_required("admin")
    def admin_users() -> str:
        users = fetch_all(
            "SELECT id, username, email, role, created_at FROM users ORDER BY id"
        )
        return render_template("admin_users.html", users=users)

    @app.post("/admin/users/<int:user_id>/role")
    @role_required("admin")
    def update_user_role(user_id: int) -> object:
        role = request.form.get("role", "")
        if role not in {"user", "agent", "admin"}:
            return "Invalid role", 400
        if fetch_one("SELECT id FROM users WHERE id = %s", (user_id,)) is None:
            abort(404)
        execute("UPDATE users SET role = %s WHERE id = %s", (role, user_id))
        flash("User role updated.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/diagnostics", methods=["GET", "POST"])
    @login_required
    def diagnostics() -> str:
        output = ""
        host = ""

        if request.method == "POST":
            host = request.form.get("host", "").strip()
            app.logger.info("diagnostics host=%s", host)

            import ipaddress

            try:
                ipaddress.ip_address(host)
            except ValueError:
                output = "Invalid IP address. Please enter a valid IPv4 or IPv6 address."
            else:
                ping_flag = "-n" if os.name == "nt" else "-c"
                result = subprocess.run(
                    ["ping", ping_flag, "1", host],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                output = result.stdout + result.stderr

        return render_template("diagnostics.html", output=output, host=host)

    @app.route("/tickets/<int:ticket_id>/preview", methods=["GET", "POST"])
    @login_required
    def ticket_preview(ticket_id: int) -> str:
        ticket = fetch_one(
            "SELECT id, title, description, status, priority, created_by FROM tickets WHERE id = %s",
            (ticket_id,),
        )
        if ticket is None:
            abort(404)
        if not can_manage_ticket(ticket):
            abort(404)
        rendered_output = ""
        if request.method == "POST":
            app.logger.info("ticket preview generated ticket_id=%s", ticket_id)
            rendered_output = (
                f"Ticket #{ticket['id']}: {ticket['title']} "
                f"— {ticket['status']} — {ticket['priority']}"
            )
        return render_template(
            "ticket_preview.html",
            ticket=ticket,
            rendered_output=rendered_output,
        )

    @app.get("/tickets")
    @login_required
    def tickets() -> str:
        if session.get("role") in {"agent", "admin"}:
            ticket_rows = fetch_all(
                """
                SELECT t.id, t.title, t.status, t.priority, t.created_at,
                       u.username AS creator, a.username AS assignee
                FROM tickets t
                JOIN users u ON u.id = t.created_by
                LEFT JOIN users a ON a.id = t.assigned_to
                ORDER BY t.created_at DESC
                """
            )
        else:
            ticket_rows = fetch_all(
                """
                SELECT t.id, t.title, t.status, t.priority, t.created_at,
                       u.username AS creator, a.username AS assignee
                FROM tickets t
                JOIN users u ON u.id = t.created_by
                LEFT JOIN users a ON a.id = t.assigned_to
                WHERE t.created_by = %s
                ORDER BY t.created_at DESC
                """,
                (session["user_id"],),
            )
        return render_template("tickets.html", tickets=ticket_rows)

    @app.post("/tickets/save-preset")
    @login_required
    def save_preset() -> object:
        preset = {
            "status": request.form.get("status", ""),
            "priority": request.form.get("priority", ""),
        }
        if preset["status"] not in {"", "open", "closed"}:
            return "Invalid status", 400
        if preset["priority"] not in {"", "low", "medium", "high"}:
            return "Invalid priority", 400
        session["ticket_preset"] = preset
        flash("Ticket filter preset saved.", "success")
        return redirect(url_for("tickets"))

    @app.get("/tickets/load-preset")
    @login_required
    def load_preset() -> str:
        preset = session.get("ticket_preset")
        if isinstance(preset, dict):
            if preset.get("status") not in {"", "open", "closed"}:
                preset = None
            if preset and preset.get("priority") not in {"", "low", "medium", "high"}:
                preset = None
        else:
            preset = None
        app.logger.info("ticket preset loaded username=%s", session.get("username", "anonymous"))
        return render_template("ticket_preset.html", preset=preset)

    @app.route("/tickets/new", methods=["GET", "POST"])
    @login_required
    def new_ticket() -> str:
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            priority = request.form.get("priority", "medium")
            if not title or not description or priority not in {"low", "medium", "high"}:
                flash("Title, description, and a valid priority are required.", "error")
                return render_template("new_ticket.html"), 400

            ticket = execute_returning(
                """
                INSERT INTO tickets (title, description, priority, created_by)
                VALUES (%s, %s, %s, %s)
                RETURNING id
                """,
                (title, description, priority, session["user_id"]),
            )
            flash("Ticket created.", "success")
            return redirect(url_for("ticket_detail", ticket_id=ticket["id"]))
        return render_template("new_ticket.html")

    @app.get("/tickets/<int:ticket_id>")
    @login_required
    def ticket_detail(ticket_id: int) -> str:
        ticket = fetch_one(
            """
            SELECT t.id, t.title, t.description, t.status, t.priority, t.created_at,
                   t.created_by, u.username AS creator, a.username AS assignee
            FROM tickets t
            JOIN users u ON u.id = t.created_by
            LEFT JOIN users a ON a.id = t.assigned_to
            WHERE t.id = %s
            """,
            (ticket_id,),
        )
        if ticket is None:
            abort(404)
        if not can_manage_ticket(ticket):
            abort(404)
        comments = fetch_all(
            """
            SELECT c.id, c.body, c.created_at, u.username
            FROM comments c
            JOIN users u ON u.id = c.user_id
            WHERE c.ticket_id = %s
            ORDER BY c.created_at ASC
            """,
            (ticket_id,),
        )
        attachments = fetch_all(
            """
            SELECT id, source_url, content, created_at
            FROM attachments
            WHERE ticket_id = %s
            ORDER BY created_at ASC
            """,
            (ticket_id,),
        )
        return render_template(
            "ticket_detail.html",
            ticket=ticket,
            comments=comments,
            attachments=attachments,
        )

    @app.post("/tickets/<int:ticket_id>/comment")
    @login_required
    def add_comment(ticket_id: int) -> object:
        ticket = fetch_one("SELECT id, created_by FROM tickets WHERE id = %s", (ticket_id,))
        if ticket is None:
            abort(404)
        if not can_manage_ticket(ticket):
            return "Forbidden", 403
        body = request.form.get("body", "").strip()
        if not body:
            flash("Comment cannot be empty.", "error")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))
        execute(
            "INSERT INTO comments (ticket_id, user_id, body) VALUES (%s, %s, %s)",
            (ticket_id, session["user_id"], body),
        )
        flash("Comment added.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.post("/tickets/<int:ticket_id>/assign")
    @role_required("agent", "admin")
    def assign_ticket(ticket_id: int) -> object:
        assignee_id = request.form.get("assignee_id", type=int)
        if assignee_id is None:
            return "A valid assignee is required", 400
        if fetch_one("SELECT id FROM tickets WHERE id = %s", (ticket_id,)) is None:
            abort(404)
        assignee = fetch_one(
            "SELECT id FROM users WHERE id = %s AND role IN ('agent', 'admin')",
            (assignee_id,),
        )
        if assignee is None:
            return "Invalid assignee", 400
        execute("UPDATE tickets SET assigned_to = %s WHERE id = %s", (assignee_id, ticket_id))
        flash("Ticket assigned.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.post("/tickets/<int:ticket_id>/close")
    @role_required("agent", "admin")
    def close_ticket(ticket_id: int) -> object:
        if fetch_one("SELECT id FROM tickets WHERE id = %s", (ticket_id,)) is None:
            abort(404)
        execute("UPDATE tickets SET status = 'closed' WHERE id = %s", (ticket_id,))
        flash("Ticket closed.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.post("/tickets/<int:ticket_id>/attach-url")
    @login_required
    def attach_url(ticket_id: int) -> object:
        ticket = fetch_one("SELECT id, created_by FROM tickets WHERE id = %s", (ticket_id,))
        if ticket is None:
            abort(404)
        if not can_manage_ticket(ticket):
            return "Forbidden", 403
        source_url = request.form.get("url", "")
        app.logger.info("attach-url url=%s", source_url)
        try:
            source_url = validate_attachment_url(source_url)
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))
        try:
            content = fetch_attachment_url(source_url).decode("utf-8", errors="replace")[:2000]
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))
        execute(
            """
            INSERT INTO attachments (ticket_id, source_url, content)
            VALUES (%s, %s, %s)
            """,
            (ticket_id, source_url, content),
        )
        flash("Link attached.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.post("/webhooks/grafana")

    @app.post("/webhooks/grafana")
    def grafana_webhook():
        expected_token = app.config.get("GRAFANA_WEBHOOK_TOKEN", "")
        provided_token = request.headers.get("Authorization", "")

        if not expected_token or not hmac.compare_digest(
            provided_token, f"Bearer {expected_token}"
        ):
            abort(401)

        payload = request.get_json(silent=True)

        if not isinstance(payload, dict):
            abort(400, description="Expected a JSON object.")

        alerts = payload.get("alerts")

        if not isinstance(alerts, list) or not alerts or len(alerts) > 10:
            abort(400, description="Invalid alerts list.")

        processed = 0
        failures = 0

        for alert in alerts:
            if not isinstance(alert, dict):
                failures += 1
                continue

            # Only process firing alerts, not resolved notifications.
            if alert.get("status") != "firing":
                continue

            try:
                result = process_grafana_alert(alert)
                processed += 1

                app.logger.info(
                    "AI incident report sent: %s",
                    result.get("alert", "Unknown"),
                )

            except Exception:
                failures += 1
                app.logger.exception("Failed to process Grafana alert.")

        if failures:
            return jsonify({
                "status": "partial_failure",
                "processed": processed,
                "failures": failures,
            }), 500

        return jsonify({
            "status": "processed",
            "processed": processed,
        }), 200


    return app


app = create_app()

app.config.from_object(Config)

if __name__ == "__main__":
    debug_value = os.environ.get("FLASK_DEBUG", "0").lower() in {"1", "true", "yes", "on"}
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"), port=5000, debug=debug_value)
