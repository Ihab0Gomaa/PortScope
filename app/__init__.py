from flask import Flask

from .routes import compare, core, scans, tagging
import app.config as config
from app.utils.db_utils import init_db
from app.utils import custom_logging


def create_app():
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=config.SECRET_KEY,
        DB_PATH=config.DB_PATH,
        UPLOAD_FOLDER=config.UPLOAD_FOLDER,
    )

    init_db()

    app.register_blueprint(core.bp)
    app.register_blueprint(scans.bp)
    app.register_blueprint(compare.bp)
    app.register_blueprint(tagging.bp)

    @app.after_request
    def set_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    return app
