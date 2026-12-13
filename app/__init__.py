from flask import Flask

from .routes import compare, core, scans, tagging
import app.config as config
from app.utils.db_utils import init_db
from app.utils import custom_logging
from app.services.scan_import import MAX_UPLOAD_REQUEST_BYTES


def create_app():
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=config.SECRET_KEY,
        DB_PATH=config.DB_PATH,
        UPLOAD_FOLDER=config.UPLOAD_FOLDER,
        MAX_CONTENT_LENGTH=MAX_UPLOAD_REQUEST_BYTES,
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
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "font-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    return app
