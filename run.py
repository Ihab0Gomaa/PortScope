import os

from app import create_app

app = create_app()


if __name__ == "__main__":
    # Debug mode is opt-in for local development; never enable it by default.
    debug_enabled = os.environ.get("FLASK_DEBUG", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    port = int(os.environ.get("PORTSCOPE_PORT", "5050"))
    app.run(host="127.0.0.1", port=port, debug=debug_enabled)
