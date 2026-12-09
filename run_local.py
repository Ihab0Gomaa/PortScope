"""Start PortScope locally with persistent per-user data and browser launch."""

import os
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path


def configure_local_environment(environ=None, local_app_data=None):
    """Configure stable database, upload, log, and secret locations for one user."""
    variables = os.environ if environ is None else environ
    app_data = Path(
        local_app_data
        or variables.get("LOCALAPPDATA")
        or (Path.home() / "AppData" / "Local")
    ).expanduser()
    root = app_data / "PortScope"
    data_dir = root / "data"
    upload_dir = root / "uploads"
    log_dir = root / "logs"

    for directory in (data_dir, upload_dir, log_dir):
        directory.mkdir(parents=True, exist_ok=True)

    secret_path = root / "secret.key"
    try:
        descriptor = os.open(
            secret_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        secret_key = secret_path.read_text(encoding="ascii").strip()
        if not secret_key:
            raise RuntimeError(f"The local secret file is empty: {secret_path}")
    else:
        secret_key = secrets.token_urlsafe(48)
        with os.fdopen(descriptor, "w", encoding="ascii") as secret_file:
            secret_file.write(secret_key + "\n")

    # The launcher owns these paths so old shell variables cannot redirect
    # a normal start away from the user's persistent PortScope data.
    variables["SECRET_KEY"] = secret_key
    variables["PORTSCOPE_DATABASE_PATH"] = str(data_dir / "portscope.db")
    variables["PORTSCOPE_UPLOAD_FOLDER"] = str(upload_dir)
    variables["PORTSCOPE_LOG_DIR"] = str(log_dir)
    variables["FLASK_DEBUG"] = "0"
    variables.setdefault("PORTSCOPE_PORT", "5050")
    variables.setdefault("PORTSCOPE_OPEN_BROWSER", "1")

    return root


def _is_port_scope_running(url):
    """Return True only when the occupied local port serves the PortScope page."""
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            if response.status != 200:
                return False
            page = response.read(128 * 1024).decode("utf-8", errors="replace")
            return (
                'name="description" content="PortScope' in page
                or "<title>PortScope" in page
            )
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def _open_browser_when_ready(url, server_thread, timeout=20):
    """Open the local dashboard after the Flask server responds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and server_thread.is_alive():
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    webbrowser.open_new_tab(url)
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.25)


def main():
    project_root = Path(__file__).resolve().parent
    os.chdir(project_root)
    data_root = configure_local_environment()

    try:
        port = int(os.environ["PORTSCOPE_PORT"])
    except ValueError as exc:
        raise SystemExit("PortScope could not start: the configured port is invalid.") from exc

    if not 1 <= port <= 65535:
        raise SystemExit("PortScope could not start: the configured port must be between 1 and 65535.")

    url = f"http://127.0.0.1:{port}"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
    except OSError as exc:
        if _is_port_scope_running(url):
            print("PortScope is already running. Opening the existing dashboard.")
            webbrowser.open_new_tab(url)
            return
        raise SystemExit(
            f"Port {port} is already in use by another application. "
            "Close that application, then start PortScope again."
        ) from exc

    from app import create_app

    app = create_app()

    print(f"PortScope is ready: {url}")
    print(f"Your data is stored in: {data_root}")
    print("The browser will open automatically. Press Ctrl+C here to close PortScope.")

    if os.environ.get("PORTSCOPE_OPEN_BROWSER", "1").strip().lower() not in {
        "0", "false", "no", "off"
    }:
        browser_thread = threading.Thread(
            target=_open_browser_when_ready,
            args=(url, threading.current_thread()),
            daemon=True,
        )
        browser_thread.start()

    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nPortScope closed.")
