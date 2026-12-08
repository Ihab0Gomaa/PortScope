"""Start PortScope locally with persistent per-user data and an optional browser tab."""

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

    # This launcher deliberately owns the local data paths so temporary
    # PowerShell settings cannot accidentally redirect a normal app launch.
    variables["SECRET_KEY"] = secret_key
    variables["PORTSCOPE_DATABASE_PATH"] = str(data_dir / "portscope.db")
    variables["PORTSCOPE_UPLOAD_FOLDER"] = str(upload_dir)
    variables["PORTSCOPE_LOG_DIR"] = str(log_dir)
    variables["FLASK_DEBUG"] = "0"
    variables.setdefault("PORTSCOPE_PORT", "5050")
    variables.setdefault("PORTSCOPE_OPEN_BROWSER", "1")

    return root


def _open_browser_when_ready(url, server_thread, timeout=20):
    """Open the local dashboard only after the Flask server responds."""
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
        raise SystemExit("PORTSCOPE_PORT must be a valid TCP port number.") from exc

    if not 1 <= port <= 65535:
        raise SystemExit("PORTSCOPE_PORT must be between 1 and 65535.")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
    except OSError as exc:
        raise SystemExit(
            f"Port {port} is already in use. Stop the other PortScope server "
            "or set PORTSCOPE_PORT to another available local port."
        ) from exc

    from app import create_app

    app = create_app()
    url = f"http://127.0.0.1:{port}"

    print(f"PortScope data folder: {data_root}")
    print(f"PortScope dashboard: {url}")
    print("This server is local to this computer. Press Ctrl+C to stop it.")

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
        print("\nPortScope stopped.")
