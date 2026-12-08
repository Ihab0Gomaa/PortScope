import os
from dotenv import load_dotenv

# Base directory (this file is in app/)
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Project root (the repository root)
PROJECT_ROOT = os.path.abspath(os.path.join(BASE_DIR, ".."))

# Load the project .env file explicitly so startup works from any working directory.
# Environment variables already supplied by the process take precedence.
load_dotenv(dotenv_path=os.path.join(PROJECT_ROOT, ".env"))

def _configured_path(variable_name, default_path):
    """Resolve an optional absolute path from the environment."""
    configured_value = os.environ.get(variable_name, "").strip()
    if not configured_value:
        return default_path
    return os.path.abspath(os.path.expanduser(configured_value))


# Database, uploads, and logs can be redirected for isolated deployments and tests.
DB_PATH = _configured_path("PORTSCOPE_DATABASE_PATH", os.path.join(PROJECT_ROOT, "nmap_results.db"))
UPLOAD_FOLDER = _configured_path("PORTSCOPE_UPLOAD_FOLDER", os.path.join(PROJECT_ROOT, "scans", "imports"))
LOG_DIR = _configured_path("PORTSCOPE_LOG_DIR", os.path.join(PROJECT_ROOT, "logs"))
LOG_FILE = os.path.join(LOG_DIR, "nmap_dashboard.log")
EXPORT_LOG_FILE = os.path.join(LOG_DIR, "export_log")
STDERR_LOG_FILE = os.path.join(LOG_DIR, "dashboard.err")

# Flask security
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY environment variable is not set!")
