"""Runs the OmniLog server on Vercel as a public demo that saves nothing. See docs/DEPLOYMENT.md."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# The analysis runs as a separate process, which has to find the same packages.
os.environ["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
os.environ.setdefault("PUBLIC_DEMO", "1")
os.environ.setdefault("OMNILOG_DATA_DIR", "/tmp/omnilog")  # the only folder Vercel lets a function write to
os.environ.setdefault("MAX_UPLOAD_MB", "4")  # Vercel rejects requests over 4.5 MB
os.environ.setdefault("REPUTATION_LOOKUPS", "0")
os.environ.setdefault("TRUST_PROXY_HEADERS", "1")  # Vercel sets X-Forwarded-For itself

from api_server import app as server  # noqa: E402


def app(environ, start_response):
    """The dashboard calls /api/upload, the server knows /upload."""
    path = environ.get("PATH_INFO", "")
    if path.startswith("/api/"):
        environ["PATH_INFO"] = path[4:]
    return server(environ, start_response)
