"""Keep test runs away from the real history and .env: must be set before api_server is imported."""
import atexit
import os
import shutil
import tempfile

_DATA = tempfile.mkdtemp(prefix="omnilog-tests-")
os.environ["OMNILOG_DATA_DIR"] = _DATA
# A key in the developer's .env would turn every request in the tests into a 401.
os.environ["API_KEY"] = ""
atexit.register(shutil.rmtree, _DATA, ignore_errors=True)
