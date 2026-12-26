"""Keep test runs away from the real history and .env: must be set before api_server is imported."""
import atexit
import os
import shutil
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [_ROOT, os.path.join(_ROOT, "validation")]  # so each test file also runs on its own

_DATA = tempfile.mkdtemp(prefix="omnilog-tests-")
os.environ["OMNILOG_DATA_DIR"] = _DATA
# A key in the developer's .env would turn every request in the tests into a 401.
os.environ["API_KEY"] = ""
os.environ["REPUTATION_LOOKUPS"] = "0"  # no test may depend on, or send anything to, an online service
atexit.register(shutil.rmtree, _DATA, ignore_errors=True)
