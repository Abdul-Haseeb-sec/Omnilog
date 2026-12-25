#!/bin/bash
# run_prod.sh - Start the OmniLog API Server using Gunicorn for production

# Load API_PORT from .env if present, otherwise default to 5000
if [ -f .env ]; then
  export $(cat .env | grep -v '^#' | xargs)
fi

# Never let the network in without a key. docker-compose.yml passes OMNILOG_BIND on.
case "${OMNILOG_BIND:-127.0.0.1}" in
  127.*|localhost|::1) ;;
  *) if [ -z "$API_KEY" ]; then
       echo "Refusing to start: OMNILOG_BIND opens OmniLog to the network, but API_KEY is empty. Set API_KEY in .env." >&2
       exit 1
     fi ;;
esac

# Use PORT if provided by the platform (like Render), otherwise check API_PORT, then fallback to 5000
SERVER_PORT=${PORT:-${API_PORT:-5000}}
WORKERS=${GUNICORN_WORKERS:-4}

# Gunicorn kills a worker that is busy for longer than this. It must outlast reading a
# large capture plus the analysis itself (up to 900 seconds for the biggest files, or
# SUBPROCESS_TIMEOUT if that is higher), or uploads die half way.
ANALYSIS=${SUBPROCESS_TIMEOUT:-120}
[ "$ANALYSIS" -lt 900 ] && ANALYSIS=900
TIMEOUT=${GUNICORN_TIMEOUT:-$(( ANALYSIS + 180 ))}

echo "Starting OmniLog API Server (Production) on 0.0.0.0:$SERVER_PORT with $WORKERS workers..."
export OMNILOG_PROD=1
exec gunicorn --workers $WORKERS --timeout $TIMEOUT --bind 0.0.0.0:$SERVER_PORT api_server:app
