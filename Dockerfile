FROM python:3.11-slim

RUN useradd -m -u 1000 user

WORKDIR /app

# Install dependencies first for better caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Ensure run_prod.sh is executable
RUN chmod +x run_prod.sh

# Create persistent storage files/directories and set ownership
RUN mkdir -p reports data && chown -R user:user /app

USER user

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s CMD ["python", "-c", "import os,urllib.request as u; u.urlopen('http://127.0.0.1:'+os.getenv('PORT', os.getenv('API_PORT', '5000'))+'/health', timeout=4)"]

# Run the production script using Gunicorn
CMD ["./run_prod.sh"]
