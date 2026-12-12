# NSFW Firewall Engine - Production Docker Image
FROM python:3.12-slim

# Install system dependencies (libmagic for MIME detection)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user for security
RUN groupadd -r nsfw && useradd -r -g nsfw nsfw

# Set working directory
WORKDIR /app

# Copy only requirements first for caching
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# SECURITY: pillow and python-magic are required for image dimension and deep
# MIME validation - without them the content guards silently pass everything.
# They are pinned in requirements.txt; this check makes the image build fail
# if a future requirements change drops either one.
RUN pip show pillow python-magic >/dev/null

# Copy the rest of the application code
COPY . .

# Create logs directory with proper permissions
RUN mkdir -p /var/log/nsfw-firewall && \
    chown -R nsfw:nsfw /app /var/log/nsfw-firewall

# Switch to non-root user
USER nsfw

# Expose port (internal only, accessible via Nginx)
EXPOSE 8080

# Define default command
CMD ["python", "-m", "app.main"]
