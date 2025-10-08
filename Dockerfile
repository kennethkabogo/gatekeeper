FROM python:3.11-slim

# Set labels for metadata
LABEL maintainer="you@example.com"
LABEL version="0.1.0"
LABEL description="Nexus Gateway - Compliance-first API gateway"

# Create non-root user for security
RUN useradd -m -u 1000 nexus && \
    mkdir -p /app && \
    chown -R nexus:nexus /app

# Set working directory
WORKDIR /app

# Copy application code
COPY --chown=nexus:nexus server.py .

# Switch to non-root user
USER nexus

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

# Run the application
CMD ["python", "server.py"]
