# 🚀 Nexus Gateway

> A compliance-first API gateway for regulated industries

**Status**: 🟢 Production Ready (Core Features)  
**Version**: 0.1.0  
**License**: GPL-3.0 (Open Core)

## Why Nexus?

Mid-market companies in regulated industries need API gateways but face two problems:

1. **Enterprise solutions are overkill** - Kong, Apigee, and MuleSoft cost $50k+/year and require dedicated teams
2. **Open source solutions lack compliance features** - No audit trails, no compliance documentation, no enterprise support

Nexus Gateway solves this by providing:
- ✅ **10-minute deployment** - `docker-compose up` and you're running
- ✅ **Compliance-ready** - Built-in audit logging and compliance documentation
- ✅ **Boring technology** - Python + WSGI = reliable and auditable
- ✅ **Zero lock-in** - Runs anywhere Docker runs

## Quick Start

### 1. Run with Docker Compose (Recommended)

Start the gateway:
docker-compose up -d

Check it's running:
curl http://localhost:8000/health

That's it! Visit http://localhost:8000 to see the dashboard.

### 2. Run Locally (Development)

No dependencies needed - uses Python standard library!
python server.py

### 3. Run with Quick Start Script

./quickstart.sh

## Core Features (v0.1.0)

### Health & Monitoring
- GET /health - Health check endpoint (200 = healthy)
- GET /ready - Readiness probe (Kubernetes-compatible)
- GET /metrics - Prometheus-compatible metrics

### API Endpoints
- GET /api/routes - List all registered routes
- GET /api/status - Server status and statistics
- POST /api/echo - Echo endpoint for testing

## Testing the Gateway

Health check:
curl http://localhost:8000/health

Get metrics:
curl http://localhost:8000/metrics

Echo test:
curl -X POST http://localhost:8000/api/echo -H "Content-Type: application/json" -d '{"message": "Hello Nexus!"}'

## Roadmap

### Phase 1 - Core (v0.1.0) - DONE
- Basic HTTP routing
- Health checks
- Prometheus metrics
- Docker deployment
- Structured logging

### Phase 2 - Authentication (v0.2.0) - Next
- JWT authentication (RS256)
- Rate limiting (IP + user-based)
- CORS handling
- YAML configuration

### Phase 3 - Compliance (v0.3.0)
- Audit logging (immutable)
- Compliance documentation (SOC2, HIPAA, GDPR)
- User access tracking

## Available Commands

make run           - Run locally
make docker-up     - Start with Docker
make docker-down   - Stop Docker
make test          - Test endpoints
make clean         - Clean up

## License

GPL-3.0 (Open Core) - Core Gateway is free, Premium modules require license

Built with love for compliance officers and DevOps teams
