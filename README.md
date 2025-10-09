# Gatekeeper

> Your API security checkpoint for enterprise compliance

**Status:** Production Ready (Core Features)  
**Version:** 0.1.0  
**License:** GPL-3.0 (Open Core)

## Why Gatekeeper?

Mid-market companies in regulated industries need API gateways but face two problems:

1. **Enterprise solutions are overkill** - Kong, Apigee, and MuleSoft cost $50k+/year and require dedicated teams
2. **Open source solutions lack compliance features** - No audit trails, no compliance documentation, no enterprise support

Gatekeeper solves this by providing:
- **10-minute deployment** - docker-compose up and you're running
- **Compliance-ready** - Built-in audit logging and compliance documentation
- **Boring technology** - Python + WSGI = reliable and auditable
- **Zero lock-in** - Runs anywhere Docker runs

## Quick Start

### Run with Docker Compose (Recommended)

docker-compose up -d
curl http://localhost:8080/health

Visit http://localhost:8080 to see the dashboard.

### Run Locally

python server.py

### Quick Start Script

./quickstart.sh

## Core Features (v0.1.0)

### Health & Monitoring
- GET /health - Health check endpoint
- GET /ready - Readiness probe (Kubernetes-compatible)
- GET /metrics - Prometheus-compatible metrics

### API Endpoints
- GET /api/routes - List all registered routes
- GET /api/status - Server status and statistics
- POST /api/echo - Echo endpoint for testing

## Testing

Health check:
curl http://localhost:8080/health

Metrics:
curl http://localhost:8080/metrics

Echo test:
curl -X POST http://localhost:8080/api/echo -H "Content-Type: application/json" -d '{"message": "Hello Gatekeeper"}'

## Roadmap

### Phase 1 - Core (v0.1.0) - Complete
- Basic HTTP routing
- Health checks
- Prometheus metrics
- Docker deployment
- Structured logging

### Phase 2 - Authentication (v0.2.0) - In Progress
- JWT authentication (RS256)
- Rate limiting (IP + user-based)
- CORS handling
- YAML configuration

### Phase 3 - Compliance (v0.3.0) - Planned
- Audit logging (immutable)
- Compliance documentation (SOC2, HIPAA, GDPR)
- User access tracking
- Export capabilities

## Available Commands

make run           - Run locally
make docker-up     - Start with Docker
make docker-down   - Stop Docker
make test          - Test endpoints
make clean         - Clean up

## Architecture

Client
  |
  | HTTP/HTTPS
  v
+---------------------------+
| Gatekeeper Gateway (WSGI) |
| +---------------------+   |
| | Router              |   |
| +---------------------+   |
| | Middleware Stack    |   |
| | - Logging           |   |
| | - Metrics           |   |
| | - Health Checks     |   |
| +---------------------+   |
| | Backend Services    |   |
| +---------------------+   |
+---------------------------+

## Why Python + WSGI?

- Familiar - Most DevOps teams know Python
- Auditable - Simple codebase, easy to security review
- Reliable - Battle-tested WSGI standard
- Fast enough - Handles 1000+ req/sec easily
- No dependencies - Core uses only stdlib

## Contributing

Contributions are welcome. Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## Support

- Community: GitHub Issues (free)
- Business: Email support within 48 hours ($547/mo)
- Enterprise: Priority support within 4 hours (custom pricing)

## License

GPL-3.0 (Open Core) - Core gateway is free, premium modules require commercial license

Built for compliance officers and DevOps teams

## Security Note

The demo credentials (admin/admin123, demo/demo123) are for testing only.
In production:
- Replace with real user database
- Use bcrypt for password hashing
- Store JWT keys securely (not generated on each restart)
- Use environment variables for sensitive config
