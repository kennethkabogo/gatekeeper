.PHONY: help run docker-build docker-run docker-up docker-down clean test

help: ## Show this help message
	@echo "Nexus Gateway - Available Commands"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

run: ## Run the gateway locally
	@echo "🚀 Starting Nexus Gateway..."
	python server.py

docker-build: ## Build Docker image
	@echo "🔨 Building Docker image..."
	docker build -t nexus-gateway:latest .

docker-run: docker-build ## Build and run Docker container
	@echo "🚀 Running Docker container..."
	docker run -p 8000:8000 --name nexus-gateway nexus-gateway:latest

docker-up: ## Start with docker-compose
	@echo "🚀 Starting with Docker Compose..."
	docker-compose up -d
	@echo "✅ Gateway running at http://localhost:8000"

docker-down: ## Stop docker-compose
	@echo "🛑 Stopping containers..."
	docker-compose down

docker-logs: ## Show docker-compose logs
	docker-compose logs -f

test: ## Test the gateway
	@echo "🧪 Testing health endpoint..."
	@curl -s http://localhost:8000/health | python -m json.tool
	@echo ""
	@echo "🧪 Testing metrics endpoint..."
	@curl -s http://localhost:8000/metrics
	@echo ""
	@echo "🧪 Testing status endpoint..."
	@curl -s http://localhost:8000/api/status | python -m json.tool

clean: ## Clean up containers and images
	@echo "🧹 Cleaning up..."
	docker-compose down -v
	docker rmi nexus-gateway:latest 2>/dev/null || true
	rm -rf __pycache__
	@echo "✅ Cleaned up"

dev: ## Run in development mode with auto-reload
	@echo "🔧 Development mode (no auto-reload yet)"
	python server.py
