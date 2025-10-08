#!/bin/bash
# Nexus Gateway - Quick Start Script
# Run this to get started in 30 seconds

set -e

echo "🚀 Nexus Gateway - Quick Start"
echo "================================"
echo ""

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker first:"
    echo "   https://docs.docker.com/get-docker/"
    exit 1
fi

# Check if docker-compose is installed
if ! command -v docker-compose &> /dev/null; then
    echo "❌ docker-compose is not installed. Please install it first:"
    echo "   https://docs.docker.com/compose/install/"
    exit 1
fi

echo "✅ Docker is installed"
echo "✅ docker-compose is installed"
echo ""

# Start the gateway
echo "🔨 Building and starting Nexus Gateway..."
docker-compose up -d --build

echo ""
echo "⏳ Waiting for gateway to be ready..."
sleep 3

# Test health endpoint
if curl -s http://localhost:8000/health > /dev/null; then
    echo "✅ Gateway is healthy!"
else
    echo "⚠️  Gateway might still be starting up..."
fi

echo ""
echo "================================"
echo "🎉 Nexus Gateway is running!"
echo "================================"
echo ""
echo "📍 Dashboard:  http://localhost:8000"
echo "💚 Health:     http://localhost:8000/health"
echo "📊 Metrics:    http://localhost:8000/metrics"
echo "📋 API Status: http://localhost:8000/api/status"
echo ""
echo "Try it out:"
echo "  curl http://localhost:8000/health"
echo ""
echo "To stop:"
echo "  docker-compose down"
echo ""
echo "To view logs:"
echo "  docker-compose logs -f"
echo ""
