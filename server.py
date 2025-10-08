#!/usr/bin/env python3
"""
Gatekeeper - Core Server
Your API security checkpoint for enterprise compliance
"""

import json
import time
import logging
from datetime import datetime
from wsgiref.simple_server import make_server
from urllib.parse import parse_qs

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format='{"timestamp": "%(asctime)s", "level": "%(levelname)s", "message": "%(message)s"}',
    datefmt='%Y-%m-%dT%H:%M:%SZ'
)
logger = logging.getLogger(__name__)


class GatekeeperGateway:
    """
    Core API Gateway with routing, health checks, and metrics.
    Designed for compliance and enterprise deployments.
    """
    
    def __init__(self):
        self.routes = {}
        self.start_time = time.time()
        self.request_count = 0
        self._register_routes()
        logger.info("Gatekeeper initialized")
    
    def route(self, path, methods=None):
        """Decorator to register routes"""
        if methods is None:
            methods = ['GET']
        
        def decorator(func):
            for method in methods:
                key = f"{method}:{path}"
                self.routes[key] = func
            return func
        return decorator
    
    def _register_routes(self):
        """Register all core routes"""
        
        @self.route('/', ['GET'])
        def home(environ):
            """Landing page with API documentation"""
            html = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>Gatekeeper</title>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <style>
                    body {{
                        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                        max-width: 800px;
                        margin: 40px auto;
                        padding: 0 20px;
                        line-height: 1.6;
                        color: #333;
                    }}
                    h1 {{ color: #2563eb; }}
                    .endpoint {{
                        background: #f8fafc;
                        padding: 12px;
                        margin: 8px 0;
                        border-radius: 6px;
                        border-left: 3px solid #2563eb;
                    }}
                    .method {{
                        display: inline-block;
                        padding: 2px 8px;
                        background: #10b981;
                        color: white;
                        border-radius: 3px;
                        font-size: 12px;
                        font-weight: bold;
                        margin-right: 8px;
                    }}
                    .method.post {{ background: #f59e0b; }}
                    code {{
                        background: #e5e7eb;
                        padding: 2px 6px;
                        border-radius: 3px;
                        font-size: 14px;
                    }}
                    .status {{
                        margin-top: 20px;
                        padding: 12px;
                        background: #dcfce7;
                        border-radius: 6px;
                    }}
                </style>
            </head>
            <body>
                <h1>🚀 Gatekeeper</h1>
                <p><strong>Status:</strong> Running</p>
                <p>Your API security checkpoint for enterprise compliance.</p>
                
                <h2>Available Endpoints</h2>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/health</code>
                    <p>Health check endpoint (returns 200 if service is healthy)</p>
                </div>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/ready</code>
                    <p>Readiness check (Kubernetes-compatible)</p>
                </div>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/metrics</code>
                    <p>Prometheus-compatible metrics</p>
                </div>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/api/routes</code>
                    <p>List all registered routes</p>
                </div>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/api/status</code>
                    <p>Server status and statistics</p>
                </div>
                
                <div class="endpoint">
                    <span class="method post">POST</span>
                    <code>/api/echo</code>
                    <p>Echo endpoint for testing (returns your JSON payload)</p>
                </div>
                
                <div class="status">
                    <strong>✅ Service is operational</strong><br>
                    Uptime: {self._get_uptime()}<br>
                    Requests served: {self.request_count}
                </div>
                
                <hr>
                <p style="color: #64748b; font-size: 14px;">
                    Gatekeeper v0.1.0 | 
                    <a href="https://github.com/yourusername/nexus-gateway">Documentation</a>
                </p>
            </body>
            </html>
            """
            return self.html_response(html)
        
        @self.route('/health', ['GET'])
        def health(environ):
            """Health check endpoint"""
            return self.json_response({
                'status': 'healthy',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        @self.route('/ready', ['GET'])
        def ready(environ):
            """Readiness probe (Kubernetes compatible)"""
            return self.json_response({
                'status': 'ready',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        @self.route('/metrics', ['GET'])
        def metrics(environ):
            """Prometheus-compatible metrics"""
            uptime = time.time() - self.start_time
            metrics_text = f"""# HELP gatekeeper_uptime_seconds Server uptime in seconds
# TYPE gatekeeper_uptime_seconds gauge
gatekeeper_uptime_seconds {uptime:.2f}

# HELP gatekeeper_requests_total Total number of requests
# TYPE gatekeeper_requests_total counter
gatekeeper_requests_total {self.request_count}

# HELP gatekeeper_info Server information
# TYPE gatekeeper_info gauge
gatekeeper_info{{version="0.1.0"}} 1
"""
            return {
                'status': '200 OK',
                'headers': [('Content-Type', 'text/plain; version=0.0.4')],
                'body': metrics_text
            }
        
        @self.route('/api/routes', ['GET'])
        def list_routes(environ):
            """List all registered routes"""
            routes = {}
            for key in self.routes.keys():
                method, path = key.split(':', 1)
                if path not in routes:
                    routes[path] = []
                routes[path].append(method)
            
            route_list = [
                {'path': path, 'methods': methods}
                for path, methods in sorted(routes.items())
            ]
            
            return self.json_response({
                'routes': route_list,
                'total': len(route_list)
            })
        
        @self.route('/api/status', ['GET'])
        def status(environ):
            """Server status and statistics"""
            return self.json_response({
                'service': 'nexus-gateway',
                'version': '0.1.0',
                'status': 'operational',
                'uptime_seconds': int(time.time() - self.start_time),
                'uptime_human': self._get_uptime(),
                'requests_served': self.request_count,
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        @self.route('/api/echo', ['POST'])
        def echo(environ):
            """Echo endpoint for testing"""
            body = self._get_request_body(environ)
            return self.json_response({
                'echo': body,
                'received_at': datetime.utcnow().isoformat() + 'Z',
                'client_ip': environ.get('REMOTE_ADDR'),
                'user_agent': environ.get('HTTP_USER_AGENT')
            })
    
    def _get_request_body(self, environ):
        """Parse request body"""
        try:
            content_length = int(environ.get('CONTENT_LENGTH', 0))
        except ValueError:
            content_length = 0
        
        if content_length > 0:
            body = environ['wsgi.input'].read(content_length)
            try:
                return json.loads(body.decode('utf-8'))
            except json.JSONDecodeError:
                return body.decode('utf-8')
        return None
    
    def _get_uptime(self):
        """Get human-readable uptime"""
        uptime = int(time.time() - self.start_time)
        days = uptime // 86400
        hours = (uptime % 86400) // 3600
        minutes = (uptime % 3600) // 60
        seconds = uptime % 60
        
        parts = []
        if days > 0:
            parts.append(f"{days}d")
        if hours > 0:
            parts.append(f"{hours}h")
        if minutes > 0:
            parts.append(f"{minutes}m")
        if seconds > 0 or not parts:
            parts.append(f"{seconds}s")
        
        return " ".join(parts)
    
    def json_response(self, data, status='200 OK'):
        """Create JSON response"""
        return {
            'status': status,
            'headers': [
                ('Content-Type', 'application/json'),
                ('X-Gatekeeper-Version', '0.1.0')
            ],
            'body': json.dumps(data, indent=2)
        }
    
    def html_response(self, html, status='200 OK'):
        """Create HTML response"""
        return {
            'status': status,
            'headers': [
                ('Content-Type', 'text/html; charset=utf-8'),
                ('X-Gatekeeper-Version', '0.1.0')
            ],
            'body': html
        }
    
    def error_response(self, message, status='404 Not Found'):
        """Create error response"""
        return self.json_response({
            'error': message,
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }, status)
    
    def __call__(self, environ, start_response):
        """WSGI application entry point"""
        self.request_count += 1
        
        method = environ['REQUEST_METHOD']
        path = environ['PATH_INFO']
        
        # Log request
        logger.info(
            f'{{"method": "{method}", "path": "{path}", '
            f'"client": "{environ.get("REMOTE_ADDR")}", '
            f'"user_agent": "{environ.get("HTTP_USER_AGENT", "unknown")}"}}'
        )
        
        # Find route
        route_key = f"{method}:{path}"
        handler = self.routes.get(route_key)
        
        if handler:
            try:
                response = handler(environ)
            except Exception as e:
                logger.error(f'{{"error": "{str(e)}", "path": "{path}"}}')
                response = self.error_response(
                    'Internal server error',
                    '500 Internal Server Error'
                )
        else:
            response = self.error_response(
                f'Route {method} {path} not found',
                '404 Not Found'
            )
        
        # Send response
        start_response(response['status'], response['headers'])
        return [response['body'].encode('utf-8')]


def main():
    """Start the gateway"""
    import os
    
    port = int(os.getenv('PORT', 8000))
    host = os.getenv('HOST', '0.0.0.0')
    
    app = GatekeeperGateway()
    
    logger.info(f'{{"event": "server_starting", "host": "{host}", "port": {port}}}')
    print(f"🚀 Gatekeeper starting on http://{host}:{port}")
    print(f"📊 Health check: http://{host}:{port}/health")
    print(f"📈 Metrics: http://{host}:{port}/metrics")
    print(f"📝 Press Ctrl+C to stop")
    
    with make_server(host, port, app) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            logger.info('{"event": "server_stopping"}')
            print("\n👋 Server stopped gracefully")


if __name__ == '__main__':
    main()
