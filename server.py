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

# Import our auth modules
from auth.jwt_handler import JWTHandler
from middleware.auth import AuthMiddleware
from middleware.rate_limiter import RateLimiter
from middleware.cors import CORSMiddleware

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format='{"timestamp": "%(asctime)s", "level": "%(levelname)s", "message": "%(message)s"}',
    datefmt='%Y-%m-%dT%H:%M:%SZ'
)
logger = logging.getLogger(__name__)


class Gatekeeper:
    """
    Core API Gateway with routing, health checks, metrics, authentication, rate limiting, and CORS.
    Designed for compliance and enterprise deployments.
    """
    
    def __init__(self):
        self.routes = {}
        self.start_time = time.time()
        self.request_count = 0
        
        # Initialize JWT handler
        self.jwt_handler = JWTHandler(token_expiry=3600)  # 1 hour tokens
        self.auth_middleware = AuthMiddleware(self.jwt_handler)
        
        # Initialize rate limiter
        # Default: 100 req/min for anonymous, 1000 req/min for authenticated
        self.rate_limiter = RateLimiter(default_limit=100, window_seconds=60)
        
        # Set stricter limits for auth endpoints to prevent brute force
        self.rate_limiter.set_endpoint_limit('/auth/login', 10)  # 10 login attempts per minute
        
        # Initialize CORS
        self.cors_middleware = CORSMiddleware(
            allowed_origins=['*'],  # In production: specify exact origins
            allowed_methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
            allow_credentials=True
        )
        
        # Demo user database (replace with real database in production)
        self.users = {
            'admin': {
                'user_id': 1,
                'username': 'admin',
                'password': 'admin123',  # In production: use bcrypt hashed passwords
                'role': 'admin'
            },
            'demo': {
                'user_id': 2,
                'username': 'demo',
                'password': 'demo123',
                'role': 'user'
            }
        }
        
        self._register_routes()
        logger.info("Gatekeeper initialized with JWT authentication, rate limiting, and CORS")
    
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
        
        @self.route('/', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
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
                    .method.protected {{ background: #ef4444; }}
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
                    .auth-demo {{
                        background: #fef3c7;
                        padding: 12px;
                        border-radius: 6px;
                        margin: 20px 0;
                    }}
                    .rate-limit {{
                        background: #e0e7ff;
                        padding: 12px;
                        border-radius: 6px;
                        margin: 20px 0;
                    }}
                    .cors-info {{
                        background: #dbeafe;
                        padding: 12px;
                        border-radius: 6px;
                        margin: 20px 0;
                    }}
                </style>
            </head>
            <body>
                <h1>Gatekeeper</h1>
                <p><strong>Status:</strong> Running with JWT, Rate Limiting & CORS</p>
                <p>Your API security checkpoint for enterprise compliance.</p>
                
                <div class="cors-info">
                    <strong>CORS Enabled:</strong> Cross-origin requests allowed<br>
                    Credentials: Enabled<br>
                    Exposed Headers: Rate limit headers, version
                </div>
                
                <div class="rate-limit">
                    <strong>Rate Limits:</strong><br>
                    Anonymous: 100 requests/minute<br>
                    Authenticated: 1000 requests/minute<br>
                    Login endpoint: 10 attempts/minute
                </div>
                
                <div class="auth-demo">
                    <strong>Demo Credentials:</strong><br>
                    Username: <code>admin</code> / Password: <code>admin123</code><br>
                    Username: <code>demo</code> / Password: <code>demo123</code>
                </div>
                
                <h2>Authentication Endpoints</h2>
                
                <div class="endpoint">
                    <span class="method post">POST</span>
                    <code>/auth/login</code>
                    <p>Login and receive JWT token (Limited: 10/min)</p>
                </div>
                
                <div class="endpoint">
                    <span class="method post">POST</span>
                    <code>/auth/refresh</code>
                    <p>Refresh an existing token</p>
                </div>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/auth/verify</code>
                    <p>Verify token validity</p>
                </div>
                
                <h2>Public Endpoints</h2>
                
                <div class="endpoint">
                    <span class="method">GET</span>
                    <code>/health</code>
                    <p>Health check endpoint</p>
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
                
                <h2>Protected Endpoints (Require Authentication)</h2>
                
                <div class="endpoint">
                    <span class="method protected">GET</span>
                    <code>/api/routes</code>
                    <p>List all registered routes</p>
                </div>
                
                <div class="endpoint">
                    <span class="method protected">GET</span>
                    <code>/api/status</code>
                    <p>Server status and statistics</p>
                </div>
                
                <div class="endpoint">
                    <span class="method post protected">POST</span>
                    <code>/api/echo</code>
                    <p>Echo endpoint for testing</p>
                </div>
                
                <div class="endpoint">
                    <span class="method protected">GET</span>
                    <code>/api/profile</code>
                    <p>Get authenticated user profile</p>
                </div>
                
                <div class="status">
                    <strong>Service is operational</strong><br>
                    Uptime: {self._get_uptime()}<br>
                    Requests served: {self.request_count}
                </div>
                
                <hr>
                <p style="color: #64748b; font-size: 14px;">
                    Gatekeeper v0.2.0 | 
                    <a href="https://github.com/kennethkabogo/gatekeeper">Documentation</a>
                </p>
            </body>
            </html>
            """
            return self.html_response(html)
        
        # ===== Authentication Endpoints =====
        
        @self.route('/auth/login', ['POST', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        def login(environ):
            """Login endpoint - returns JWT token (RATE LIMITED: 10/min)"""
            body = self._get_request_body(environ)
            
            if not body or 'username' not in body or 'password' not in body:
                return self.json_response({
                    'error': 'Missing credentials',
                    'message': 'Provide username and password'
                }, '400 Bad Request')
            
            username = body['username']
            password = body['password']
            
            # Validate credentials
            user = self.users.get(username)
            if not user or user['password'] != password:
                logger.warning(f'{{"event": "login_failed", "username": "{username}"}}')
                return self.json_response({
                    'error': 'Invalid credentials'
                }, '401 Unauthorized')
            
            # Generate token
            token = self.jwt_handler.generate_token(
                user_id=user['user_id'],
                username=user['username'],
                additional_claims={'role': user['role']}
            )
            
            logger.info(f'{{"event": "login_success", "username": "{username}"}}')
            
            return self.json_response({
                'token': token,
                'token_type': 'Bearer',
                'expires_in': self.jwt_handler.token_expiry,
                'user': {
                    'user_id': user['user_id'],
                    'username': user['username'],
                    'role': user['role']
                }
            })
        
        @self.route('/auth/refresh', ['POST', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        def refresh(environ):
            """Refresh token endpoint"""
            token = self.auth_middleware.extract_token(environ)
            
            if not token:
                return self.json_response({
                    'error': 'Missing token'
                }, '400 Bad Request')
            
            try:
                new_token = self.jwt_handler.refresh_token(token)
                return self.json_response({
                    'token': new_token,
                    'token_type': 'Bearer',
                    'expires_in': self.jwt_handler.token_expiry
                })
            except Exception as e:
                return self.json_response({
                    'error': 'Token refresh failed',
                    'message': str(e)
                }, '401 Unauthorized')
        
        @self.route('/auth/verify', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        def verify(environ):
            """Verify token validity"""
            token = self.auth_middleware.extract_token(environ)
            
            if not token:
                return self.json_response({
                    'valid': False,
                    'error': 'Missing token'
                }, '400 Bad Request')
            
            try:
                payload = self.jwt_handler.validate_token(token)
                return self.json_response({
                    'valid': True,
                    'payload': payload
                })
            except Exception as e:
                return self.json_response({
                    'valid': False,
                    'error': str(e)
                })
        
        # ===== Public Endpoints =====
        
        @self.route('/health', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        def health(environ):
            """Health check endpoint (NO rate limit for monitoring)"""
            return self.json_response({
                'status': 'healthy',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        @self.route('/ready', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        def ready(environ):
            """Readiness probe (NO rate limit for orchestration)"""
            return self.json_response({
                'status': 'ready',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        @self.route('/metrics', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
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
gatekeeper_info{{version="0.2.0"}} 1
"""
            return {
                'status': '200 OK',
                'headers': [('Content-Type', 'text/plain; version=0.0.4')],
                'body': metrics_text
            }
        
        # ===== Protected Endpoints =====
        
        @self.route('/api/routes', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        @self.auth_middleware.require_auth
        def list_routes(environ):
            """List all registered routes (PROTECTED)"""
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
        
        @self.route('/api/status', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        @self.auth_middleware.require_auth
        def status(environ):
            """Server status and statistics (PROTECTED)"""
            user = environ.get('gatekeeper.user', {})
            return self.json_response({
                'service': 'gatekeeper',
                'version': '0.2.0',
                'status': 'operational',
                'features': ['jwt', 'rate-limiting', 'cors'],
                'uptime_seconds': int(time.time() - self.start_time),
                'uptime_human': self._get_uptime(),
                'requests_served': self.request_count,
                'authenticated_as': user.get('username'),
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        @self.route('/api/echo', ['POST', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        @self.auth_middleware.require_auth
        def echo(environ):
            """Echo endpoint for testing (PROTECTED)"""
            body = self._get_request_body(environ)
            user = environ.get('gatekeeper.user', {})
            
            return self.json_response({
                'echo': body,
                'received_at': datetime.utcnow().isoformat() + 'Z',
                'authenticated_as': user.get('username'),
                'client_ip': environ.get('REMOTE_ADDR'),
                'user_agent': environ.get('HTTP_USER_AGENT')
            })
        
        @self.route('/api/profile', ['GET', 'OPTIONS'])
        @self.cors_middleware.enable
        @self.rate_limiter.limit
        @self.auth_middleware.require_auth
        def profile(environ):
            """Get authenticated user profile (PROTECTED)"""
            user = environ.get('gatekeeper.user', {})
            return self.json_response({
                'user_id': user.get('user_id'),
                'username': user.get('username'),
                'role': user.get('role'),
                'token_issued_at': user.get('iat'),
                'token_expires_at': user.get('exp')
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
                ('X-Gatekeeper-Version', '0.2.0')
            ],
            'body': json.dumps(data, indent=2)
        }
    
    def html_response(self, html, status='200 OK'):
        """Create HTML response"""
        return {
            'status': status,
            'headers': [
                ('Content-Type', 'text/html; charset=utf-8'),
                ('X-Gatekeeper-Version', '0.2.0')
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
    
    app = Gatekeeper()
    
    logger.info(f'{{"event": "server_starting", "host": "{host}", "port": {port}}}')
    print(f"Gatekeeper starting on http://{host}:{port}")
    print(f"Health check: http://{host}:{port}/health")
    print(f"Metrics: http://{host}:{port}/metrics")
    print(f"Features: JWT Auth, Rate Limiting, CORS")
    print(f"Press Ctrl+C to stop")
    
    with make_server(host, port, app) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            logger.info('{"event": "server_stopping"}')
            print("\nServer stopped gracefully")


if __name__ == '__main__':
    main()
