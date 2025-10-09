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

# Import our modules
from auth.jwt_handler import JWTHandler
from middleware.auth import AuthMiddleware
from middleware.rate_limiter import RateLimiter
from middleware.cors import CORSMiddleware
from middleware.request_id import RequestIDMiddleware
from middleware.audit_logger import AuditLogger
from config.config_loader import ConfigLoader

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
    
    def __init__(self, config_path='config.yaml'):
        self.routes = {}
        self.start_time = time.time()
        self.request_count = 0
        
        # Load configuration
        self.config = ConfigLoader(config_path)
        is_valid, errors = self.config.validate()
        if not is_valid:
            for error in errors:
                logger.error(f"Configuration error: {error}")
            raise ValueError("Invalid configuration")
        
        logger.info("Configuration loaded successfully")
        
        # Initialize JWT handler
        jwt_expiry = self.config.get('jwt', 'token_expiry', default=3600)
        self.jwt_handler = JWTHandler(token_expiry=jwt_expiry)
        self.auth_middleware = AuthMiddleware(self.jwt_handler)
        
        # Initialize rate limiter
        if self.config.get('rate_limiting', 'enabled', default=True):
            default_limit = self.config.get('rate_limiting', 'default_limit', default=100)
            window_seconds = self.config.get('rate_limiting', 'window_seconds', default=60)
            self.rate_limiter = RateLimiter(
                default_limit=default_limit,
                window_seconds=window_seconds
            )
            
            # Set authenticated user limit
            self.rate_limiter.user_limit = self.config.get(
                'rate_limiting', 'authenticated_limit', default=1000
            )
            
            # Set per-endpoint limits
            endpoint_limits = self.config.get('rate_limiting', 'endpoint_limits', default={})
            for endpoint, limit in endpoint_limits.items():
                self.rate_limiter.set_endpoint_limit(endpoint, limit)
            
            logger.info(f"Rate limiting enabled: {default_limit}/min (default), "
                       f"{self.rate_limiter.user_limit}/min (authenticated)")
        else:
            self.rate_limiter = None
            logger.info("Rate limiting disabled")
        
        # Initialize CORS
        if self.config.get('cors', 'enabled', default=True):
            self.cors_middleware = CORSMiddleware(
                allowed_origins=self.config.get('cors', 'allowed_origins', default=['*']),
                allowed_methods=self.config.get('cors', 'allowed_methods', 
                    default=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS']),
                allowed_headers=self.config.get('cors', 'allowed_headers',
                    default=['Content-Type', 'Authorization', 'X-Requested-With']),
                allow_credentials=self.config.get('cors', 'allow_credentials', default=True),
                max_age=self.config.get('cors', 'max_age', default=86400)
            )
            logger.info("CORS enabled")
        else:
            self.cors_middleware = None
            logger.info("CORS disabled")
        
        # Initialize Request ID tracking
        self.request_id_middleware = RequestIDMiddleware()
        logger.info("Request ID tracking enabled")
        
        # Initialize Audit Logger
        self.audit_logger = AuditLogger('audit.db')
        logger.info("Audit logging enabled")
        
        # Demo user database (replace with real database in production)
        self.users = {
            'admin': {
                'user_id': 1,
                'username': 'admin',
                'password': 'admin123',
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
        logger.info("Gatekeeper initialized successfully")
    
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
    
    def _apply_middleware(self, handler):
        """Apply middleware decorators conditionally"""
        # Apply request ID first (innermost)
        handler = self.request_id_middleware.add_request_id(handler)
        
        # Apply CORS if enabled
        if self.cors_middleware:
            handler = self.cors_middleware.enable(handler)
        
        # Apply rate limiting if enabled
        if self.rate_limiter:
            handler = self.rate_limiter.limit(handler)
        
        return handler
    
    def _register_routes(self):
        """Register all core routes"""
        
        @self.route('/', ['GET', 'OPTIONS'])
        def home(environ):
            """Landing page with API documentation"""
            
            # Check if rate limiting enabled
            rate_limit_status = "Enabled" if self.rate_limiter else "Disabled"
            cors_status = "Enabled" if self.cors_middleware else "Disabled"
            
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
                    .config-info {{
                        background: #e0e7ff;
                        padding: 12px;
                        border-radius: 6px;
                        margin: 20px 0;
                    }}
                </style>
            </head>
            <body>
                <h1>Gatekeeper</h1>
                <p><strong>Status:</strong> Phase 3 - Compliance Features</p>
                <p>Your API security checkpoint for enterprise compliance.</p>
                
                <div class="config-info">
                    <strong>Features:</strong><br>
                    JWT Authentication: Enabled (RS256)<br>
                    Rate Limiting: {rate_limit_status}<br>
                    CORS: {cors_status}<br>
                    Request ID Tracing: Enabled<br>
                    Audit Logging: Enabled (SQLite)<br>
                    YAML Configuration: Enabled<br>
                    JWT Token Expiry: {self.config.get('jwt', 'token_expiry')}s<br>
                    <small>Edit config.yaml to customize</small>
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
                    <p>Login and receive JWT token (audit logged)</p>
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
                
                <div class="endpoint">
                    <span class="method protected">GET</span>
                    <code>/api/audit/events</code>
                    <p>View audit log events (admin only)</p>
                </div>
                
                <div class="status">
                    <strong>Service is operational</strong><br>
                    Uptime: {self._get_uptime()}<br>
                    Requests served: {self.request_count}
                </div>
                
                <hr>
                <p style="color: #64748b; font-size: 14px;">
                    Gatekeeper v0.3.0 | 
                    <a href="https://github.com/kennethkabogo/gatekeeper">Documentation</a>
                </p>
            </body>
            </html>
            """
            return self.html_response(html)
        
        # Apply middleware
        self.routes['GET:/'] = self._apply_middleware(home)
        self.routes['OPTIONS:/'] = self._apply_middleware(home)
        
        # ===== Authentication Endpoints =====
        
        @self.route('/auth/login', ['POST', 'OPTIONS'])
        def login(environ):
            """Login endpoint - returns JWT token"""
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
                
                # Log failed login attempt
                self.audit_logger.log_login_attempt(
                    environ, 
                    username, 
                    success=False,
                    details={'reason': 'invalid_credentials'}
                )
                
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
            
            # Log successful login
            self.audit_logger.log_login_attempt(
                environ,
                username,
                success=True,
                details={'user_id': user['user_id'], 'role': user['role']}
            )
            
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
        
        self.routes['POST:/auth/login'] = self._apply_middleware(login)
        self.routes['OPTIONS:/auth/login'] = self._apply_middleware(login)
        
        @self.route('/auth/refresh', ['POST', 'OPTIONS'])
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
        
        self.routes['POST:/auth/refresh'] = self._apply_middleware(refresh)
        self.routes['OPTIONS:/auth/refresh'] = self._apply_middleware(refresh)
        
        @self.route('/auth/verify', ['GET', 'OPTIONS'])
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
        
        self.routes['GET:/auth/verify'] = self._apply_middleware(verify)
        self.routes['OPTIONS:/auth/verify'] = self._apply_middleware(verify)
        
        # ===== Public Endpoints =====
        
        @self.route('/health', ['GET', 'OPTIONS'])
        def health(environ):
            """Health check endpoint (NO rate limit for monitoring)"""
            return self.json_response({
                'status': 'healthy',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        # Health with request ID and CORS only (no rate limiting)
        health_with_id = self.request_id_middleware.add_request_id(health)
        if self.cors_middleware:
            self.routes['GET:/health'] = self.cors_middleware.enable(health_with_id)
            self.routes['OPTIONS:/health'] = self.cors_middleware.enable(health_with_id)
        else:
            self.routes['GET:/health'] = health_with_id
            self.routes['OPTIONS:/health'] = health_with_id
        
        @self.route('/ready', ['GET', 'OPTIONS'])
        def ready(environ):
            """Readiness probe (NO rate limit for orchestration)"""
            return self.json_response({
                'status': 'ready',
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        # Ready with request ID and CORS only (no rate limiting)
        ready_with_id = self.request_id_middleware.add_request_id(ready)
        if self.cors_middleware:
            self.routes['GET:/ready'] = self.cors_middleware.enable(ready_with_id)
            self.routes['OPTIONS:/ready'] = self.cors_middleware.enable(ready_with_id)
        else:
            self.routes['GET:/ready'] = ready_with_id
            self.routes['OPTIONS:/ready'] = ready_with_id
        
        @self.route('/metrics', ['GET', 'OPTIONS'])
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
gatekeeper_info{{version="0.3.0"}} 1
"""
            return {
                'status': '200 OK',
                'headers': [('Content-Type', 'text/plain; version=0.0.4')],
                'body': metrics_text
            }
        
        self.routes['GET:/metrics'] = self._apply_middleware(metrics)
        self.routes['OPTIONS:/metrics'] = self._apply_middleware(metrics)
        
        # ===== Protected Endpoints =====
        
        @self.route('/api/routes', ['GET', 'OPTIONS'])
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
        
        # Wrap with middleware + auth
        protected_routes = self._apply_middleware(
            self.auth_middleware.require_auth(list_routes)
        )
        self.routes['GET:/api/routes'] = protected_routes
        self.routes['OPTIONS:/api/routes'] = protected_routes
        
        @self.route('/api/status', ['GET', 'OPTIONS'])
        def status(environ):
            """Server status and statistics (PROTECTED)"""
            user = environ.get('gatekeeper.user', {})
            request_id = environ.get('gatekeeper.request_id', 'unknown')
            
            return self.json_response({
                'service': 'gatekeeper',
                'version': '0.3.0',
                'status': 'operational',
                'request_id': request_id,
                'features': {
                    'jwt': True,
                    'rate_limiting': self.rate_limiter is not None,
                    'cors': self.cors_middleware is not None,
                    'yaml_config': True,
                    'request_id_tracing': True,
                    'audit_logging': True
                },
                'uptime_seconds': int(time.time() - self.start_time),
                'uptime_human': self._get_uptime(),
                'requests_served': self.request_count,
                'authenticated_as': user.get('username'),
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            })
        
        protected_status = self._apply_middleware(
            self.auth_middleware.require_auth(status)
        )
        self.routes['GET:/api/status'] = protected_status
        self.routes['OPTIONS:/api/status'] = protected_status
        
        @self.route('/api/echo', ['POST', 'OPTIONS'])
        def echo(environ):
            """Echo endpoint for testing (PROTECTED)"""
            body = self._get_request_body(environ)
            user = environ.get('gatekeeper.user', {})
            request_id = environ.get('gatekeeper.request_id', 'unknown')
            
            # Log API access
            self.audit_logger.log_api_access(environ, success=True, details={'endpoint': 'echo'})
            
            return self.json_response({
                'echo': body,
                'request_id': request_id,
                'received_at': datetime.utcnow().isoformat() + 'Z',
                'authenticated_as': user.get('username'),
                'client_ip': environ.get('REMOTE_ADDR'),
                'user_agent': environ.get('HTTP_USER_AGENT')
            })
        
        protected_echo = self._apply_middleware(
            self.auth_middleware.require_auth(echo)
        )
        self.routes['POST:/api/echo'] = protected_echo
        self.routes['OPTIONS:/api/echo'] = protected_echo
        
        @self.route('/api/profile', ['GET', 'OPTIONS'])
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
        
        protected_profile = self._apply_middleware(
            self.auth_middleware.require_auth(profile)
        )
        self.routes['GET:/api/profile'] = protected_profile
        self.routes['OPTIONS:/api/profile'] = protected_profile
        
        # ===== Audit Log Endpoints =====
        
        @self.route('/api/audit/events', ['GET', 'OPTIONS'])
        def audit_events(environ):
            """Get audit log events (PROTECTED - admin only)"""
            user = environ.get('gatekeeper.user', {})
            
            # Check if user is admin
            if user.get('role') != 'admin':
                return self.json_response({
                    'error': 'Forbidden',
                    'message': 'Admin access required'
                }, '403 Forbidden')
            
            # Get query parameters
            query_string = environ.get('QUERY_STRING', '')
            params = {}
            for item in query_string.split('&'):
                if '=' in item:
                    key, value = item.split('=', 1)
                    params[key] = value
            
            limit = int(params.get('limit', 50))
            offset = int(params.get('offset', 0))
            event_type = params.get('event_type')
            username = params.get('username')
            
            # Get events
            events = self.audit_logger.get_events(
                limit=limit,
                offset=offset,
                event_type=event_type,
                username=username
            )
            
            return self.json_response({
                'events': events,
                'count': len(events),
                'limit': limit,
                'offset': offset
            })
        
        protected_audit = self._apply_middleware(
            self.auth_middleware.require_auth(audit_events)
        )
        self.routes['GET:/api/audit/events'] = protected_audit
        self.routes['OPTIONS:/api/audit/events'] = protected_audit
    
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
                ('X-Gatekeeper-Version', '0.3.0')
            ],
            'body': json.dumps(data, indent=2)
        }
    
    def html_response(self, html, status='200 OK'):
        """Create HTML response"""
        return {
            'status': status,
            'headers': [
                ('Content-Type', 'text/html; charset=utf-8'),
                ('X-Gatekeeper-Version', '0.3.0')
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
        
        # Log request with request ID if available
        request_id = environ.get('gatekeeper.request_id', 'unknown')
        logger.info(
            f'{{"method": "{method}", "path": "{path}", '
            f'"request_id": "{request_id}", '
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
                logger.error(f'{{"error": "{str(e)}", "path": "{path}", "request_id": "{request_id}"}}')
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
    
    # Override with config
    app = Gatekeeper()
    
    port = app.config.get('server', 'port', default=8080)
    host = app.config.get('server', 'host', default='0.0.0.0')
    
    logger.info(f'{{"event": "server_starting", "host": "{host}", "port": {port}}}')
    print(f"Gatekeeper starting on http://{host}:{port}")
    print(f"Configuration: YAML-based (config.yaml)")
    print(f"Phase 3: Audit Logging enabled")
    print(f"Health check: http://{host}:{port}/health")
    print(f"Press Ctrl+C to stop")
    
    with make_server(host, port, app) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            logger.info('{"event": "server_stopping"}')
            print("\nServer stopped gracefully")


if __name__ == '__main__':
    main()
