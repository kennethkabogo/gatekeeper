"""
CORS Middleware
Handles Cross-Origin Resource Sharing headers
"""

import json
from functools import wraps


class CORSMiddleware:
    """
    CORS middleware for handling cross-origin requests
    """
    
    def __init__(
        self,
        allowed_origins=None,
        allowed_methods=None,
        allowed_headers=None,
        expose_headers=None,
        max_age=86400,
        allow_credentials=True
    ):
        """
        Initialize CORS middleware
        
        Args:
            allowed_origins: List of allowed origins or '*' for all
            allowed_methods: List of allowed HTTP methods
            allowed_headers: List of allowed headers
            expose_headers: List of headers to expose to browser
            max_age: Preflight cache duration in seconds
            allow_credentials: Allow credentials (cookies, auth headers)
        """
        self.allowed_origins = allowed_origins or ['*']
        self.allowed_methods = allowed_methods or [
            'GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'
        ]
        self.allowed_headers = allowed_headers or [
            'Content-Type', 'Authorization', 'X-Requested-With'
        ]
        self.expose_headers = expose_headers or [
            'X-RateLimit-Limit',
            'X-RateLimit-Remaining', 
            'X-RateLimit-Reset',
            'X-Gatekeeper-Version',
            'X-Request-ID'  # Added for request tracing
        ]
        self.max_age = max_age
        self.allow_credentials = allow_credentials
    
    def _is_origin_allowed(self, origin):
        """
        Check if origin is allowed
        
        Args:
            origin: Origin header value
            
        Returns:
            Boolean indicating if origin is allowed
        """
        if '*' in self.allowed_origins:
            return True
        
        return origin in self.allowed_origins
    
    def _get_cors_headers(self, origin=None):
        """
        Generate CORS headers
        
        Args:
            origin: Request origin
            
        Returns:
            List of CORS header tuples
        """
        headers = []
        
        # Access-Control-Allow-Origin
        if origin and self._is_origin_allowed(origin):
            headers.append(('Access-Control-Allow-Origin', origin))
        elif '*' in self.allowed_origins:
            headers.append(('Access-Control-Allow-Origin', '*'))
        
        # Access-Control-Allow-Methods
        headers.append((
            'Access-Control-Allow-Methods',
            ', '.join(self.allowed_methods)
        ))
        
        # Access-Control-Allow-Headers
        headers.append((
            'Access-Control-Allow-Headers',
            ', '.join(self.allowed_headers)
        ))
        
        # Access-Control-Expose-Headers
        if self.expose_headers:
            headers.append((
                'Access-Control-Expose-Headers',
                ', '.join(self.expose_headers)
            ))
        
        # Access-Control-Max-Age
        headers.append(('Access-Control-Max-Age', str(self.max_age)))
        
        # Access-Control-Allow-Credentials
        if self.allow_credentials:
            headers.append(('Access-Control-Allow-Credentials', 'true'))
        
        return headers
    
    def handle_preflight(self, environ):
        """
        Handle OPTIONS preflight request
        
        Args:
            environ: WSGI environ dict
            
        Returns:
            Response dict for preflight
        """
        origin = environ.get('HTTP_ORIGIN', '')
        
        return {
            'status': '204 No Content',
            'headers': self._get_cors_headers(origin),
            'body': ''
        }
    
    def add_cors_headers(self, response, environ):
        """
        Add CORS headers to existing response
        
        Args:
            response: Response dict
            environ: WSGI environ dict
            
        Returns:
            Response dict with CORS headers added
        """
        origin = environ.get('HTTP_ORIGIN', '')
        
        if isinstance(response, dict) and 'headers' in response:
            cors_headers = self._get_cors_headers(origin)
            response['headers'].extend(cors_headers)
        
        return response
    
    def enable(self, handler):
        """
        Decorator to enable CORS for a route
        
        Args:
            handler: Route handler function
            
        Returns:
            Wrapped handler with CORS support
        """
        @wraps(handler)
        def wrapper(environ):
            # Handle preflight OPTIONS request
            if environ['REQUEST_METHOD'] == 'OPTIONS':
                return self.handle_preflight(environ)
            
            # Call original handler
            response = handler(environ)
            
            # Add CORS headers to response
            return self.add_cors_headers(response, environ)
        
        return wrapper
