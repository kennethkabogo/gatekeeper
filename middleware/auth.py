"""
Authentication Middleware
Validates JWT tokens and protects routes
"""

import json
import jwt
from functools import wraps


class AuthMiddleware:
    """Middleware for JWT authentication"""
    
    def __init__(self, jwt_handler):
        """
        Initialize auth middleware
        
        Args:
            jwt_handler: JWTHandler instance
        """
        self.jwt_handler = jwt_handler
    
    def extract_token(self, environ):
        """
        Extract JWT token from request
        
        Args:
            environ: WSGI environ dict
            
        Returns:
            Token string or None
        """
        # Check Authorization header
        auth_header = environ.get('HTTP_AUTHORIZATION', '')
        
        if auth_header.startswith('Bearer '):
            return auth_header[7:]  # Remove 'Bearer ' prefix
        
        return None
    
    def require_auth(self, handler):
        """
        Decorator to require authentication for a route
        
        Args:
            handler: Route handler function
            
        Returns:
            Wrapped handler that validates authentication
        """
        @wraps(handler)
        def wrapper(environ):
            # Extract token
            token = self.extract_token(environ)
            
            if not token:
                return {
                    'status': '401 Unauthorized',
                    'headers': [('Content-Type', 'application/json')],
                    'body': json.dumps({
                        'error': 'Missing authentication token',
                        'message': 'Include Authorization: Bearer <token> header'
                    })
                }
            
            # Validate token
            try:
                payload = self.jwt_handler.validate_token(token)
                
                # Add user info to environ for handler to use
                environ['gatekeeper.user'] = payload
                
                # Call original handler
                return handler(environ)
                
            except jwt.ExpiredSignatureError:
                return {
                    'status': '401 Unauthorized',
                    'headers': [('Content-Type', 'application/json')],
                    'body': json.dumps({
                        'error': 'Token expired',
                        'message': 'Please refresh your token'
                    })
                }
            except jwt.InvalidTokenError as e:
                return {
                    'status': '401 Unauthorized',
                    'headers': [('Content-Type', 'application/json')],
                    'body': json.dumps({
                        'error': 'Invalid token',
                        'message': str(e)
                    })
                }
        
        return wrapper
