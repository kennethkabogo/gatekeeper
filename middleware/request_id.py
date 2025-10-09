"""
Request ID Middleware
Generates unique request IDs for distributed tracing
"""

import uuid
from functools import wraps


class RequestIDMiddleware:
    """
    Middleware to generate and track unique request IDs
    """
    
    def __init__(self, header_name='X-Request-ID'):
        """
        Initialize request ID middleware
        
        Args:
            header_name: Header name for request ID
        """
        self.header_name = header_name
    
    def generate_request_id(self):
        """
        Generate a unique request ID
        
        Returns:
            UUID string
        """
        return str(uuid.uuid4())
    
    def get_request_id(self, environ):
        """
        Get request ID from headers or generate new one
        
        Args:
            environ: WSGI environ dict
            
        Returns:
            Request ID string
        """
        # Check if client provided request ID
        header_key = f'HTTP_{self.header_name.upper().replace("-", "_")}'
        request_id = environ.get(header_key)
        
        if not request_id:
            # Generate new request ID
            request_id = self.generate_request_id()
        
        return request_id
    
    def add_request_id(self, handler):
        """
        Decorator to add request ID to environ and response
        
        Args:
            handler: Route handler function
            
        Returns:
            Wrapped handler with request ID support
        """
        @wraps(handler)
        def wrapper(environ):
            # Get or generate request ID
            request_id = self.get_request_id(environ)
            
            # Store in environ for logging
            environ['gatekeeper.request_id'] = request_id
            
            # Call original handler
            response = handler(environ)
            
            # Add request ID to response headers
            if isinstance(response, dict) and 'headers' in response:
                response['headers'].append((self.header_name, request_id))
            
            return response
        
        return wrapper
