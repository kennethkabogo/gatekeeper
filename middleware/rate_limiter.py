"""
Rate Limiting Middleware
Implements sliding window rate limiting with IP and user-based tracking
"""

import time
import json
from collections import defaultdict, deque
from functools import wraps


class RateLimiter:
    """
    Sliding window rate limiter
    Tracks requests per IP and per user
    """
    
    def __init__(self, default_limit=100, window_seconds=60):
        """
        Initialize rate limiter
        
        Args:
            default_limit: Default number of requests allowed per window
            window_seconds: Time window in seconds (default: 60)
        """
        self.default_limit = default_limit
        self.window_seconds = window_seconds
        
        # Storage: {identifier: deque([timestamp1, timestamp2, ...])}
        self.requests = defaultdict(deque)
        
        # Per-endpoint limits: {path: limit}
        self.endpoint_limits = {}
        
        # User-based limits (higher limits for authenticated users)
        self.user_limit = 1000  # 10x default for authenticated users
    
    def set_endpoint_limit(self, path, limit):
        """
        Set custom rate limit for specific endpoint
        
        Args:
            path: Endpoint path (e.g., '/api/login')
            limit: Request limit for this endpoint
        """
        self.endpoint_limits[path] = limit
    
    def _get_identifier(self, environ):
        """
        Get unique identifier for rate limiting
        Uses user_id if authenticated, otherwise IP address
        
        Args:
            environ: WSGI environ dict
            
        Returns:
            Tuple of (identifier, limit)
        """
        # Check if user is authenticated
        user = environ.get('gatekeeper.user')
        if user:
            identifier = f"user:{user.get('user_id')}"
            limit = self.user_limit
        else:
            identifier = f"ip:{environ.get('REMOTE_ADDR', 'unknown')}"
            limit = self.default_limit
        
        # Check for endpoint-specific limit
        path = environ.get('PATH_INFO', '')
        if path in self.endpoint_limits:
            limit = self.endpoint_limits[path]
        
        return identifier, limit
    
    def _clean_old_requests(self, request_times, current_time):
        """
        Remove requests outside the current window
        
        Args:
            request_times: Deque of request timestamps
            current_time: Current timestamp
        """
        cutoff_time = current_time - self.window_seconds
        
        # Remove old requests from the left (oldest)
        while request_times and request_times[0] < cutoff_time:
            request_times.popleft()
    
    def is_allowed(self, environ):
        """
        Check if request is allowed under rate limit
        
        Args:
            environ: WSGI environ dict
            
        Returns:
            Tuple of (allowed: bool, limit: int, remaining: int, reset_time: int)
        """
        identifier, limit = self._get_identifier(environ)
        current_time = time.time()
        
        # Get request history for this identifier
        request_times = self.requests[identifier]
        
        # Clean old requests
        self._clean_old_requests(request_times, current_time)
        
        # Check if under limit
        current_count = len(request_times)
        remaining = max(0, limit - current_count)
        allowed = current_count < limit
        
        # Calculate reset time (when oldest request will expire)
        if request_times:
            reset_time = int(request_times[0] + self.window_seconds)
        else:
            reset_time = int(current_time + self.window_seconds)
        
        if allowed:
            # Record this request
            request_times.append(current_time)
        
        return allowed, limit, remaining, reset_time
    
    def get_rate_limit_headers(self, limit, remaining, reset_time):
        """
        Generate rate limit headers
        
        Args:
            limit: Total requests allowed
            remaining: Requests remaining
            reset_time: Unix timestamp when limit resets
            
        Returns:
            List of header tuples
        """
        return [
            ('X-RateLimit-Limit', str(limit)),
            ('X-RateLimit-Remaining', str(remaining)),
            ('X-RateLimit-Reset', str(reset_time)),
        ]
    
    def limit(self, handler):
        """
        Decorator to apply rate limiting to a route
        
        Args:
            handler: Route handler function
            
        Returns:
            Wrapped handler with rate limiting
        """
        @wraps(handler)
        def wrapper(environ):
            allowed, limit, remaining, reset_time = self.is_allowed(environ)
            
            if not allowed:
                # Rate limit exceeded
                retry_after = reset_time - int(time.time())
                
                response = {
                    'status': '429 Too Many Requests',
                    'headers': [
                        ('Content-Type', 'application/json'),
                        ('Retry-After', str(retry_after)),
                    ] + self.get_rate_limit_headers(limit, 0, reset_time),
                    'body': json.dumps({
                        'error': 'Rate limit exceeded',
                        'message': f'Too many requests. Limit: {limit} requests per {self.window_seconds} seconds',
                        'retry_after': retry_after,
                        'limit': limit,
                        'reset_time': reset_time
                    }, indent=2)
                }
                return response
            
            # Call original handler
            result = handler(environ)
            
            # Add rate limit headers to response
            if isinstance(result, dict) and 'headers' in result:
                result['headers'].extend(
                    self.get_rate_limit_headers(limit, remaining, reset_time)
                )
            
            return result
        
        return wrapper
    
    def cleanup(self, max_age_seconds=3600):
        """
        Cleanup old entries to prevent memory leaks
        Should be called periodically
        
        Args:
            max_age_seconds: Remove entries older than this (default: 1 hour)
        """
        current_time = time.time()
        cutoff_time = current_time - max_age_seconds
        
        # Remove identifiers with no recent requests
        identifiers_to_remove = []
        
        for identifier, request_times in self.requests.items():
            self._clean_old_requests(request_times, current_time)
            
            # If no requests in the last hour, remove this identifier
            if not request_times or request_times[-1] < cutoff_time:
                identifiers_to_remove.append(identifier)
        
        for identifier in identifiers_to_remove:
            del self.requests[identifier]
        
        return len(identifiers_to_remove)
