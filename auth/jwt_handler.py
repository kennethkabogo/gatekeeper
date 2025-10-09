"""
JWT Authentication Handler
Handles token generation, validation, and key management
"""

import jwt
import time
from datetime import datetime, timedelta
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


class JWTHandler:
    """Handles JWT token operations with RS256 algorithm"""
    
    def __init__(self, private_key=None, public_key=None, token_expiry=3600):
        """
        Initialize JWT handler
        
        Args:
            private_key: RSA private key (PEM format)
            public_key: RSA public key (PEM format)
            token_expiry: Token expiration time in seconds (default: 1 hour)
        """
        self.token_expiry = token_expiry
        
        if private_key and public_key:
            self.private_key = private_key
            self.public_key = public_key
        else:
            # Generate new key pair if not provided
            self.private_key, self.public_key = self._generate_key_pair()
    
    def _generate_key_pair(self):
        """Generate RSA key pair for JWT signing"""
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        # Serialize private key
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        # Get public key
        public_key = private_key.public_key()
        
        # Serialize public key
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return private_pem, public_pem
    
    def generate_token(self, user_id, username, additional_claims=None):
        """
        Generate JWT token
        
        Args:
            user_id: User identifier
            username: Username
            additional_claims: Additional claims to include in token
            
        Returns:
            JWT token string
        """
        now = datetime.utcnow()
        
        payload = {
            'user_id': user_id,
            'username': username,
            'iat': now,  # Issued at
            'exp': now + timedelta(seconds=self.token_expiry),  # Expiration
            'nbf': now,  # Not before
        }
        
        # Add additional claims if provided
        if additional_claims:
            payload.update(additional_claims)
        
        token = jwt.encode(
            payload,
            self.private_key,
            algorithm='RS256'
        )
        
        return token
    
    def validate_token(self, token):
        """
        Validate JWT token
        
        Args:
            token: JWT token string
            
        Returns:
            Decoded token payload if valid
            
        Raises:
            jwt.InvalidTokenError: If token is invalid
            jwt.ExpiredSignatureError: If token is expired
        """
        try:
            payload = jwt.decode(
                token,
                self.public_key,
                algorithms=['RS256']
            )
            return payload
        except jwt.ExpiredSignatureError:
            raise jwt.ExpiredSignatureError('Token has expired')
        except jwt.InvalidTokenError as e:
            raise jwt.InvalidTokenError(f'Invalid token: {str(e)}')
    
    def refresh_token(self, old_token):
        """
        Refresh an existing token
        
        Args:
            old_token: Existing JWT token
            
        Returns:
            New JWT token with extended expiration
        """
        # Validate old token (will raise if invalid)
        payload = self.validate_token(old_token)
        
        # Generate new token with same claims
        return self.generate_token(
            user_id=payload['user_id'],
            username=payload['username'],
            additional_claims={k: v for k, v in payload.items() 
                             if k not in ['user_id', 'username', 'iat', 'exp', 'nbf']}
        )
    
    def get_public_key_pem(self):
        """Get public key in PEM format for sharing"""
        return self.public_key.decode('utf-8')
