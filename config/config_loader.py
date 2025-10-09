"""
Configuration Loader
Loads and validates YAML configuration with environment variable overrides
"""

import os
import yaml
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class ConfigLoader:
    """
    Loads configuration from YAML file with environment variable overrides
    """
    
    DEFAULT_CONFIG = {
        'server': {
            'host': '0.0.0.0',
            'port': 8000,
            'log_level': 'INFO'
        },
        'jwt': {
            'token_expiry': 3600,  # 1 hour
            'algorithm': 'RS256'
        },
        'rate_limiting': {
            'enabled': True,
            'default_limit': 100,
            'window_seconds': 60,
            'authenticated_limit': 1000,
            'endpoint_limits': {
                '/auth/login': 10
            }
        },
        'cors': {
            'enabled': True,
            'allowed_origins': ['*'],
            'allowed_methods': ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'],
            'allowed_headers': ['Content-Type', 'Authorization', 'X-Requested-With'],
            'allow_credentials': True,
            'max_age': 86400
        },
        'security': {
            'require_https': False,  # Set to True in production
            'allowed_hosts': ['*']
        }
    }
    
    def __init__(self, config_path='config.yaml'):
        """
        Initialize config loader
        
        Args:
            config_path: Path to YAML config file
        """
        self.config_path = config_path
        self.config = self._load_config()
    
    def _load_config(self):
        """
        Load configuration from file or use defaults
        
        Returns:
            Configuration dictionary
        """
        config = self.DEFAULT_CONFIG.copy()
        
        # Try to load from file
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r') as f:
                    file_config = yaml.safe_load(f)
                    if file_config:
                        config = self._deep_merge(config, file_config)
                        logger.info(f"Loaded configuration from {self.config_path}")
            except Exception as e:
                logger.warning(f"Failed to load config from {self.config_path}: {e}")
                logger.info("Using default configuration")
        else:
            logger.info(f"Config file {self.config_path} not found, using defaults")
        
        # Apply environment variable overrides
        config = self._apply_env_overrides(config)
        
        return config
    
    def _deep_merge(self, base, override):
        """
        Deep merge two dictionaries
        
        Args:
            base: Base dictionary
            override: Dictionary with override values
            
        Returns:
            Merged dictionary
        """
        result = base.copy()
        
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value
        
        return result
    
    def _apply_env_overrides(self, config):
        """
        Apply environment variable overrides
        
        Environment variables format: GATEKEEPER_SECTION_KEY
        Example: GATEKEEPER_SERVER_PORT=8080
        
        Args:
            config: Configuration dictionary
            
        Returns:
            Configuration with env overrides applied
        """
        # Server overrides
        if os.getenv('GATEKEEPER_SERVER_HOST'):
            config['server']['host'] = os.getenv('GATEKEEPER_SERVER_HOST')
        
        if os.getenv('GATEKEEPER_SERVER_PORT'):
            config['server']['port'] = int(os.getenv('GATEKEEPER_SERVER_PORT'))
        
        if os.getenv('GATEKEEPER_SERVER_LOG_LEVEL'):
            config['server']['log_level'] = os.getenv('GATEKEEPER_SERVER_LOG_LEVEL')
        
        # JWT overrides
        if os.getenv('GATEKEEPER_JWT_TOKEN_EXPIRY'):
            config['jwt']['token_expiry'] = int(os.getenv('GATEKEEPER_JWT_TOKEN_EXPIRY'))
        
        # Rate limiting overrides
        if os.getenv('GATEKEEPER_RATE_LIMITING_ENABLED'):
            config['rate_limiting']['enabled'] = os.getenv('GATEKEEPER_RATE_LIMITING_ENABLED').lower() == 'true'
        
        if os.getenv('GATEKEEPER_RATE_LIMITING_DEFAULT_LIMIT'):
            config['rate_limiting']['default_limit'] = int(os.getenv('GATEKEEPER_RATE_LIMITING_DEFAULT_LIMIT'))
        
        # CORS overrides
        if os.getenv('GATEKEEPER_CORS_ENABLED'):
            config['cors']['enabled'] = os.getenv('GATEKEEPER_CORS_ENABLED').lower() == 'true'
        
        if os.getenv('GATEKEEPER_CORS_ALLOWED_ORIGINS'):
            origins = os.getenv('GATEKEEPER_CORS_ALLOWED_ORIGINS').split(',')
            config['cors']['allowed_origins'] = [o.strip() for o in origins]
        
        # Backward compatibility with old env vars
        if os.getenv('PORT'):
            config['server']['port'] = int(os.getenv('PORT'))
        
        if os.getenv('HOST'):
            config['server']['host'] = os.getenv('HOST')
        
        return config
    
    def get(self, *keys, default=None):
        """
        Get configuration value by path
        
        Args:
            keys: Path to config value (e.g., 'server', 'port')
            default: Default value if key not found
            
        Returns:
            Configuration value
        """
        value = self.config
        
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        
        return value
    
    def get_all(self):
        """
        Get entire configuration
        
        Returns:
            Complete configuration dictionary
        """
        return self.config.copy()
    
    def validate(self):
        """
        Validate configuration
        
        Returns:
            Tuple of (is_valid, errors)
        """
        errors = []
        
        # Validate server config
        if not isinstance(self.get('server', 'port'), int):
            errors.append("server.port must be an integer")
        
        if self.get('server', 'port') < 1 or self.get('server', 'port') > 65535:
            errors.append("server.port must be between 1 and 65535")
        
        # Validate JWT config
        if not isinstance(self.get('jwt', 'token_expiry'), int):
            errors.append("jwt.token_expiry must be an integer")
        
        if self.get('jwt', 'token_expiry') < 60:
            errors.append("jwt.token_expiry must be at least 60 seconds")
        
        # Validate rate limiting
        if not isinstance(self.get('rate_limiting', 'default_limit'), int):
            errors.append("rate_limiting.default_limit must be an integer")
        
        if self.get('rate_limiting', 'default_limit') < 1:
            errors.append("rate_limiting.default_limit must be positive")
        
        return len(errors) == 0, errors
