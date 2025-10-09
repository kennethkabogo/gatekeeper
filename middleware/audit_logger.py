"""
Audit Logger
Immutable append-only audit logging for compliance
"""

import sqlite3
import json
import hashlib
from datetime import datetime
from pathlib import Path


class AuditLogger:
    """
    Append-only audit logger using SQLite
    Records all authentication attempts and API access
    """
    
    def __init__(self, db_path='audit.db'):
        """
        Initialize audit logger
        
        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self._init_database()
    
    def _init_database(self):
        """Initialize SQLite database with audit schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create audit_events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                user_id INTEGER,
                username TEXT,
                ip_address TEXT,
                request_id TEXT,
                endpoint TEXT,
                method TEXT,
                success BOOLEAN,
                details TEXT,
                hash TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create index for faster queries
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_timestamp 
            ON audit_events(timestamp)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_username 
            ON audit_events(username)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_event_type 
            ON audit_events(event_type)
        ''')
        
        conn.commit()
        conn.close()
    
    def _calculate_hash(self, record):
        """
        Calculate hash of audit record for integrity verification
        
        Args:
            record: Audit record dictionary
            
        Returns:
            SHA256 hash string
        """
        # Create deterministic string from record
        record_str = json.dumps(record, sort_keys=True)
        return hashlib.sha256(record_str.encode()).hexdigest()
    
    def log_event(self, event_type, environ, success=True, details=None, user=None):
        """
        Log an audit event
        
        Args:
            event_type: Type of event (login, access, etc.)
            environ: WSGI environ dict
            success: Whether the event was successful
            details: Additional details dictionary
            user: User information dictionary
        """
        timestamp = datetime.utcnow().isoformat() + 'Z'
        
        # Extract information
        ip_address = environ.get('REMOTE_ADDR', 'unknown')
        request_id = environ.get('gatekeeper.request_id', 'unknown')
        endpoint = environ.get('PATH_INFO', '')
        method = environ.get('REQUEST_METHOD', '')
        
        # Get user info
        user_id = None
        username = None
        if user:
            user_id = user.get('user_id')
            username = user.get('username')
        elif environ.get('gatekeeper.user'):
            user_obj = environ.get('gatekeeper.user')
            user_id = user_obj.get('user_id')
            username = user_obj.get('username')
        
        # Create audit record
        record = {
            'timestamp': timestamp,
            'event_type': event_type,
            'user_id': user_id,
            'username': username,
            'ip_address': ip_address,
            'request_id': request_id,
            'endpoint': endpoint,
            'method': method,
            'success': success,
            'details': json.dumps(details) if details else None
        }
        
        # Calculate hash for integrity
        record_hash = self._calculate_hash(record)
        
        # Insert into database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO audit_events 
            (timestamp, event_type, user_id, username, ip_address, 
             request_id, endpoint, method, success, details, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            record['timestamp'],
            record['event_type'],
            record['user_id'],
            record['username'],
            record['ip_address'],
            record['request_id'],
            record['endpoint'],
            record['method'],
            record['success'],
            record['details'],
            record_hash
        ))
        
        conn.commit()
        conn.close()
    
    def log_login_attempt(self, environ, username, success, details=None):
        """Log login attempt"""
        user = {'username': username} if success else None
        self.log_event(
            'login_attempt',
            environ,
            success=success,
            details=details or {'username': username},
            user=user
        )
    
    def log_api_access(self, environ, success=True, details=None):
        """Log API access"""
        self.log_event(
            'api_access',
            environ,
            success=success,
            details=details
        )
    
    def get_events(self, limit=100, offset=0, event_type=None, username=None):
        """
        Query audit events
        
        Args:
            limit: Maximum number of events to return
            offset: Offset for pagination
            event_type: Filter by event type
            username: Filter by username
            
        Returns:
            List of audit events
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = 'SELECT * FROM audit_events WHERE 1=1'
        params = []
        
        if event_type:
            query += ' AND event_type = ?'
            params.append(event_type)
        
        if username:
            query += ' AND username = ?'
            params.append(username)
        
        query += ' ORDER BY id DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        
        events = [dict(row) for row in rows]
        
        conn.close()
        return events
    
    def export_events(self, output_path, format='csv', start_date=None, end_date=None):
        """
        Export audit events to file
        
        Args:
            output_path: Path to output file
            format: Export format (csv or json)
            start_date: Start date filter (ISO format)
            end_date: End date filter (ISO format)
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = 'SELECT * FROM audit_events WHERE 1=1'
        params = []
        
        if start_date:
            query += ' AND timestamp >= ?'
            params.append(start_date)
        
        if end_date:
            query += ' AND timestamp <= ?'
            params.append(end_date)
        
        query += ' ORDER BY id ASC'
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        
        events = [dict(row) for row in rows]
        
        if format == 'csv':
            import csv
            with open(output_path, 'w', newline='') as f:
                if events:
                    writer = csv.DictWriter(f, fieldnames=events[0].keys())
                    writer.writeheader()
                    writer.writerows(events)
        elif format == 'json':
            with open(output_path, 'w') as f:
                json.dump(events, f, indent=2)
        
        conn.close()
        return len(events)
