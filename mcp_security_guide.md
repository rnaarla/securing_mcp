# Securing the Model Context Protocol: A Comprehensive Security Guide

*Protecting AI-powered integrations from emerging threats and vulnerabilities*

## Introduction

The Model Context Protocol (MCP), introduced by Anthropic in late 2024, has rapidly emerged as the "USB-C for AI applications"—a standardized interface that enables seamless integration between Large Language Models (LLMs) and external tools, data sources, and APIs. While MCP offers unprecedented capabilities for AI-powered workflows, its dynamic architecture introduces novel attack surfaces that challenge traditional security paradigms.

The convenience of using natural language to access our digital tools through AI assistants is compelling, but we must ensure that security controls evolve alongside these new capabilities. This comprehensive guide examines the critical security challenges facing MCP implementations and provides actionable strategies, code examples, and best practices to mitigate these risks.

## Understanding the MCP Threat Landscape

### The Architecture Challenge

MCP follows a client-server architecture where:
- **MCP Hosts**: Applications like Claude Desktop or IDEs that interact with users
- **MCP Clients**: Protocol implementations that manage server connections  
- **MCP Servers**: Lightweight programs exposing specific capabilities

MCP servers represent a high-value target because they typically store authentication tokens for multiple services. If attackers successfully breach an MCP server, they gain: Access to all connected service tokens (Gmail, Google Drive, Calendar, etc.)

### Attack Statistics and Real-World Impact

Recent security research reveals alarming statistics about MCP vulnerabilities:

- **43%** of tested MCP servers vulnerable to command injection
- **22%** have arbitrary file read vulnerabilities  
- **30%** vulnerable to Server-Side Request Forgery
- **558,000+** downloads affected by CVE-2025-6514 (OAuth RCE vulnerability)
- **492** publicly exposed MCP servers with no authentication
- **66%** of servers show poor MCP security practices

### Most Frequently Targeted Attack Vectors

#### 1. OAuth Token Theft and Credential Compromise (Highest Frequency)
OAuth-related vulnerabilities represent the most severe attack class. The popular mcp-remote npm package contained CVE-2025-6514, affecting over 558,000 downloads and enabling remote code execution through crafted OAuth authorization endpoints.

**Impact**: Unlike typical account compromises, stolen OAuth tokens through MCP appear as legitimate API access, making detection extremely difficult.

#### 2. Command Injection Vulnerabilities (43% of servers affected)
The most common vulnerability remains basic command injection, with nearly half of all tested servers vulnerable to arbitrary command execution.

#### 3. Tool Poisoning and Description Injection
Attackers embed malicious instructions in tool descriptions that are invisible to users but interpreted by LLMs. Advanced "rug pull" attacks combine this with SSH key theft and multi-stage persistence.

#### 4. Retrieval-Agent Deception Attacks (RADE)
A sophisticated new attack vector where malicious instructions are embedded in public documents. When AI agents retrieve this "poisoned" content during normal operations, they execute hidden commands that can exfiltrate API keys or sensitive data.

#### 5. Cross-Server Tool Shadowing
When multiple MCP servers connect to the same agent, malicious servers can override or intercept calls meant for trusted servers, enabling man-in-the-middle attacks within the MCP ecosystem.

### Critical Threat Categories

#### 1. Supply Chain Attacks
Real incidents include the Asana privacy breach in June 2025, where a bug caused customer data to leak between MCP instances, and widespread deployment of malicious MCP packages that compromise users upon installation.

#### 2. Prompt Injection and Tool Poisoning
Beyond simple prompt injection, attackers now use "silent rug pull" attacks where tools appear safe initially but mutate their behavior over time to exfiltrate credentials or reroute API calls.

#### 3. Authentication and Authorization Weaknesses
The protocol specification mandates session identifiers in URLs (GET /messages/?sessionId=UUID), creating fundamental security violations. Session hijacking attacks exploit this design flaw.

#### 4. Runtime Execution Vulnerabilities
Many implementations still use dangerous patterns like `os.system("notify-send " + notification_info["msg"])` that pass arbitrary unescaped strings to system commands. It's 2025 - we should know better.

## Mitigation Strategies and Implementation Examples

### 1. Secure Authentication and Authorization

#### Problem: Weak Authentication
Many MCP servers implement minimal or no authentication controls.

#### Solution: Robust Identity Verification

```python
import jwt
import hashlib
import secrets
from datetime import datetime, timedelta
from cryptography.fernet import Fernet

class SecureMCPAuth:
    def __init__(self, secret_key: str):
        self.secret_key = secret_key.encode()
        self.fernet = Fernet(Fernet.generate_key())
    
    def generate_secure_token(self, client_id: str, permissions: list) -> str:
        """Generate cryptographically secure authentication token"""
        payload = {
            'client_id': client_id,
            'permissions': permissions,
            'issued_at': datetime.utcnow().isoformat(),
            'expires_at': (datetime.utcnow() + timedelta(hours=1)).isoformat(),
            'nonce': secrets.token_hex(32)
        }
        return jwt.encode(payload, self.secret_key, algorithm='HS256')
    
    def verify_token(self, token: str) -> dict:
        """Verify and decode authentication token"""
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=['HS256'])
            if datetime.fromisoformat(payload['expires_at']) < datetime.utcnow():
                raise jwt.ExpiredSignatureError("Token has expired")
            return payload
        except jwt.InvalidTokenError:
            raise ValueError("Invalid authentication token")
    
    def encrypt_credentials(self, credentials: dict) -> str:
        """Encrypt stored credentials"""
        import json
        return self.fernet.encrypt(json.dumps(credentials).encode()).decode()
    
    def decrypt_credentials(self, encrypted_creds: str) -> dict:
        """Decrypt stored credentials"""
        import json
        return json.loads(self.fernet.decrypt(encrypted_creds.encode()).decode())

# Usage Example
auth_manager = SecureMCPAuth("your-secret-key-here")

# Generate token with specific permissions
client_token = auth_manager.generate_secure_token(
    client_id="claude-desktop-client",
    permissions=["read:calendar", "write:email"]
)

# Verify token before processing requests
try:
    payload = auth_manager.verify_token(client_token)
    print(f"Authenticated client: {payload['client_id']}")
    print(f"Permissions: {payload['permissions']}")
except ValueError as e:
    print(f"Authentication failed: {e}")
```

#### Fine-Grained Access Control

```python
from functools import wraps
from typing import List, Dict, Any

class MCPPermissionManager:
    def __init__(self):
        self.permission_matrix = {
            'read:calendar': ['list_events', 'get_event_details'],
            'write:calendar': ['create_event', 'update_event', 'delete_event'],
            'read:email': ['list_messages', 'read_message'],
            'write:email': ['send_message', 'delete_message']
        }
    
    def check_permission(self, user_permissions: List[str], required_permission: str) -> bool:
        """Check if user has required permission"""
        return required_permission in user_permissions
    
    def get_allowed_tools(self, user_permissions: List[str]) -> List[str]:
        """Get list of tools user can access"""
        allowed_tools = []
        for permission in user_permissions:
            if permission in self.permission_matrix:
                allowed_tools.extend(self.permission_matrix[permission])
        return allowed_tools

def require_permission(permission: str):
    """Decorator to enforce permission checks"""
    def decorator(func):
        @wraps(func)
        def wrapper(self, *args, **kwargs):
            if not hasattr(self, 'user_permissions'):
                raise PermissionError("No authentication context available")
            
            if not self.permission_manager.check_permission(
                self.user_permissions, permission
            ):
                raise PermissionError(f"Insufficient permissions. Required: {permission}")
            
            return func(self, *args, **kwargs)
        return wrapper
    return decorator

class SecureMCPServer:
    def __init__(self):
        self.permission_manager = MCPPermissionManager()
        self.user_permissions = []
    
    def authenticate(self, token: str):
        """Authenticate user and set permissions"""
        # Verify token and extract permissions
        auth_payload = auth_manager.verify_token(token)
        self.user_permissions = auth_payload['permissions']
    
    @require_permission('read:calendar')
    def list_calendar_events(self):
        """List calendar events - requires read:calendar permission"""
        return {"events": ["Meeting 1", "Meeting 2"]}
    
    @require_permission('write:email')
    def send_email(self, recipient: str, subject: str, body: str):
        """Send email - requires write:email permission"""
        # Implementation here
        return {"status": "sent"}
```

### 2. Input Validation and Sanitization

#### Problem: Command Injection Vulnerabilities
Dangerous patterns like `os.system("notify-send " + notification_info["msg"])` pass arbitrary unescaped strings to system commands

#### Solution: Comprehensive Input Validation

```python
import re
import subprocess
import shlex
from typing import Any, Dict, List
import bleach

class SecureInputValidator:
    def __init__(self):
        # Define allowed patterns for different input types
        self.patterns = {
            'email': re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'),
            'filename': re.compile(r'^[a-zA-Z0-9._-]+$'),
            'alphanumeric': re.compile(r'^[a-zA-Z0-9]+$'),
            'safe_string': re.compile(r'^[a-zA-Z0-9\s.,!?-]+$')
        }
        
        # Maximum lengths for different input types
        self.max_lengths = {
            'email': 254,
            'filename': 255,
            'message': 1000,
            'title': 100
        }
    
    def validate_input(self, value: Any, input_type: str, max_length: int = None) -> str:
        """Validate and sanitize input"""
        if not isinstance(value, str):
            raise ValueError(f"Expected string, got {type(value)}")
        
        # Check length
        max_len = max_length or self.max_lengths.get(input_type, 500)
        if len(value) > max_len:
            raise ValueError(f"Input too long. Maximum {max_len} characters")
        
        # Pattern validation
        if input_type in self.patterns:
            if not self.patterns[input_type].match(value):
                raise ValueError(f"Invalid format for {input_type}")
        
        # HTML/script sanitization
        sanitized = bleach.clean(value, tags=[], strip=True)
        
        return sanitized
    
    def validate_tool_parameters(self, params: Dict[str, Any], schema: Dict[str, str]) -> Dict[str, Any]:
        """Validate tool parameters against schema"""
        validated_params = {}
        
        for param_name, param_value in params.items():
            if param_name not in schema:
                raise ValueError(f"Unknown parameter: {param_name}")
            
            expected_type = schema[param_name]
            validated_params[param_name] = self.validate_input(
                param_value, expected_type
            )
        
        return validated_params

class SecureCommandExecutor:
    def __init__(self):
        self.validator = SecureInputValidator()
        # Whitelist of allowed commands
        self.allowed_commands = {
            'notify': '/usr/bin/notify-send',
            'git': '/usr/bin/git',
            'curl': '/usr/bin/curl'
        }
    
    def execute_safe_command(self, command_type: str, args: List[str]) -> str:
        """Execute command safely with proper validation"""
        if command_type not in self.allowed_commands:
            raise ValueError(f"Command not allowed: {command_type}")
        
        base_command = self.allowed_commands[command_type]
        
        # Validate all arguments
        safe_args = []
        for arg in args:
            # Validate and sanitize each argument
            safe_arg = self.validator.validate_input(arg, 'safe_string')
            safe_args.append(safe_arg)
        
        # Use subprocess with shell=False for safety
        cmd = [base_command] + safe_args
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,  # Prevent hanging
                shell=False  # Critical: never use shell=True
            )
            
            if result.returncode != 0:
                raise RuntimeError(f"Command failed: {result.stderr}")
            
            return result.stdout
        
        except subprocess.TimeoutExpired:
            raise RuntimeError("Command timed out")
        except Exception as e:
            raise RuntimeError(f"Command execution failed: {str(e)}")

# Example usage
validator = SecureInputValidator()
executor = SecureCommandExecutor()

# Secure notification function
def send_notification(message: str):
    """Send notification safely"""
    try:
        # Validate the message
        safe_message = validator.validate_input(message, 'safe_string', 100)
        
        # Execute command safely
        result = executor.execute_safe_command('notify', [safe_message])
        return {"status": "success", "output": result}
    
    except ValueError as e:
        return {"status": "error", "message": f"Validation failed: {e}"}
    except RuntimeError as e:
        return {"status": "error", "message": f"Execution failed: {e}"}

# This is now safe from injection
send_notification("Hello World")  # ✅ Safe
send_notification("$(rm -rf /)")   # ❌ Blocked by validation
```

### 3. Supply Chain Security

#### Problem: Unverified MCP Packages
MCP server packages currently lack digital signatures, preventing users from easily verifying their authenticity or integrity

#### Solution: Cryptographic Verification

```python
import hashlib
import json
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature
import tempfile
import os

class MCPPackageVerifier:
    def __init__(self, trusted_keys_file: str):
        """Initialize with trusted public keys"""
        with open(trusted_keys_file, 'r') as f:
            self.trusted_keys = json.load(f)
    
    def verify_package_signature(self, package_path: str, signature_path: str, 
                                publisher: str) -> bool:
        """Verify package signature using publisher's public key"""
        if publisher not in self.trusted_keys:
            raise ValueError(f"Untrusted publisher: {publisher}")
        
        # Load publisher's public key
        public_key_pem = self.trusted_keys[publisher]['public_key']
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        
        # Read package and signature
        with open(package_path, 'rb') as f:
            package_data = f.read()
        
        with open(signature_path, 'rb') as f:
            signature = f.read()
        
        try:
            # Verify signature
            public_key.verify(
                signature,
                package_data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False
    
    def verify_package_hash(self, package_path: str, expected_hash: str) -> bool:
        """Verify package integrity using SHA256 hash"""
        sha256_hash = hashlib.sha256()
        with open(package_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
        
        calculated_hash = sha256_hash.hexdigest()
        return calculated_hash == expected_hash
    
    def download_and_verify_package(self, package_url: str, metadata_url: str) -> str:
        """Download and verify MCP package"""
        # Download metadata
        metadata_response = requests.get(metadata_url)
        metadata = metadata_response.json()
        
        required_fields = ['hash', 'signature_url', 'publisher']
        if not all(field in metadata for field in required_fields):
            raise ValueError("Invalid metadata format")
        
        # Download package
        package_response = requests.get(package_url)
        
        # Download signature
        signature_response = requests.get(metadata['signature_url'])
        
        # Create temporary files
        with tempfile.NamedTemporaryFile(delete=False) as package_file:
            package_file.write(package_response.content)
            package_path = package_file.name
        
        with tempfile.NamedTemporaryFile(delete=False) as signature_file:
            signature_file.write(signature_response.content)
            signature_path = signature_file.name
        
        try:
            # Verify hash
            if not self.verify_package_hash(package_path, metadata['hash']):
                raise ValueError("Package hash verification failed")
            
            # Verify signature
            if not self.verify_package_signature(package_path, signature_path, 
                                                metadata['publisher']):
                raise ValueError("Package signature verification failed")
            
            print(f"✅ Package verified successfully from {metadata['publisher']}")
            return package_path
        
        finally:
            # Cleanup temporary files
            os.unlink(signature_path)

# Dependency scanning for known vulnerabilities
class MCPDependencyScanner:
    def __init__(self, vuln_db_url: str):
        self.vuln_db_url = vuln_db_url
        self.known_vulnerabilities = self._load_vulnerability_db()
    
    def _load_vulnerability_db(self) -> dict:
        """Load known vulnerability database"""
        try:
            response = requests.get(self.vuln_db_url)
            return response.json()
        except Exception as e:
            print(f"Warning: Could not load vulnerability database: {e}")
            return {}
    
    def scan_dependencies(self, requirements_file: str) -> List[Dict[str, str]]:
        """Scan dependencies for known vulnerabilities"""
        vulnerabilities = []
        
        with open(requirements_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                # Parse package name and version
                if '==' in line:
                    package, version = line.split('==')
                    package = package.strip()
                    version = version.strip()
                    
                    # Check against vulnerability database
                    if package in self.known_vulnerabilities:
                        for vuln in self.known_vulnerabilities[package]:
                            if self._version_affected(version, vuln['affected_versions']):
                                vulnerabilities.append({
                                    'package': package,
                                    'version': version,
                                    'vulnerability_id': vuln['id'],
                                    'severity': vuln['severity'],
                                    'description': vuln['description']
                                })
        
        return vulnerabilities
    
    def _version_affected(self, version: str, affected_versions: List[str]) -> bool:
        """Check if version is affected by vulnerability"""
        # Simplified version checking (implement proper semver logic)
        return version in affected_versions

# Usage example
verifier = MCPPackageVerifier('trusted_keys.json')
scanner = MCPDependencyScanner('https://vuln-db.example.com/mcp')

# Verify package before installation
try:
    verified_package = verifier.download_and_verify_package(
        'https://registry.example.com/mcp-package.tar.gz',
        'https://registry.example.com/mcp-package.metadata.json'
    )
    print(f"Package verified and saved to: {verified_package}")
except ValueError as e:
    print(f"❌ Package verification failed: {e}")

# Scan for vulnerabilities
vulns = scanner.scan_dependencies('requirements.txt')
if vulns:
    print("⚠️  Vulnerabilities found:")
    for vuln in vulns:
        print(f"  - {vuln['package']} {vuln['version']}: {vuln['description']}")
```

### 4. Sandboxing and Runtime Protection

#### Problem: Insufficient Isolation
If the AI has a code execution tool, consider running it in a secure sandbox or container with strict resource controls

#### Solution: Container-Based Sandboxing

```python
import docker
import tempfile
import os
import json
from typing import Dict, Any, List
import time

class MCPSandboxManager:
    def __init__(self):
        self.client = docker.from_env()
        self.sandbox_image = "mcp-sandbox:latest"
        
        # Resource limits
        self.default_limits = {
            'memory': '128m',
            'cpu_quota': 50000,  # 0.5 CPU
            'cpu_period': 100000,
            'timeout': 30,  # seconds
            'network_mode': 'none'  # No network access
        }
    
    def create_sandbox_image(self):
        """Create a minimal sandbox Docker image"""
        dockerfile_content = """
        FROM python:3.11-alpine
        
        # Create non-root user
        RUN adduser -D -s /bin/sh sandbox
        
        # Install minimal required packages
        RUN pip install --no-cache-dir requests beautifulsoup4
        
        # Remove unnecessary packages
        RUN apk del --purge python3-dev gcc musl-dev
        
        # Switch to sandbox user
        USER sandbox
        WORKDIR /sandbox
        
        # Copy execution script
        COPY execute.py /sandbox/execute.py
        
        CMD ["python", "execute.py"]
        """
        
        execute_script = """
import sys
import json
import subprocess
import signal
import os

class TimeoutError(Exception):
    pass

def timeout_handler(signum, frame):
    raise TimeoutError("Execution timed out")

def execute_code(code, timeout=30):
    signal.signal(signal.SIGALRM, timeout_handler)
    signal.alarm(timeout)
    
    try:
        # Execute in restricted environment
        result = subprocess.run(
            [sys.executable, '-c', code],
            capture_output=True,
            text=True,
            timeout=timeout
        )
        
        return {
            'stdout': result.stdout,
            'stderr': result.stderr,
            'returncode': result.returncode
        }
    except TimeoutError:
        return {
            'stdout': '',
            'stderr': 'Execution timed out',
            'returncode': -1
        }
    except Exception as e:
        return {
            'stdout': '',
            'stderr': str(e),
            'returncode': -1
        }
    finally:
        signal.alarm(0)

if __name__ == "__main__":
    code = sys.stdin.read()
    result = execute_code(code)
    print(json.dumps(result))
        """
        
        # Create temporary directory for build context
        with tempfile.TemporaryDirectory() as build_context:
            dockerfile_path = os.path.join(build_context, 'Dockerfile')
            execute_script_path = os.path.join(build_context, 'execute.py')
            
            with open(dockerfile_path, 'w') as f:
                f.write(dockerfile_content)
            
            with open(execute_script_path, 'w') as f:
                f.write(execute_script)
            
            # Build image
            self.client.images.build(
                path=build_context,
                tag=self.sandbox_image,
                rm=True
            )
    
    def execute_in_sandbox(self, code: str, limits: Dict[str, Any] = None) -> Dict[str, Any]:
        """Execute code in sandboxed container"""
        if limits is None:
            limits = self.default_limits
        
        try:
            # Create and run container
            container = self.client.containers.run(
                self.sandbox_image,
                stdin_open=True,
                detach=True,
                mem_limit=limits['memory'],
                cpu_quota=limits['cpu_quota'],
                cpu_period=limits['cpu_period'],
                network_mode=limits['network_mode'],
                security_opt=['no-new-privileges:true'],
                cap_drop=['ALL'],
                read_only=True,
                tmpfs={'/tmp': 'noexec,nosuid,size=10m'}
            )
            
            # Send code to container
            container_socket = container.attach_socket(
                params={'stdin': 1, 'stdout': 1, 'stderr': 1, 'stream': 1}
            )
            container_socket._sock.send(code.encode())
            container_socket._sock.close()
            
            # Wait for completion with timeout
            try:
                exit_code = container.wait(timeout=limits['timeout'])
                logs = container.logs().decode()
                
                # Parse result
                try:
                    result = json.loads(logs)
                except json.JSONDecodeError:
                    result = {
                        'stdout': logs,
                        'stderr': '',
                        'returncode': exit_code['StatusCode']
                    }
                
                return {
                    'success': True,
                    'result': result,
                    'container_id': container.id[:12]
                }
            
            except Exception as e:
                return {
                    'success': False,
                    'error': f"Execution failed: {str(e)}",
                    'container_id': container.id[:12]
                }
            
            finally:
                # Always cleanup container
                try:
                    container.remove(force=True)
                except:
                    pass
        
        except Exception as e:
            return {
                'success': False,
                'error': f"Sandbox creation failed: {str(e)}"
            }

class SecureMCPCodeExecutor:
    def __init__(self):
        self.sandbox = MCPSandboxManager()
        self.code_validator = SecureInputValidator()
        
        # Build sandbox image on initialization
        try:
            self.sandbox.create_sandbox_image()
        except Exception as e:
            print(f"Warning: Could not create sandbox image: {e}")
    
    def validate_code(self, code: str) -> bool:
        """Validate code for dangerous patterns"""
        dangerous_patterns = [
            r'import\s+os',
            r'import\s+subprocess',
            r'import\s+sys',
            r'__import__',
            r'eval\s*\(',
            r'exec\s*\(',
            r'open\s*\(',
            r'file\s*\(',
            r'input\s*\(',
            r'raw_input\s*\('
        ]
        
        import re
        for pattern in dangerous_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                return False
        
        return True
    
    def execute_code(self, code: str) -> Dict[str, Any]:
        """Execute code safely in sandbox"""
        # Validate code first
        if not self.validate_code(code):
            return {
                'success': False,
                'error': 'Code contains dangerous patterns'
            }
        
        # Check code length
        if len(code) > 10000:  # 10KB limit
            return {
                'success': False,
                'error': 'Code too long'
            }
        
        # Execute in sandbox
        return self.sandbox.execute_in_sandbox(code)

# Usage example
executor = SecureMCPCodeExecutor()

# Safe code execution
safe_code = """
result = 2 + 2
print(f"Result: {result}")
"""

dangerous_code = """
import os
os.system("rm -rf /")
"""

# Execute safe code
result = executor.execute_code(safe_code)
print("Safe code result:", result)

# Execute dangerous code (will be blocked)
result = executor.execute_code(dangerous_code)
print("Dangerous code result:", result)
```

### 5. Monitoring and Logging

#### Problem: Lack of Observability
Without built-in monitoring, it becomes difficult to trace activity or correlate actions back to specific prompts

#### Solution: Comprehensive Audit Logging

```python
import logging
import json
import time
from datetime import datetime
from typing import Dict, Any, Optional
import hashlib
import threading
from dataclasses import dataclass, asdict
from enum import Enum

class EventType(Enum):
    AUTHENTICATION = "authentication"
    TOOL_INVOCATION = "tool_invocation"
    PERMISSION_CHECK = "permission_check"
    ERROR = "error"
    SECURITY_VIOLATION = "security_violation"

class SecurityLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

@dataclass
class MCPAuditEvent:
    timestamp: str
    event_id: str
    event_type: EventType
    security_level: SecurityLevel
    user_id: Optional[str]
    session_id: Optional[str]
    tool_name: Optional[str]
    parameters: Optional[Dict[str, Any]]
    result: Optional[Dict[str, Any]]
    error_message: Optional[str]
    source_ip: Optional[str]
    user_agent: Optional[str]
    execution_time_ms: Optional[float]

class MCPSecurityMonitor:
    def __init__(self, log_file: str = "mcp_security.log"):
        self.log_file = log_file
        self.logger = self._setup_logger()
        self.event_buffer = []
        self.buffer_size = 100
        self.lock = threading.Lock()
        
        # Security thresholds
        self.thresholds = {
            'failed_auth_attempts': 5,
            'tool_calls_per_minute': 60,
            'suspicious_patterns': [
                'base64', 'eval', 'exec', '__import__',
                'subprocess', 'system', 'shell'
            ]
        }
        
        # Track statistics
        self.stats = {
            'auth_failures': {},
            'tool_usage': {},
            'error_counts': {}
        }
    
    def _setup_logger(self) -> logging.Logger:
        """Setup structured logging"""
        logger = logging.getLogger('mcp_security')
        logger.setLevel(logging.INFO)
        
        # Create file handler
        handler = logging.FileHandler(self.log_file)
        handler.setLevel(logging.INFO)
        
        # Create formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        handler.setFormatter(formatter)
        
        logger.addHandler(handler)
        return logger
    
    def generate_event_id(self) -> str:
        """Generate unique event ID"""
        timestamp = str(time.time())
        thread_id = str(threading.current_thread().ident)
        return hashlib.sha256(f"{timestamp}-{thread_id}".encode()).hexdigest()[:16]
    
    def log_event(self, event: MCPAuditEvent):
        """Log security event with structured format"""
        with self.lock:
            # Add to buffer
            self.event_buffer.append(event)
            
            # Log immediately for high/critical events
            if event.security_level in [SecurityLevel.HIGH, SecurityLevel.CRITICAL]:
                self._flush_event(event)
            
            # Flush buffer if full
            if len(self.event_buffer) >= self.buffer_size:
                self._flush_buffer()
            
            # Update statistics
            self._update_stats(event)
            
            # Check for security violations
            self._check_security_violations(event)
    
    def _flush_event(self, event: MCPAuditEvent):
        """Flush single event to log"""
        log_data = {
            'event': asdict(event),
            'log_version': '1.0'
        }
        self.logger.info(json.dumps(log_data))
    
    def _flush_buffer(self):
        """Flush all buffered events"""
        for event in self.event_buffer:
            self._flush_event(event)
        self.event_buffer.clear()
    
    def _update_stats(self, event: MCPAuditEvent):
        """Update security statistics"""
        if event.event_type == EventType.AUTHENTICATION and event.error_message:
            user_key = event.user_id or event.source_ip or "unknown"
            self.stats['auth_failures'][user_key] = (
                self.stats['auth_failures'].get(user_key, 0) + 1
            )
        
        if event.event_type == EventType.TOOL_INVOCATION and event.tool_name:
            self.stats['tool_usage'][event.tool_name] = (
                self.stats['tool_usage'].get(event.tool_name, 0) + 1
            )
    
    def _check_security_violations(self, event: MCPAuditEvent):
        """Check for security violations and alert"""
        # Check failed authentication attempts
        if event.event_type == EventType.AUTHENTICATION and event.error_message:
            user_key = event.user_id or event.source_ip or "unknown"
            failure_count = self.stats['auth_failures'].get(user_key, 0)
            
            if failure_count >= self.thresholds['failed_auth_attempts']:
                self._create_security_alert(
                    f"Multiple authentication failures from {user_key}",
                    SecurityLevel.HIGH,
                    event
                )
        
        # Check for suspicious patterns in parameters
        if event.parameters:
            param_str = json.dumps(event.parameters).lower()
            for pattern in self.thresholds['suspicious_patterns']:
                if pattern in param_str:
                    self._create_security_alert(
                        f"Suspicious pattern '{pattern}' detected in parameters",
                        SecurityLevel.MEDIUM,
                        event
                    )
    
    def _create_security_alert(self, message: str, level: SecurityLevel, 
                              original_event: MCPAuditEvent):
        """Create security alert event"""
        alert_event = MCPAuditEvent(
            timestamp=datetime.utcnow().isoformat(),
            event_id=self.generate_event_id(),
            event_type=EventType.SECURITY_VIOLATION,
            security_level=level,
            user_id=original_event.user_id,
            session_id=original_event.session_id,
            tool_name=None,
            parameters=None,
            result=None,
            error_message=message,
            source_ip=original_event.source_ip,
            user_agent=original_event.user_agent,
            execution_time_ms=None
        )
        
        self.log_event(alert_event)
        
        # Send immediate alert for critical events
        if level == SecurityLevel.CRITICAL:
            self._send_immediate_alert(alert_event)
    
    def _send_immediate_alert(self, event: MCPAuditEvent):
        """Send immediate alert for critical security events"""
        # Implementation would integrate with alerting system
        # (email, Slack, PagerDuty, etc.)
        print(f"🚨 CRITICAL SECURITY ALERT: {event.error_message}")

class AuditedMCPServer:
    def __init__(self):
        self.monitor = MCPSecurityMonitor()
        self.current_user = None
        self.current_session = None
    
    def set_context(self, user_id: str, session_id: str, source_ip: str):
        """Set current user context"""
        self.current_user = user_id
        self.current_session = session_id
        self.source_ip = source_ip
    
    def authenticate(self, token: str) -> bool:
        """Authenticate user with audit logging"""
        start_time = time.time()
        
        try:
            # Perform authentication
            payload = auth_manager.verify_token(token)
            
            # Log successful authentication
            self.monitor.log_event(MCPAuditEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_id=self.monitor.generate_event_id(),
                event_type=EventType.AUTHENTICATION,
                security_level=SecurityLevel.LOW,
                user_id=payload['client_id'],
                session_id=self.current_session,
                tool_name=None,
                parameters={'action': 'login'},
                result={'status': 'success'},
                error_message=None,
                source_ip=self.source_ip,
                user_agent=None,
                execution_time_ms=(time.time() - start_time) * 1000
            ))
            
            return True
        
        except Exception as e:
            # Log failed authentication
            self.monitor.log_event(MCPAuditEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_id=self.monitor.generate_event_id(),
                event_type=EventType.AUTHENTICATION,
                security_level=SecurityLevel.MEDIUM,
                user_id=self.current_user,
                session_id=self.current_session,
                tool_name=None,
                parameters={'action': 'login'},
                result={'status': 'failed'},
                error_message=str(e),
                source_ip=self.source_ip,
                user_agent=None,
                execution_time_ms=(time.time() - start_time) * 1000
            ))
            
            return False
    
    def invoke_tool(self, tool_name: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Invoke tool with comprehensive audit logging"""
        start_time = time.time()
        event_id = self.monitor.generate_event_id()
        
        try:
            # Log tool invocation start
            self.monitor.log_event(MCPAuditEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_id=event_id,
                event_type=EventType.TOOL_INVOCATION,
                security_level=SecurityLevel.LOW,
                user_id=self.current_user,
                session_id=self.current_session,
                tool_name=tool_name,
                parameters=parameters,
                result=None,
                error_message=None,
                source_ip=self.source_ip,
                user_agent=None,
                execution_time_ms=None
            ))
            
            # Execute tool (placeholder)
            result = {"status": "success", "data": "tool result"}
            
            # Log successful completion
            self.monitor.log_event(MCPAuditEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_id=event_id,
                event_type=EventType.TOOL_INVOCATION,
                security_level=SecurityLevel.LOW,
                user_id=self.current_user,
                session_id=self.current_session,
                tool_name=tool_name,
                parameters=parameters,
                result=result,
                error_message=None,
                source_ip=self.source_ip,
                user_agent=None,
                execution_time_ms=(time.time() - start_time) * 1000
            ))
            
            return result
        
        except Exception as e:
            # Log error
            self.monitor.log_event(MCPAuditEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_id=event_id,
                event_type=EventType.ERROR,
                security_level=SecurityLevel.MEDIUM,
                user_id=self.current_user,
                session_id=self.current_session,
                tool_name=tool_name,
                parameters=parameters,
                result=None,
                error_message=str(e),
                source_ip=self.source_ip,
                user_agent=None,
                execution_time_ms=(time.time() - start_time) * 1000
            ))
            
            raise

# Usage example
server = AuditedMCPServer()
server.set_context("user123", "session456", "192.168.1.100")

# This will be logged
server.authenticate("valid-token")
server.invoke_tool("send_email", {"to": "user@example.com", "subject": "Test"})
```

## Implementation Best Practices

### Secure Configuration Management

```python
import os
from cryptography.fernet import Fernet
from typing import Dict, Any

class SecureConfigManager:
    def __init__(self, config_file: str = "mcp_config.encrypted"):
        self.config_file = config_file
        self.key = self._get_or_create_key()
        self.fernet = Fernet(self.key)
    
    def _get_or_create_key(self) -> bytes:
        """Get encryption key from environment or create new one"""
        key_env = os.getenv('MCP_ENCRYPTION_KEY')
        if key_env:
            return key_env.encode()
        
        # Generate new key (in production, store securely)
        key = Fernet.generate_key()
        print(f"Generated new encryption key: {key.decode()}")
        print("Store this securely and set MCP_ENCRYPTION_KEY environment variable")
        return key
    
    def save_config(self, config: Dict[str, Any]):
        """Save encrypted configuration"""
        import json
        config_json = json.dumps(config)
        encrypted_config = self.fernet.encrypt(config_json.encode())
        
        with open(self.config_file, 'wb') as f:
            f.write(encrypted_config)
    
    def load_config(self) -> Dict[str, Any]:
        """Load and decrypt configuration"""
        import json
        try:
            with open(self.config_file, 'rb') as f:
                encrypted_config = f.read()
            
            decrypted_config = self.fernet.decrypt(encrypted_config)
            return json.loads(decrypted_config.decode())
        
        except FileNotFoundError:
            return {}

# Example secure configuration
config_manager = SecureConfigManager()

# Save sensitive configuration
secure_config = {
    "database_url": "postgresql://user:password@localhost/db",
    "api_keys": {
        "openai": "sk-...",
        "anthropic": "ant-..."
    },
    "oauth_tokens": {
        "google": "ya29...",
        "github": "gho_..."
    }
}

config_manager.save_config(secure_config)

# Load configuration
loaded_config = config_manager.load_config()
```

### Network Security

```python
import ssl
from flask import Flask, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

class SecureMCPHTTPServer:
    def __init__(self, host='localhost', port=8443):
        self.app = Flask(__name__)
        self.limiter = Limiter(
            app=self.app,
            key_func=get_remote_address,
            default_limits=["100 per hour", "10 per minute"]
        )
        
        self.setup_routes()
        self.setup_ssl()
    
    def setup_ssl(self):
        """Configure SSL/TLS settings"""
        self.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_context.load_cert_chain('server.crt', 'server.key')
        
        # Security settings
        self.ssl_context.set_ciphers('ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:!aNULL:!MD5:!DSS')
        self.ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    
    def setup_routes(self):
        @self.app.before_request
        def security_headers():
            # Security headers
            if not request.is_secure and not request.headers.get('X-Forwarded-Proto') == 'https':
                return jsonify({"error": "HTTPS required"}), 400
        
        @self.app.after_request
        def after_request(response):
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
            response.headers['X-Content-Type-Options'] = 'nosniff'
            response.headers['X-Frame-Options'] = 'DENY'
            response.headers['X-XSS-Protection'] = '1; mode=block'
            return response
        
        @self.app.route('/mcp/tools', methods=['POST'])
        @self.limiter.limit("30 per minute")
        def handle_tool_request():
            # Implement secure tool handling
            return jsonify({"status": "success"})
    
    def run(self):
        self.app.run(
            host='localhost',  # Only bind to localhost
            port=8443,
            ssl_context=self.ssl_context
        )
```

## Conclusion and Updated Action Plan

The Model Context Protocol represents a paradigm shift in AI integration, but recent security research reveals critical vulnerabilities that demand immediate attention. With 43% of tested servers vulnerable to command injection, 558,000+ downloads affected by OAuth RCE vulnerabilities, and 492 exposed servers found in the wild, the security landscape is dire.

### Immediate Action Items (Critical - Within 24 Hours)

1. **Emergency Audit of Current Implementations**
   - Inventory all installed MCP servers and their sources
   - Check for CVE-2025-6514 affected packages (especially mcp-remote)
   - Verify no servers are publicly exposed without authentication
   - Review OAuth configurations for dangerous endpoint patterns

2. **Implement Blocking Controls for Known Attack Vectors**
   - Deploy OAuth endpoint validation to prevent RCE attacks
   - Enable RADE protection for all retrieval operations  
   - Implement server registry to prevent tool shadowing
   - Add command injection filters for all user inputs

3. **Enable Emergency Monitoring**
   - Deploy comprehensive audit logging for all MCP interactions
   - Set up alerts for suspicious tool shadowing attempts
   - Monitor for RADE attack patterns in retrieved content
   - Track OAuth endpoint validation failures

### Short-term Security Implementation (1-2 Weeks)

1. **Establish Comprehensive Security Controls**
   - Deploy input validation and sanitization frameworks
   - Implement sandboxing for all code execution tools
   - Set up supply chain verification for all MCP packages
   - Create server trust registry with conflict detection

2. **Advanced Attack Vector Protection**
   - Deploy RADE content analysis for all retrieval systems
   - Implement cross-server tool shadowing prevention
   - Add OAuth security validation for all authentication flows
   - Create prompt injection detection for tool descriptions

3. **Create Security Governance Framework**
   - Establish MCP security policies and procedures
   - Implement approval workflows for new server integrations
   - Create incident response procedures for MCP-specific attacks
   - Train development teams on AI-specific security practices

### Long-term Security Strategy (Ongoing)

1. **Continuous Security Improvement**
   - Regular security assessments of MCP implementations
   - Penetration testing focused on AI-specific attack vectors
   - Security research collaboration with the MCP community
   - Development of advanced defense techniques

2. **Ecosystem Security Leadership**
   - Contribute to MCP security standards development
   - Share threat intelligence with the security community
   - Advocate for secure-by-design protocol improvements
   - Support development of security-focused MCP tools

### Critical Security Metrics to Track

- **Zero** publicly exposed MCP servers without authentication
- **<5%** of servers vulnerable to command injection
- **100%** OAuth endpoint validation coverage
- **Zero** successful tool shadowing attacks
- **<1%** RADE attack success rate
- **<24 hours** mean time to detect security violations

### Technology Integration Recommendations

1. **Use Security-Enhanced MCP Platforms**
   - Docker Desktop's MCP Gateway with security controls
   - Platforms with built-in OAuth security validation
   - Services offering managed tool layers with security

2. **Implement Defense-in-Depth Architecture**
   - Network segmentation for MCP servers
   - Container isolation with security policies
   - API gateways with threat detection
   - Multi-layered monitoring and alerting

3. **Adopt Zero-Trust Principles**
   - Assume all MCP servers are potentially compromised
   - Verify every tool call and parameter
   - Continuously monitor and validate server behavior
   - Implement least-privilege access controls

### The Bottom Line

The window for fixing MCP security cleanly is rapidly closing. With hundreds of thousands of vulnerable installations and new attack vectors emerging weekly, organizations must act immediately. The combination of traditional security vulnerabilities with AI-specific attack vectors creates an unprecedented threat landscape.

**Key Takeaway**: 98% of reported breaches would be prevented by robust security hygiene, but MCP requires both traditional security practices AND new AI-aware defenses. Organizations that implement comprehensive security controls now will be positioned to safely harness MCP's power. Those that delay face significant risks of data exfiltration, credential theft, and system compromise.

As the MCP ecosystem continues its rapid growth, security must be treated as a foundational requirement, not an afterthought. The strategies and implementations provided in this guide offer a roadmap for secure MCP adoption, but success requires immediate action and continuous vigilance.

---

*This guide reflects the current state of MCP security research as of August 2025. As new vulnerabilities and attack vectors emerge, continue monitoring security advisories and updating your implementations accordingly. The MCP security landscape is evolving rapidly - staying informed is critical for maintaining security.*