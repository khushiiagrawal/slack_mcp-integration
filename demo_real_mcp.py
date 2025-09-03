#!/usr/bin/env python3
"""
Demo script showing real integration with Semgrep MCP tools

This script demonstrates how to actually use the Semgrep MCP server tools
to fetch findings and run scans, then send notifications to Slack.
"""

import asyncio
import json
import logging
import os
from typing import List, Dict, Any, Optional

# In a real implementation, these would be actual MCP tool calls
# For demonstration, we'll simulate the interface

logger = logging.getLogger(__name__)


async def demo_semgrep_findings():
    """Demo using mcp_semgrep_semgrep_findings tool"""
    print("🔍 Demo: Fetching Semgrep Platform Findings")
    
    # This would be the actual MCP tool call:
    # findings = await mcp_semgrep_semgrep_findings(
    #     repos=["my-org/my-repo"],
    #     severities=["CRITICAL", "HIGH"],
    #     status="open",
    #     page_size=100
    # )
    
    # Mock response structure
    mock_findings = [
        {
            "id": "finding-123",
            "rule_id": "python.django.security.injection.sql.django-sql-injection", 
            "message": "Potential SQL injection vulnerability detected",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "repository": "my-org/my-repo",
            "branch": "main",
            "file_path": "models/user.py",
            "line_number": 156,
            "status": "open",
            "first_seen": "2024-01-15T10:30:00Z",
            "metadata": {
                "category": "security",
                "subcategory": "injection",
                "technology": ["django"],
                "owasp": "A03:2021 - Injection",
                "cwe": "CWE-89"
            }
        },
        {
            "id": "finding-124", 
            "rule_id": "javascript.express.security.audit.xss.mustache-escape-disabled",
            "message": "Mustache auto-escaping is disabled, which may lead to XSS",
            "severity": "HIGH",
            "confidence": "HIGH", 
            "repository": "my-org/my-repo",
            "branch": "main",
            "file_path": "src/app.js",
            "line_number": 42,
            "status": "open",
            "first_seen": "2024-01-14T15:20:00Z",
            "metadata": {
                "category": "security",
                "subcategory": "xss",
                "technology": ["express"],
                "owasp": "A03:2021 - Injection",
                "cwe": "CWE-79"
            }
        }
    ]
    
    print(f"✅ Found {len(mock_findings)} platform findings")
    return mock_findings


async def demo_semgrep_scan():
    """Demo using mcp_semgrep_semgrep_scan tool"""
    print("🔍 Demo: Running Semgrep Scan on Code Files")
    
    # Sample vulnerable code files
    code_files = [
        {
            "filename": "vulnerable.py",
            "content": """
import subprocess
import os

def run_command(user_input):
    # Vulnerable: command injection
    result = subprocess.run(f"ls {user_input}", shell=True, capture_output=True)
    return result.stdout.decode()

def get_user_data(user_id):
    # Vulnerable: SQL injection
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return execute_query(query)

# Vulnerable: hardcoded secret
API_KEY = "sk-1234567890abcdef"
PASSWORD = "admin123"
"""
        },
        {
            "filename": "app.js", 
            "content": """
const express = require('express');
const app = express();

// Vulnerable: XSS
app.get('/user', (req, res) => {
    const name = req.query.name;
    res.send('<h1>Hello ' + name + '</h1>');
});

// Vulnerable: eval usage
function processData(input) {
    return eval(input);
}

// Vulnerable: hardcoded credentials
const dbConfig = {
    host: 'localhost',
    user: 'admin',
    password: 'password123'
};
"""
        }
    ]
    
    # This would be the actual MCP tool call:
    # scan_results = await mcp_semgrep_semgrep_scan(
    #     code_files=code_files,
    #     config="auto"  # or "p/security-audit", "p/xss", etc.
    # )
    
    # Mock scan results
    scan_results = [
        {
            "check_id": "python.lang.security.audit.dangerous-subprocess-use",
            "message": "Dangerous subprocess call with shell=True",
            "path": "vulnerable.py",
            "start": {"line": 6, "col": 12},
            "end": {"line": 6, "col": 70},
            "extra": {
                "severity": "HIGH",
                "metadata": {
                    "category": "security",
                    "cwe": "CWE-78",
                    "owasp": "A03:2021 - Injection"
                }
            }
        },
        {
            "check_id": "python.django.security.injection.sql.django-sql-injection",
            "message": "Potential SQL injection vulnerability detected", 
            "path": "vulnerable.py",
            "start": {"line": 10, "col": 12},
            "end": {"line": 10, "col": 55},
            "extra": {
                "severity": "CRITICAL",
                "metadata": {
                    "category": "security", 
                    "cwe": "CWE-89",
                    "owasp": "A03:2021 - Injection"
                }
            }
        },
        {
            "check_id": "javascript.express.security.audit.xss.direct-response-write", 
            "message": "Direct response write may lead to XSS",
            "path": "app.js",
            "start": {"line": 6, "col": 5},
            "end": {"line": 6, "col": 40},
            "extra": {
                "severity": "MEDIUM",
                "metadata": {
                    "category": "security",
                    "cwe": "CWE-79", 
                    "owasp": "A03:2021 - Injection"
                }
            }
        },
        {
            "check_id": "javascript.lang.security.audit.eval-detected",
            "message": "Use of eval() detected",
            "path": "app.js", 
            "start": {"line": 11, "col": 12},
            "end": {"line": 11, "col": 23},
            "extra": {
                "severity": "CRITICAL",
                "metadata": {
                    "category": "security",
                    "cwe": "CWE-95"
                }
            }
        }
    ]
    
    print(f"✅ Scan completed with {len(scan_results)} findings")
    return scan_results


async def demo_security_check():
    """Demo using mcp_semgrep_security_check tool"""
    print("🔍 Demo: Running Fast Security Check")
    
    code_files = [
        {
            "filename": "config.py",
            "content": """
# Configuration file with potential secrets

DATABASE_URL = "postgresql://user:password123@localhost/db"
API_KEY = "sk-live-abcdef123456"
SECRET_KEY = "super-secret-key-123"

def connect_to_api():
    headers = {
        'Authorization': f'Bearer {API_KEY}',
        'X-Secret': SECRET_KEY
    }
    return make_request(headers)
"""
        }
    ]
    
    # This would be the actual MCP tool call:
    # security_results = await mcp_semgrep_security_check(code_files=code_files)
    
    # Mock security check results
    security_results = [
        {
            "check_id": "generic.secrets.security.detected-generic-secret",
            "message": "Potential secret detected in code",
            "path": "config.py",
            "start": {"line": 4, "col": 15},
            "end": {"line": 4, "col": 55},
            "extra": {
                "severity": "HIGH",
                "metadata": {
                    "category": "security",
                    "subcategory": "secrets"
                }
            }
        },
        {
            "check_id": "generic.secrets.security.detected-api-key",
            "message": "Potential API key detected",
            "path": "config.py", 
            "start": {"line": 5, "col": 11},
            "end": {"line": 5, "col": 33},
            "extra": {
                "severity": "CRITICAL",
                "metadata": {
                    "category": "security",
                    "subcategory": "secrets"
                }
            }
        }
    ]
    
    print(f"✅ Security check completed with {len(security_results)} issues")
    return security_results


async def demo_slack_notification(findings: List[Dict], finding_type: str):
    """Demo sending findings to Slack"""
    print(f"📤 Demo: Sending {finding_type} notifications to Slack")
    
    # This would use the actual Slack client
    # In a real implementation:
    # from semgrep_slack_agent import SlackNotifier
    # slack = SlackNotifier(token="xoxb-your-token") 
    # await slack.send_findings_notification("#security-alerts", findings)
    
    # Mock Slack message formatting
    for i, finding in enumerate(findings[:3]):  # Show first 3
        severity = finding.get('severity', finding.get('extra', {}).get('severity', 'UNKNOWN'))
        rule_id = finding.get('rule_id', finding.get('check_id', 'unknown-rule'))
        message = finding.get('message', 'No description')
        file_path = finding.get('file_path', finding.get('path', 'unknown-file'))
        
        severity_emoji = {
            "CRITICAL": "🔴",
            "HIGH": "🟠", 
            "MEDIUM": "🟡",
            "LOW": "🟢",
            "INFO": "ℹ️"
        }.get(severity, "⚠️")
        
        print(f"\n{severity_emoji} Security Finding: {severity}")
        print(f"Rule: {rule_id}")
        print(f"File: {file_path}")
        print(f"Description: {message}")
        
        # Mock fix suggestion
        if "sql" in rule_id.lower() or "injection" in message.lower():
            print("🛠️ Suggested Fix: Use parameterized queries to prevent SQL injection")
        elif "xss" in rule_id.lower() or "xss" in message.lower():
            print("🛠️ Suggested Fix: Escape user input before rendering in HTML")
        elif "subprocess" in rule_id.lower() or "command" in message.lower():
            print("🛠️ Suggested Fix: Use subprocess with shell=False and validate inputs")
        elif "secret" in rule_id.lower() or "api" in rule_id.lower():
            print("🛠️ Suggested Fix: Move secrets to environment variables")
        elif "eval" in rule_id.lower():
            print("🛠️ Suggested Fix: Avoid using eval(); use safer alternatives")
        else:
            print("🛠️ Suggested Fix: Review code for security best practices")
        
        print("-" * 50)
    
    if len(findings) > 3:
        print(f"... and {len(findings) - 3} more findings")
    
    print(f"✅ {finding_type} notifications sent to #security-alerts")


async def demo_with_custom_rule():
    """Demo using custom Semgrep rule"""
    print("🔍 Demo: Scanning with Custom Rule")
    
    # Custom rule to detect console.log in production
    custom_rule = """
rules:
  - id: javascript.lang.security.audit.console-log
    message: console.log detected in production code
    severity: INFO
    languages: [javascript]
    pattern: console.log(...)
    """
    
    code_files = [
        {
            "filename": "production.js",
            "content": """
function handleRequest(req, res) {
    console.log('Debug: handling request', req.body);
    
    if (req.user) {
        console.log('User authenticated:', req.user.id);
        return processRequest(req, res);
    }
    
    return res.status(401).json({error: 'Unauthorized'});
}
"""
        }
    ]
    
    # This would be the actual MCP tool call:
    # custom_results = await mcp_semgrep_semgrep_scan_with_custom_rule(
    #     code_files=code_files,
    #     rule=custom_rule
    # )
    
    # Mock custom rule results
    custom_results = [
        {
            "check_id": "javascript.lang.security.audit.console-log",
            "message": "console.log detected in production code",
            "path": "production.js",
            "start": {"line": 2, "col": 5},
            "end": {"line": 2, "col": 50},
            "extra": {
                "severity": "INFO",
                "metadata": {"category": "best-practice"}
            }
        },
        {
            "check_id": "javascript.lang.security.audit.console-log",
            "message": "console.log detected in production code", 
            "path": "production.js",
            "start": {"line": 5, "col": 9},
            "end": {"line": 5, "col": 45},
            "extra": {
                "severity": "INFO", 
                "metadata": {"category": "best-practice"}
            }
        }
    ]
    
    print(f"✅ Custom rule scan completed with {len(custom_results)} matches")
    return custom_results


async def main():
    """Run all demos"""
    print("🚀 Starting Semgrep-Slack Integration Demo\n")
    
    # Demo 1: Platform findings
    platform_findings = await demo_semgrep_findings()
    await demo_slack_notification(platform_findings, "Platform")
    
    print("\n" + "="*60 + "\n")
    
    # Demo 2: Code scan
    scan_findings = await demo_semgrep_scan()
    await demo_slack_notification(scan_findings, "Scan")
    
    print("\n" + "="*60 + "\n")
    
    # Demo 3: Security check
    security_findings = await demo_security_check()
    await demo_slack_notification(security_findings, "Security Check")
    
    print("\n" + "="*60 + "\n")
    
    # Demo 4: Custom rule
    custom_findings = await demo_with_custom_rule()
    await demo_slack_notification(custom_findings, "Custom Rule")
    
    print("\n🎉 Demo completed! All findings processed and notifications sent.")
    print("\nTo use with real Semgrep MCP tools:")
    print("1. Set up Semgrep MCP server")
    print("2. Configure Slack bot token")
    print("3. Replace mock calls with actual MCP tool calls")
    print("4. Run: python semgrep_slack_cli.py platform --repos your-repo")


if __name__ == "__main__":
    # Set up basic logging
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    
    # Run the demo
    asyncio.run(main())
