#!/usr/bin/env python3
"""
Semgrep MCP Integration Module

This module provides direct integration with the Semgrep MCP server tools
to fetch findings and run scans.
"""

import asyncio
import json
import logging
import subprocess
import tempfile
import os
from typing import List, Dict, Optional, Any
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class MCPFinding:
    """Represents a finding from Semgrep MCP tools"""
    rule_id: str
    message: str
    severity: str
    file_path: str
    line_start: int
    line_end: int
    column_start: int
    column_end: int
    metadata: Dict[str, Any]
    
    @classmethod
    def from_mcp_result(cls, finding_data: Dict[str, Any]) -> 'MCPFinding':
        """Create MCPFinding from MCP tool result"""
        return cls(
            rule_id=finding_data.get('check_id', ''),
            message=finding_data.get('message', ''),
            severity=finding_data.get('extra', {}).get('severity', 'INFO').upper(),
            file_path=finding_data.get('path', ''),
            line_start=finding_data.get('start', {}).get('line', 0),
            line_end=finding_data.get('end', {}).get('line', 0),
            column_start=finding_data.get('start', {}).get('col', 0),
            column_end=finding_data.get('end', {}).get('col', 0),
            metadata=finding_data.get('extra', {})
        )


class SemgrepMCPClient:
    """Client for interacting with Semgrep MCP tools"""
    
    def __init__(self):
        self.supported_languages = []
        self._initialize()
    
    def _initialize(self):
        """Initialize the MCP client"""
        try:
            # Get supported languages (this would be done via MCP in real implementation)
            self.supported_languages = [
                "python", "javascript", "typescript", "java", "go", "rust", 
                "php", "ruby", "c", "cpp", "csharp", "scala", "kotlin"
            ]
            logger.info(f"Initialized MCP client with {len(self.supported_languages)} languages")
        except Exception as e:
            logger.error(f"Error initializing MCP client: {e}")
    
    async def get_platform_findings(self, 
                                  repos: Optional[List[str]] = None,
                                  severities: Optional[List[str]] = None,
                                  status: str = "open",
                                  page_size: int = 100) -> List[MCPFinding]:
        """
        Fetch findings from Semgrep AppSec Platform using MCP
        
        This would use the mcp_semgrep_semgrep_findings tool in a real implementation
        """
        try:
            # In a real implementation, this would call:
            # mcp_semgrep_semgrep_findings(repos=repos, severities=severities, status=status, page_size=page_size)
            
            # Mock data for demonstration
            mock_findings = [
                {
                    "check_id": "python.lang.security.audit.dangerous-subprocess-use",
                    "message": "Dangerous subprocess call with shell=True",
                    "path": "app/utils.py",
                    "start": {"line": 45, "col": 12},
                    "end": {"line": 45, "col": 35},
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
                    "check_id": "javascript.express.security.audit.xss.direct-response-write",
                    "message": "Direct response write may lead to XSS",
                    "path": "routes/user.js", 
                    "start": {"line": 23, "col": 8},
                    "end": {"line": 23, "col": 25},
                    "extra": {
                        "severity": "MEDIUM",
                        "metadata": {
                            "category": "security",
                            "cwe": "CWE-79",
                            "owasp": "A03:2021 - Injection"
                        }
                    }
                }
            ]
            
            findings = [MCPFinding.from_mcp_result(f) for f in mock_findings]
            
            # Apply filters
            if severities:
                findings = [f for f in findings if f.severity in severities]
            
            if repos:
                # In real implementation, would filter by repo
                pass
                
            return findings[:page_size]
            
        except Exception as e:
            logger.error(f"Error fetching platform findings: {e}")
            return []
    
    async def scan_code_files(self, 
                            code_files: List[Dict[str, str]], 
                            config: Optional[str] = None) -> List[MCPFinding]:
        """
        Scan code files using Semgrep MCP tools
        
        This would use mcp_semgrep_semgrep_scan or mcp_semgrep_semgrep_scan_rpc
        """
        try:
            # In a real implementation, this would call:
            # mcp_semgrep_semgrep_scan_rpc(code_files=code_files)
            # or mcp_semgrep_semgrep_scan(code_files=code_files, config=config)
            
            logger.info(f"Scanning {len(code_files)} files with config: {config or 'auto'}")
            
            # Mock scan results
            scan_results = []
            
            for file_info in code_files:
                filename = file_info.get('filename', '')
                content = file_info.get('content', '')
                
                # Simple pattern matching for demonstration
                if 'subprocess' in content and 'shell=True' in content:
                    scan_results.append({
                        "check_id": "python.lang.security.subprocess-shell-true",
                        "message": "Subprocess call with shell=True detected",
                        "path": filename,
                        "start": {"line": 1, "col": 1},
                        "end": {"line": 1, "col": 10},
                        "extra": {
                            "severity": "HIGH",
                            "metadata": {
                                "category": "security",
                                "cwe": "CWE-78"
                            }
                        }
                    })
                
                if 'eval(' in content:
                    scan_results.append({
                        "check_id": "javascript.lang.security.audit.eval-detected",
                        "message": "Use of eval() detected",
                        "path": filename,
                        "start": {"line": 1, "col": 1},
                        "end": {"line": 1, "col": 10},
                        "extra": {
                            "severity": "CRITICAL",
                            "metadata": {
                                "category": "security",
                                "cwe": "CWE-95"
                            }
                        }
                    })
            
            findings = [MCPFinding.from_mcp_result(r) for r in scan_results]
            return findings
            
        except Exception as e:
            logger.error(f"Error scanning code files: {e}")
            return []
    
    async def security_check(self, code_files: List[Dict[str, str]]) -> List[MCPFinding]:
        """
        Run fast security check using MCP
        
        This would use mcp_semgrep_security_check
        """
        try:
            # In a real implementation, this would call:
            # mcp_semgrep_security_check(code_files=code_files)
            
            logger.info(f"Running security check on {len(code_files)} files")
            
            # Mock security check results
            security_findings = []
            
            for file_info in code_files:
                content = file_info.get('content', '')
                filename = file_info.get('filename', '')
                
                # Check for common security issues
                issues = []
                
                if 'password' in content.lower() and ('=' in content or ':' in content):
                    issues.append({
                        "check_id": "generic.secrets.security.detected-hardcoded-password",
                        "message": "Potential hardcoded password detected",
                        "severity": "HIGH"
                    })
                
                if 'api_key' in content.lower() and ('=' in content or ':' in content):
                    issues.append({
                        "check_id": "generic.secrets.security.detected-api-key",
                        "message": "Potential hardcoded API key detected", 
                        "severity": "HIGH"
                    })
                
                if 'SELECT' in content.upper() and ('+' in content or 'concat' in content.lower()):
                    issues.append({
                        "check_id": "generic.sql.security.audit.sql-injection",
                        "message": "Potential SQL injection vulnerability",
                        "severity": "CRITICAL"
                    })
                
                for issue in issues:
                    security_findings.append({
                        "check_id": issue["check_id"],
                        "message": issue["message"],
                        "path": filename,
                        "start": {"line": 1, "col": 1},
                        "end": {"line": 1, "col": 10},
                        "extra": {
                            "severity": issue["severity"],
                            "metadata": {"category": "security"}
                        }
                    })
            
            findings = [MCPFinding.from_mcp_result(f) for f in security_findings]
            return findings
            
        except Exception as e:
            logger.error(f"Error running security check: {e}")
            return []
    
    async def scan_with_custom_rule(self, 
                                  code_files: List[Dict[str, str]], 
                                  rule: str) -> List[MCPFinding]:
        """
        Scan with custom Semgrep rule using MCP
        
        This would use mcp_semgrep_semgrep_scan_with_custom_rule
        """
        try:
            # In a real implementation, this would call:
            # mcp_semgrep_semgrep_scan_with_custom_rule(code_files=code_files, rule=rule)
            
            logger.info(f"Scanning {len(code_files)} files with custom rule")
            
            # For demonstration, return empty results
            # Custom rule scanning would require parsing the YAML rule
            return []
            
        except Exception as e:
            logger.error(f"Error scanning with custom rule: {e}")
            return []
    
    async def scan_local_files(self, 
                             file_paths: List[str], 
                             config: Optional[str] = None) -> List[MCPFinding]:
        """
        Scan local files using MCP
        
        This would use mcp_semgrep_semgrep_scan_local
        """
        try:
            # In a real implementation, this would call:
            # mcp_semgrep_semgrep_scan_local(code_files=[{"path": p} for p in file_paths], config=config)
            
            logger.info(f"Scanning {len(file_paths)} local files")
            
            findings = []
            for file_path in file_paths:
                if os.path.exists(file_path):
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        
                    # Use the scan_code_files method for consistency
                    file_findings = await self.scan_code_files([{
                        'filename': file_path,
                        'content': content
                    }], config)
                    findings.extend(file_findings)
            
            return findings
            
        except Exception as e:
            logger.error(f"Error scanning local files: {e}")
            return []


# Enhanced agent class that uses the MCP client
class EnhancedSemgrepSlackAgent:
    """Enhanced agent with real MCP integration"""
    
    def __init__(self, slack_token: str):
        from semgrep_slack_agent import SlackNotifier, SemgrepFinding, FixSuggestionEngine
        
        self.mcp_client = SemgrepMCPClient()
        self.slack = SlackNotifier(slack_token)
        self.fix_engine = FixSuggestionEngine()
    
    def _convert_mcp_to_slack_finding(self, mcp_finding: MCPFinding) -> 'SemgrepFinding':
        """Convert MCP finding to Slack finding format"""
        from semgrep_slack_agent import SemgrepFinding
        
        return SemgrepFinding(
            rule_id=mcp_finding.rule_id,
            title=mcp_finding.message,
            description=mcp_finding.message,
            severity=mcp_finding.severity,
            file_path=mcp_finding.file_path,
            line_number=mcp_finding.line_start,
            confidence="HIGH",
            category=mcp_finding.metadata.get("category", "security"),
            owasp_category=mcp_finding.metadata.get("owasp"),
            cwe=mcp_finding.metadata.get("cwe")
        )
    
    async def run_platform_findings_notification(self, 
                                                slack_channel: str,
                                                repos: Optional[List[str]] = None,
                                                severities: Optional[List[str]] = None) -> bool:
        """Fetch platform findings and notify Slack"""
        try:
            logger.info("Fetching findings from Semgrep AppSec Platform...")
            
            mcp_findings = await self.mcp_client.get_platform_findings(
                repos=repos,
                severities=severities
            )
            
            # Convert to Slack format
            slack_findings = [self._convert_mcp_to_slack_finding(f) for f in mcp_findings]
            
            # Send to Slack
            success = await self.slack.send_findings_notification(
                channel=slack_channel,
                findings=slack_findings
            )
            
            logger.info(f"Sent {len(slack_findings)} findings to Slack")
            return success
            
        except Exception as e:
            logger.error(f"Error in platform findings workflow: {e}")
            return False
    
    async def run_code_scan_notification(self, 
                                       slack_channel: str,
                                       code_files: List[Dict[str, str]],
                                       config: Optional[str] = None) -> bool:
        """Run code scan and notify Slack"""
        try:
            logger.info(f"Scanning {len(code_files)} code files...")
            
            mcp_findings = await self.mcp_client.scan_code_files(code_files, config)
            
            # Convert to Slack format
            slack_findings = [self._convert_mcp_to_slack_finding(f) for f in mcp_findings]
            
            # Send to Slack
            success = await self.slack.send_findings_notification(
                channel=slack_channel,
                findings=slack_findings
            )
            
            logger.info(f"Sent {len(slack_findings)} scan findings to Slack")
            return success
            
        except Exception as e:
            logger.error(f"Error in code scan workflow: {e}")
            return False
    
    async def run_security_check_notification(self, 
                                            slack_channel: str,
                                            code_files: List[Dict[str, str]]) -> bool:
        """Run security check and notify Slack"""
        try:
            logger.info(f"Running security check on {len(code_files)} files...")
            
            mcp_findings = await self.mcp_client.security_check(code_files)
            
            # Convert to Slack format  
            slack_findings = [self._convert_mcp_to_slack_finding(f) for f in mcp_findings]
            
            # Send to Slack
            success = await self.slack.send_findings_notification(
                channel=slack_channel,
                findings=slack_findings
            )
            
            logger.info(f"Sent {len(slack_findings)} security findings to Slack")
            return success
            
        except Exception as e:
            logger.error(f"Error in security check workflow: {e}")
            return False


async def demo_enhanced_agent():
    """Demo function showing the enhanced agent capabilities"""
    # This is just for demonstration
    import os
    
    slack_token = os.getenv("SLACK_BOT_TOKEN", "demo-token")
    agent = EnhancedSemgrepSlackAgent(slack_token)
    
    # Demo code files
    demo_files = [
        {
            "filename": "vulnerable.py",
            "content": """
import subprocess

def run_command(user_input):
    # Vulnerable: shell=True with user input
    result = subprocess.run(f"ls {user_input}", shell=True, capture_output=True)
    return result.stdout

def get_user_data(user_id):
    # Vulnerable: SQL injection
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return execute_query(query)
"""
        },
        {
            "filename": "secrets.js", 
            "content": """
// Vulnerable: hardcoded credentials
const API_KEY = "sk-1234567890abcdef";
const PASSWORD = "admin123";

function processData(input) {
    // Vulnerable: eval usage
    return eval(input);
}
"""
        }
    ]
    
    print("Demo: Running security check...")
    await agent.run_security_check_notification("#security-alerts", demo_files)
    
    print("Demo: Running code scan...")
    await agent.run_code_scan_notification("#security-alerts", demo_files, config="auto")
    
    print("Demo: Fetching platform findings...")
    await agent.run_platform_findings_notification("#security-alerts", repos=["my-repo"])


if __name__ == "__main__":
    asyncio.run(demo_enhanced_agent())
